/**
 * @file qbm/http/3/http3.h
 * @brief Native HTTP/3 server integration for qbm/http.
 *
 * This header provides the server-side HTTP/3 stack built on top of the QUIC
 * endpoint (`qb::io::async::quic::endpoint`). It wires the QUIC stream lifecycle
 * to the HTTP/3 protocol layer (`qb::protocol::http3::connection`) and the shared
 * routing engine (`qb::http::Router`), exposing a CRTP server/session pair:
 *   - `internal::session` maps a single HTTP/3 request stream onto the routing
 *     `Context`, response serialization, and HEAD handling.
 *   - `internal::server` owns per-connection HTTP/3 state, sessions, graceful
 *     shutdown bookkeeping, and dispatch of QUIC events.
 * The `use`, `Server`, `DefaultSession`, and `make_server` facilities provide the
 * ready-to-use, default-instantiated entry points.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#pragma once

#ifndef QBM_HTTP_HAS_HTTP3
#error "HTTP/3 support is not enabled. Build qbm/http with QBM_HTTP_HAS_HTTP3."
#endif

#include <algorithm>
#include <cassert>
#include <concepts>
#include <exception>
#include <filesystem>
#include <limits>
#include <memory>
#include <new>
#include <optional>
#include <set>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

#include <qb/io/async/listener.h> // qb::io::async::defer: POST_RESPONSE_SEND past a streamed end (Huly QB-86)
#include <qb/io/async/quic/endpoint.h>
#include <qb/system/allocator/pipe.h>
#include <qb/system/container/unordered_map.h>
#include <qb/system/container/unordered_set.h>

#include "../1.1/http.h"
#include "../2/protocol/base.h" // the premature-cancellation limit and window, one rule for HTTP/2 and HTTP/3 (Huly QB-1288)
#include "../detail/drain.h"
#include "../routing/router.h"
#include "protocol/connection.h"

namespace qb::http3 {

/// The tests' door to the HTTP/3 server's per-connection state (Huly QB-1284): declared and befriended here, defined by no
/// shipped file.
struct ServerTestPeer;

namespace internal {

/**
 * @brief Runs @p step -- a call of the server's own QUIC endpoint made from a frame nothing may leave: a `noexcept`
 *        timer, the drain deadline, a streamed response's abort -- and logs what goes on from it (Huly QB-1283).
 *
 * @details The endpoint holds what a handler under its calls throws -- the documented `on(connection_closed)` hook
 *          among them -- and lets it go on from its outermost call, once its own work is done: here, into a `noexcept`
 *          frame, which ended the process. Logged at WARN, in the form of the clients' `detail::contained()`, and no
 *          further: the frame goes on -- one connection's throw skips neither the others' closes nor the drain's
 *          report.
 * @param what What @p step does, in the line logged.
 */
template <typename Step>
void
contained_step([[maybe_unused]] char const *const what, Step &&step) noexcept {
    try {
        std::forward<Step>(step)();
    } catch ([[maybe_unused]] std::exception const &e) {
        LOG_HTTP_WARN("exception escaped an HTTP/3 server's " << what << "; contained: " << e.what());
    } catch (...) {
        LOG_HTTP_WARN("exception escaped an HTTP/3 server's " << what << "; contained");
    }
}

/**
 * @brief The connections a graceful shutdown sent its notice, waiting for their final GOAWAY (Huly QB-91), each with the
 *        instant it is due, in the order of those instants (Huly QB-1284): a firing of the notice's timer reads the
 *        connections due at it and the next instant, a notice and a removal the entries of one connection.
 * @details Two indexes, changed together by each member and by nothing else: the instants in order, each with its
 *          connection, and each connection's instant -- what its removal looks up.
 */
class notice_queue {
public:
    [[nodiscard]] bool
    empty() const noexcept {
        return _due_of.empty();
    }
    [[nodiscard]] std::size_t
    size() const noexcept {
        return _due_of.size();
    }
    [[nodiscard]] bool
    contains(std::uint64_t connection_id) const noexcept {
        return _due_of.find(connection_id) != _due_of.end();
    }
    /// @p connection_id due at @p due, unless it waits already (its instant kept): whether it was added. Nothing is added
    /// when an allocation fails.
    bool
    emplace(std::uint64_t connection_id, qb::mono_time due) {
        const auto [it, added] = _due_of.emplace(connection_id, due);
        if (!added)
            return false;
        try {
            _by_due.emplace(due, connection_id);
        } catch (...) {
            _due_of.erase(it);
            throw;
        }
        return true;
    }
    /// @p connection_id out of the queue, if it waits.
    void
    erase(std::uint64_t connection_id) noexcept {
        if (const auto it = _due_of.find(connection_id); it != _due_of.end()) {
            _by_due.erase({it->second, connection_id});
            _due_of.erase(it);
        }
    }
    void
    clear() noexcept {
        _by_due.clear();
        _due_of.clear();
    }
    /// The earliest instant a connection is due at: the first entry, read when the queue is not empty.
    [[nodiscard]] qb::mono_time
    next_due() const noexcept {
        return _by_due.begin()->first;
    }
    /// The first connection due at @p now, out of the queue: one entry read, counted in @p reads, whether it is due or not.
    [[nodiscard]] std::optional<std::uint64_t>
    take_due(qb::mono_time now, std::uint64_t &reads) noexcept {
        const auto first = _by_due.begin();
        if (first == _by_due.end())
            return std::nullopt;
        ++reads;
        if (first->first > now)
            return std::nullopt;
        const auto connection_id = first->second;
        _by_due.erase(first);
        _due_of.erase(connection_id);
        return connection_id;
    }

private:
    std::set<std::pair<qb::mono_time, std::uint64_t>> _by_due;
    qb::unordered_map<std::uint64_t, qb::mono_time>   _due_of;
};

/**
 * @brief Per-stream HTTP/3 session bound to the routing engine.
 *
 * Represents a single HTTP/3 request stream. Holds the routing @ref ContextType
 * for the in-flight request, serializes responses back through the owning
 * @p Handler (the HTTP/3 server), applies HEAD semantics, and runs the
 * post-response hook once the response has been flushed.
 *
 * @tparam Derived  Concrete session type (CRTP), enabling shared_from_this.
 * @tparam Handler  HTTP/3 server type providing routing and response transport.
 */
template <typename Derived, typename Handler>
class session : public std::enable_shared_from_this<Derived> {
public:
    using handler_type = Handler;
    using ContextType  = qb::http::Context<Derived>;
    using Router       = qb::http::Router<Derived>;

private:
    Handler                     *_server = nullptr;
    std::shared_ptr<bool const>  _server_life; ///< false once the server is gone: a session its program keeps outlives it (Huly QB-1433)
    std::uint64_t                _connection_id  = 0;
    std::uint64_t                _stream_id      = 0;
    qb::http::Method             _request_method = qb::http::Method::UNINITIALIZED;
    qb::allocator::pipe<char>    _out;
    std::shared_ptr<ContextType> _context;
    bool                         _response_sent = false;
    /// The response stream begun on this request stream (Huly QB-86), weak: the producer owns it. `_stream_gone`: the
    /// QUIC stream or its connection ended (cancel_context): nothing is written or reset on it any more.
    std::weak_ptr<qb::http::ResponseStream<Derived>> _stream;
    std::size_t                                      _stream_high_watermark = qb::http::default_stream_high_watermark;
    std::uint64_t                                    _stream_taken          = 0; ///< the bytes of its pieces taken, ever
    bool                                             _stream_live           = false;
    bool                                             _stream_gone           = false;
    /// The whole stream closed, both halves: an answer has nowhere to go (Huly QB-1305). A stream whose client ended its half
    /// alone, or stopped ours, still takes the answer of the context that cancels.
    bool _stream_closed = false;
    /// Inside stream_end() or a HEAD's stream_head(): a FIN the drain forwards at once would run `POST_RESPONSE_SEND`
    /// before `ResponseStream::end()` completes the context (and drop the session's reference to it, which may be the
    /// last); the hook is deferred to the tail of the turn instead (finish_streamed_response_sent).
    bool _stream_ending = false;
    /// Cancelled while its request was routed -- no context attached yet: the generation's end under the handler, by a
    /// set_backend() or a restart it calls (the server's end_generation(), Huly QB-1284) --: the context is cancelled
    /// when it is attached.
    bool                           _cancelled_while_routed = false;
    qb::http::detail::cancel_cause _routed_cause           = qb::http::detail::cancel_cause::application; ///< what cancelled it then
    /// The request's dispatch on the steady clock -- a session is made at the dispatch alone (on_http3_request()) --,
    /// whether a response was begun -- a buffered one handed, a streamed one ended, or one sent whole -- and whether
    /// this side reset or stopped the stream itself (Huly QB-1288): a client's cancellation of a request with no work
    /// done, within the window, is premature (premature_cancellation()); what this side gave up is not the client's.
    /// The marks where a response is handed (operator<<) and where a streamed one ends serve a response that does not
    /// reach its FIN in that call; no case reaches one on qb-io: a buffered body is handed in one vector and each
    /// streamed piece drains at once, so the FIN leaves in the call and the drain marks the response sent
    /// (mark_response_sent()), and a send that throws there gives the response up (cancel_http3_response()), the
    /// give-up mark deciding. They state the rule for a transport that takes less than it is handed.
    std::chrono::steady_clock::time_point _dispatched_at{};
    bool                                  _work_done     = false;
    bool                                  _given_up_here = false;
    /// `_stream_ending` raised for an ending's sends and lowered on every way out of them, an exception's included:
    /// what a handler under those sends throws is held by the endpoint's call around them, and goes on after it (Huly
    /// QB-1283).
    struct ending_flag {
        bool &flag;
        explicit ending_flag(bool &f) noexcept
            : flag(f) {
            flag = true;
        }
        ending_flag(ending_flag const &)            = delete;
        ending_flag &operator=(ending_flag const &) = delete;
        ~ending_flag() noexcept {
            flag = false;
        }
    };

    /// Whether the server is gone, and with it everything `_server` names: it told its end to the sessions it still held
    /// (server_ended()); one that left it, or that it never held, reads it here (Huly QB-1433).
    [[nodiscard]] bool
    server_gone() const noexcept {
        return !_server || !*_server_life;
    }

    /// A live stream whose server lives: a session no server's table held is told nothing of the end of its own (Huly QB-1433).
    [[nodiscard]] bool
    stream_live() const noexcept {
        return _stream_live && !server_gone();
    }

    /// The client's address; none for a session bound to no connection, whose id 0 would name another's, nor once the server
    /// is gone.
    [[nodiscard]] std::optional<qb::io::endpoint>
    peer_endpoint() const noexcept {
        if (server_gone() || _connection_id == 0)
            return std::nullopt;
        return static_cast<qb::io::async::quic::endpoint const *>(_server)->peer_endpoint(_connection_id);
    }

    /// A live response stream ends with this session: its producer is told (a parked drain resumes false).
    void
    cancel_live_stream() noexcept {
        _stream_live    = false;
        const auto live = std::exchange(_stream, {}); // out of the session first: a stream begun as this one ends stays its own
        if (auto stream = live.lock())
            stream->cancel();
    }

public:
    session() = delete;

    explicit session(Handler &server)
        : _server(&server)
        , _server_life(server.life()) {}

    /// A server destroyed under a live stream releases its producer (Huly QB-86).
    ~session() {
        cancel_live_stream();
    }

    /// The server is being destroyed, and a caller still holds this session -- a hook of its context destroyed the server
    /// under the program's `complete()`: what goes on here reads the server no more (Huly QB-1284).
    void
    server_ended() noexcept {
        _server      = nullptr;
        _stream_gone = true;
        cancel_live_stream(); // its producer waited for the end of a session its program kept (Huly QB-1433)
    }

    [[nodiscard]] Handler &
    server() noexcept {
        return *_server;
    }
    [[nodiscard]] Handler const &
    server() const noexcept {
        return *_server;
    }
    [[nodiscard]] std::uint64_t
    connection_id() const noexcept {
        return _connection_id;
    }
    [[nodiscard]] std::uint64_t
    id() const noexcept {
        return _stream_id;
    }
    /// The client's IP address, as a TCP session tells it: one the client has proven it receives at, another once it has
    /// moved (`qb::io::async::quic::endpoint::peer_endpoint()`). Empty once its connection has ended.
    [[nodiscard]] std::string
    ip() const {
        const auto peer = peer_endpoint();
        return peer ? peer->ip() : std::string{};
    }
    /// The client's port, beside `ip()`; 0 once its connection has ended.
    [[nodiscard]] unsigned short
    port() const noexcept {
        const auto peer = peer_endpoint();
        return peer ? peer->port() : static_cast<unsigned short>(0);
    }
    [[nodiscard]] qb::allocator::pipe<char> &
    out() noexcept {
        return _out;
    }
    [[nodiscard]] Router &
    router() noexcept {
        return _server->router();
    }

    /**
     * @brief Associate this session with its QUIC connection and stream ids.
     * @param connection_id Owning QUIC connection identifier.
     * @param stream_id     Request stream identifier.
     */
    void
    bind_http3_stream(std::uint64_t connection_id, std::uint64_t stream_id) noexcept {
        _connection_id = connection_id;
        _stream_id     = stream_id;
    }

    /**
     * @brief Record the request method, used to apply HEAD response semantics.
     * @param method HTTP method of the in-flight request.
     */
    void
    bind_http3_request_method(qb::http::Method method) noexcept {
        _request_method = method;
    }

    /**
     * @brief Attach the routing context for the in-flight request.
     *
     * If the response was already sent before the context arrived, the
     * post-response-send hook is executed immediately and the context released.
     *
     * @param context Routing context to take ownership of.
     */
    void
    attach_context(std::shared_ptr<ContextType> context) noexcept {
        _context = std::move(context);
        if (_cancelled_while_routed && _context) {
            _context->cancel(_routed_cause); // its stream, or its connection, ended under its handler
            _context.reset();
            return;
        }
        if (_response_sent && _context) {
            _context->execute_hook(qb::http::HookPoint::POST_RESPONSE_SEND);
            _context.reset();
        }
    }

    /**
     * @brief The program's own cancellation of the request in flight: its context is cancelled, and released.
     * @details Called by a program, never by the library, and as `Context::cancel()` does (Huly QB-1338). The client has a
     *          `503`, once the handler returns when it still runs. A streamed response is ended, from its producer's turn
     *          too: the producer is told, and the stream reset, `H3_REQUEST_CANCELLED`. A request already answered is not
     *          cancelled, and nothing is written or reset once its stream, its connection or its server has ended.
     * @param reason Why, copied: `Context::cancellation_reason()`. Memory refused to the copy leaves it empty.
     */
    void
    cancel_context(std::string_view reason) noexcept {
        if (_stream_gone)
            return; // the end of the stream cancels the context itself, and the server may be gone
        // The server lets go of this session as a live stream is reset.
        const auto self = this->weak_from_this().lock();
        end_context(qb::http::detail::cancel_cause::application, [reason](ContextType &context) noexcept {
            std::string words;
            try {
                words = reason;
            } catch (...) {
                // cancelled without them: their memory was refused
            }
            context.cancel(words);
        });
    }

    /// The stream ends, or its connection, as the library names it: no memory asked. @p closed: that end is the whole
    /// stream's close, and nothing is answered on it, now or later (Huly QB-1305).
    template <std::same_as<qb::http::detail::cancel_cause> Cause>
    void
    cancel_context(Cause const cause, bool const closed = false) noexcept {
        _stream_closed = _stream_closed || closed;
        _stream_gone   = true; // the QUIC stream, or its connection, is gone: nothing to write or reset on it
        cancel_live_stream();  // the producer first: the cancellation of the context then resets nothing (Huly QB-86)
        end_context(cause, [cause](ContextType &context) noexcept { context.cancel(cause); });
    }

private:
    /// The context cancelled and released. An answer that had left whole is no cancelled request, though its session was
    /// not told yet: told under the sends of the very drain that wrote it -- its own last send, or another stream's --, the
    /// end comes after it. The program's POST_RESPONSE_SEND hook runs then, once, here or where the answer's sender
    /// completes its context (Huly QB-1284).
    template <typename Cancel>
    void
    end_context(qb::http::detail::cancel_cause const cause, Cancel const &cancel) noexcept {
        if (!_response_sent && !server_gone() && _server->answer_left(_connection_id, _stream_id))
            mark_response_sent();
        if (_response_sent)
            return; // a context still here is its sender's to complete (finish_streamed_response_sent(), attach_context())
        // A reference of its own: a hook the cancellation runs may end what holds its context. A handler that began its
        // stream and has not returned yet: the context is the stream's.
        auto context = _context;
        if (!context)
            if (const auto live = _stream.lock())
                context = live->context();
        if (context) {
            if (!context->is_completed() && !context->is_cancelled())
                cancel(*context);
            _context.reset();
        } else {
            _cancelled_while_routed = true; // no context yet: its request is being routed (attach_context())
            _routed_cause           = cause;
        }
    }

public:
    /// The request was dispatched now (the server's on_http3_request(), Huly QB-1288).
    void
    mark_dispatched() noexcept {
        _dispatched_at = std::chrono::steady_clock::now();
    }
    /// This side resets or stops the request's stream itself (the server's reset_stream() and stop_stream(), which
    /// reset_http3_stream() and stop_http3_stream() go through): its close is not the client's cancellation (Huly QB-1288).
    void
    mark_given_up_here() noexcept {
        _given_up_here = true;
    }
    [[nodiscard]] bool
    given_up_here() const noexcept {
        return _given_up_here;
    }
    /// Whether the client's cancellation of this request now is PREMATURE, as HTTP/2's guard counts one
    /// (ServerHttp2Protocol::premature_reset()): no work done -- no buffered response handed, no streamed one ended,
    /// nothing sent whole; a streamed response its producer still writes is no work done, as on HTTP/2 -- and at most
    /// RAPID_RESET_WINDOW_SECONDS whole seconds since its dispatch on the steady clock (Huly QB-1288).
    [[nodiscard]] bool
    premature_cancellation() const noexcept {
        if (_work_done)
            return false;
        const auto age = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - _dispatched_at).count();
        return age <= ::qb::http2::protocol_limits::RAPID_RESET_WINDOW_SECONDS;
    }

    /**
     * @brief Mark the response as fully sent.
     *
     * Idempotent. On the first call, runs the post-response-send hook on the
     * attached context (if any) and releases it.
     */
    void
    mark_response_sent() {
        if (_response_sent) {
            return;
        }
        _response_sent = true;
        _work_done     = true;
        if (_stream_ending) {
            return; // finish_streamed_response_sent() runs the hook once the stream completed its context
        }
        if (const auto context = _context) { // a reference of its own: the hook may end what holds its context
            context->execute_hook(qb::http::HookPoint::POST_RESPONSE_SEND);
            _context.reset();
        }
    }

    /// After a streamed end or a HEAD's head left under `_stream_ending`: when the FIN was already drained, the hook
    /// runs at the tail of this turn -- after `ResponseStream::end()` (or `begin_stream()`, for a HEAD) completed the
    /// context -- on references the deferred call owns: the context, which outlives the session's release of it, and
    /// the session. No call of the server's endpoint is on the stack there, so a close the hook asks -- of its own
    /// connection, or the drain's -- is dispatched inside it and lets the session go from the server (Huly QB-1284).
    void
    finish_streamed_response_sent() {
        if (_response_sent && _context) {
            auto       ctx     = std::move(_context);
            auto       session = ctx->session();
            const auto later   = [&] {
                qb::io::async::defer([ctx, session] {
                    ctx->execute_hook(qb::http::HookPoint::POST_RESPONSE_SEND);
                    static_cast<void>(session); // held until the hook has returned
                });
            };
            try {
                later();
            } catch (...) { // its slot's memory refused, of a response that left whole: here, or the hook is lost
                ctx->execute_hook(qb::http::HookPoint::POST_RESPONSE_SEND);
            }
        }
    }

    /**
     * @brief Whether a routing context is currently attached.
     * @return True while a context is in flight, false otherwise.
     */
    [[nodiscard]] bool
    has_active_context() const noexcept {
        return static_cast<bool>(_context);
    }

    /**
     * @brief Serialize and send an HTTP response on this stream.
     *
     * Stamps the response with this stream id and fills in @c content-length when
     * missing and a body is sent. The connection sends a HEAD's response as its head
     * alone, the body's length told, and a status without content without its body
     * (connection::submit_response()). An answer made once the request's stream has
     * closed is dropped (Huly QB-1305).
     *
     * @param response Response to send; its @c stream_id is overwritten.
     * @return Reference to the session's output pipe.
     */
    auto &
    operator<<(qb::http::Response &response) {
        if (_stream_closed || server_gone()) [[unlikely]]
            return _out; // its stream has closed, or its server is gone and the connection with it: nothing to write on
        response.stream_id = _stream_id;
        _work_done         = true; // a buffered response handed: work done (premature_cancellation(), Huly QB-1288)
        if (qb::protocol::http3::detail::response_body_length_must_match(response, _request_method) && !response.body().empty()
            && !response.has_header("content-length")) {
            response.set_header("content-length", std::to_string(response.body().size()));
        }
        _server->send_response(_connection_id, _stream_id, response);
        return _out;
    }

    /**
     * @brief Send the response of a finalised context (the router's callback): nothing for a response whose head
     *        left at `begin_stream()` and whose body went through its stream (Huly QB-86), the response otherwise.
     * @details What refuses it before the connection has it -- its memory -- no program hears here, as the caller of
     *          operator<< does: the stream is reset, or the client waited for an answer nobody makes again (Huly QB-1284).
     */
    void
    send_response(ContextType &ctx) {
        if (ctx.is_streaming())
            return;
        try {
            *this << ctx.response();
        } catch (...) {
            if (!_server->response_submitted(_connection_id, _stream_id))
                _server->cancel_http3_response(_connection_id, _stream_id);
            throw;
        }
    }

    // --- the streaming hooks of qb::http::ResponseStream (Huly QB-86; the streaming_session concept) ----------------
    //
    // One session per request stream: the stream handed to a hook is this session's. The pieces are handed to nghttp3
    // as they come and leave as the QUIC stream's credit allows; `stream_pending()` is what the peer has not acknowledged.

    /// Whether this session can stream the response to `ctx` now: it answers `ctx` -- stored, or being routed for it
    /// (a synchronous handler) -- no response was sent, no stream is live, the QUIC stream is still there, and the request
    /// was not cancelled as it is routed.
    [[nodiscard]] bool
    stream_can_answer(ContextType &ctx) const noexcept {
        if (_response_sent || _stream_live || _stream_gone || _cancelled_while_routed || server_gone())
            return false;
        if (_context)
            return _context.get() == &ctx;
        return ctx.session().get() == static_cast<Derived const *>(this);
    }

    /// The request being answered is a HEAD: a streamed response sends its head alone.
    [[nodiscard]] bool
    stream_request_is_head(ContextType const &) const noexcept {
        return _request_method == qb::http::method::HEAD;
    }

    /// HTTP/3 ends a message by the stream's FIN: a stream without a declared length is `end_of_stream` framing.
    [[nodiscard]] static constexpr bool
    stream_delimits_messages() noexcept {
        return true;
    }

    /// Write the head of `ctx.response()` now -- its header section, the body to follow through the stream; a HEAD's
    /// response is whole at its head, and ends there -- and keep the stream to notify. `false`
    /// when the head was refused (the server then reset the stream, H3_REQUEST_CANCELLED) or the session cannot answer
    /// `ctx`. A context being routed is NOT adopted here: attach_context() stores it when route() returns, and a
    /// `POST_RESPONSE_SEND` the FIN earns before then is deferred to that call -- adopting it early ran the hook twice
    /// for a synchronous handler (once from mark_response_sent(), once from attach_context()).
    [[nodiscard]] bool
    stream_head(ContextType &ctx, std::shared_ptr<qb::http::ResponseStream<Derived>> const &stream) {
        if (!stream_can_answer(ctx))
            return false;
        auto &response     = ctx.response();
        response.stream_id = _stream_id;
        if (_request_method == qb::http::method::HEAD) {
            // One call of the server's endpoint (Huly QB-1283): what a handler under the head's sends
            // throws goes on once the head is counted sent -- not from the middle of it, the ending flag left raised. The
            // program's POST_RESPONSE_SEND hook runs under it, and the session is read after: a server destroyed from
            // that hook is undefined, as in 3.3.0 (the contract of `Server`); `std::exit()` from it is legal.
            qb::io::async::quic::endpoint::call_scope call{*_server};
            bool                                      left = false;
            try {
                const ending_flag ending{_stream_ending};
                left = _server->begin_streamed_response(_connection_id, _stream_id, response);
            } catch (...) {
                ctx.cancel(qb::http::detail::cancel_cause::head_unsent);
                throw;
            }
            if (!left) {
                ctx.cancel(qb::http::detail::cancel_cause::head_unsent); // first: the context completes a HEAD whose head's sends threw
                call.finish();
                return false;
            }
            // The whole HEAD left, its FIN with it: what its hook's deferral fails at is not the head's -- reset behind
            // the FIN and cancelled, a complete response was taken back.
            finish_streamed_response_sent();
            call.finish();
            return true;
        }
        // One call too: what a handler under the head's sends throws goes on once the session holds its live
        // stream -- from the middle, the stream was begun on the wire and the session knew none.
        qb::io::async::quic::endpoint::call_scope call{*_server};
        bool                                      begun = false;
        try {
            begun = _server->begin_streamed_response(_connection_id, _stream_id, response);
        } catch (...) {
            ctx.cancel(qb::http::detail::cancel_cause::head_unsent);
            throw;
        }
        if (begun) {
            _stream      = stream;
            _stream_live = true;
        } else
            ctx.cancel(qb::http::detail::cancel_cause::head_unsent);
        call.finish();
        return begun;
    }

    /// Append a piece of a streamed body: handed to nghttp3 now, sent as the QUIC stream's credit allows. What it throws
    /// may leave after the piece was taken -- from its sends --: stream_taken() tells.
    void
    stream_write(qb::http::ResponseStream<Derived> const &, std::string_view bytes) {
        if (stream_live())
            (void) _server->write_streamed_body(_connection_id, _stream_id, bytes, &_stream_taken);
        else
            cancel_live_stream(); // the producer's next write is refused
    }
    /// The bytes of the stream's pieces this session took, ever (Huly QB-1284): what stream_pending() cannot tell of a
    /// write that threw, an acknowledgement told under its sends lowering it.
    [[nodiscard]] std::uint64_t
    stream_taken(qb::http::ResponseStream<Derived> const &) const noexcept {
        return _stream_taken;
    }
    /// A chunk never reaches HTTP/3 (a stream here is `end_of_stream` or `content_length` framed): its payload is taken.
    void
    stream_write(qb::http::ResponseStream<Derived> const &stream, qb::http::Chunk const &chunk) {
        stream_write(stream, std::string_view{chunk.data(), chunk.size()});
    }

    /// The bytes written to the stream that the peer has not acknowledged.
    [[nodiscard]] std::size_t
    stream_pending(qb::http::ResponseStream<Derived> const &) const noexcept {
        return stream_live() ? static_cast<std::size_t>(_server->streamed_body_pending(_connection_id, _stream_id)) : 0;
    }

    /// Whether QUIC has no room for more of the stream now: the producer waits, as past its high watermark (Huly QB-1284).
    [[nodiscard]] bool
    stream_held_back(qb::http::ResponseStream<Derived> const &) const noexcept {
        return stream_live() && !_stream_gone && _server->streamed_body_held_back(_connection_id, _stream_id);
    }

    /// The hard cap of what a stream may hold unacknowledged: qb-io's write-buffer cap, the bound every protocol's
    /// stream shares (a producer that waits for `drain()` stays at `stream_high_watermark()`).
    [[nodiscard]] static constexpr std::size_t
    stream_write_cap() noexcept {
        return QB_MAX_WRITE_BUFFER_SIZE;
    }

    /// Configured bytes for new streams. Zero selects 1 MiB. The stream's high_watermark() reports the clamped value.
    [[nodiscard]] std::size_t
    stream_high_watermark() const noexcept {
        return _stream_high_watermark;
    }
    Derived &
    set_stream_high_watermark(std::size_t bytes) noexcept {
        _stream_high_watermark = bytes;
        return static_cast<Derived &>(*this);
    }

    /// The end of a streamed body: the response's trailer section (its `trailers()` as they stand now) when it has
    /// one, then FIN after the pieces still waiting. A trailer section the connection refuses resets the stream
    /// (H3_REQUEST_CANCELLED) and cancels the context, as HTTP/2's RST_STREAM does: the observers see one outcome.
    void
    stream_end(qb::http::ResponseStream<Derived> const &stream, bool) {
        if (!stream_live())
            return;
        _stream_live = false;
        _stream.reset();
        const auto ctx = stream.context();
        // One call of the server's endpoint (Huly QB-1283): what a handler under the ending's sends
        // throws goes on once this end is done -- the outcome counted, the context told --, not from the middle of it.
        qb::io::async::quic::endpoint::call_scope call{*_server};
        bool                                      ended = false;
        {
            const ending_flag ending{_stream_ending};
            ended = _server->end_streamed_response(_connection_id, _stream_id, ctx ? &ctx->response() : nullptr);
        }
        if (!ended) {
            if (ctx && !ctx->is_completed() && !ctx->is_cancelled())
                ctx->cancel(qb::http::detail::cancel_cause::end_unsent); // its stream was reset
        } else {
            _work_done = true; // a streamed response ended: work done (premature_cancellation(), Huly QB-1288)
            finish_streamed_response_sent();
        }
        call.finish();
    }

    /// A streamed body cannot be completed correctly: the stream is reset (H3_REQUEST_CANCELLED), the connection serves
    /// on. Nothing is sent on a stream the peer ended first.
    void
    stream_abort(qb::http::ResponseStream<Derived> const &) noexcept {
        if (!_stream_live)
            return;
        _stream_live = false;
        _stream.reset();
        if (!_stream_gone && !server_gone()) // a reset of the endpoint, from a producer's turn: its outermost call
            contained_step("streamed response's abort", [this] { _server->abandon_streamed_response(_connection_id, _stream_id); });
    }

    /// Server hook: the peer acknowledged bytes of this stream (Huly QB-86), or QUIC has room for more of it: a producer
    /// parked on `drain()` under the low mark is resumed, at the end of the turn.
    void
    http3_stream_acked() noexcept {
        if (!_stream_live)
            return;
        if (auto stream = _stream.lock())
            stream->notify_drain(static_cast<std::size_t>(_server->streamed_body_pending(_connection_id, _stream_id)));
    }
};

/**
 * @brief CRTP HTTP/3 server bound to a QUIC endpoint.
 *
 * Owns the per-connection HTTP/3 protocol state, the per-stream sessions, and
 * the shared routing engine. Translates QUIC events (connect, stream data,
 * stream/connection close, acknowledgements) into HTTP/3 protocol operations
 * and routed requests, and serializes responses back onto the matching streams.
 * Also implements HTTP/3 graceful shutdown bookkeeping.
 *
 * @tparam Derived     Concrete server type (CRTP), allowing optional user hooks.
 * @tparam SessionType Per-stream session type instantiated for each request.
 */
template <typename Derived, typename SessionType>
class server : public qb::io::async::quic::endpoint {
    friend struct qb::http3::ServerTestPeer;

public:
    using session_type  = SessionType;
    using ContextType   = qb::http::Context<SessionType>;
    using Router        = qb::http::Router<SessionType>;
    using h3_connection = qb::protocol::http3::connection<server<Derived, SessionType>>;

private:
    Router                                                           _router;
    qb::unordered_map<std::uint64_t, std::unique_ptr<h3_connection>> _connections;
    /// A connection's sessions, by stream.
    using connection_sessions = qb::unordered_map<std::uint64_t, std::shared_ptr<SessionType>>;
    /// The sessions of each connection, by its id (Huly QB-1284): a connection's close finds its own.
    qb::unordered_map<std::uint64_t, connection_sessions> _sessions;
    qb::unordered_set<std::uint64_t>                      _shutdown_connections;
    /// The connections closed in the dispatch under way, which the reap destroys (reap_closed_connections()): each listed
    /// once, at its first close told, its engine marked closing (Huly QB-1284). A vector, so a reap reads these entries
    /// alone -- an empty one nothing --, whatever an earlier dispatch closed: a hash table's walk reads every slot it grew.
    /// Each connection has its place here from its beginning: a close asks for no memory.
    std::vector<std::uint64_t> _closed_connections;
    /// The engines of a generation that ended (end_generation()): out of `_connections` at once -- no lookup finds them
    /// --, destroyed by the reap, never under a read.
    std::vector<std::unique_ptr<h3_connection>> _ended_engines;
    /// A generation's end whose allocations failed: nothing of it was done, and the next entry ends it
    /// (pay_owed_generation_end()).
    bool _generation_end_owed = false;
    /// The connections refused for their own streams (ensure_connection()), until their close is told (Huly QB-1287).
    qb::unordered_set<std::uint64_t> _refused_connections;
    bool                             _refusal_unrecorded = false; ///< one there was no memory to record, in this batch (refuse_connection())
    /// Connections sent the shutdown notice that wait for their final GOAWAY (Huly QB-91), and its timer.
    notice_queue                                  _noticed_connections;
    std::unique_ptr<qb::http::detail::loop_timer> _notice_timer;
    /// The drain's deadline lists every connection here: a drain makes the room, and each connection after it its own, for the
    /// deadline asks for no memory (Huly QB-1284).
    std::vector<std::uint64_t> _deadline_room;
    /// What three steps read, counted for the suite's door (ServerTestPeer, Huly QB-1284): a connection's close, the
    /// sessions it cancels; closing(), the marks it reads; a firing of the notice's timer, the entries of the
    /// waiting connections it reads.
    struct step_reads {
        std::uint64_t sessions_at_close = 0;
        std::uint64_t closing_entries   = 0;
        std::uint64_t notice_entries    = 0;
    };
    mutable step_reads            _step_reads;
    qb::http::detail::drain_state _drain;                  ///< drain(), begun once, reported once
    bool                          _drain_aborting = false; ///< The deadline closes what is open
    // >0 while an HTTP/3 read (nghttp3_conn_read_stream2) is on the stack. A request callback
    // reached from that read can synchronously fail a connection — a send larger than the QUIC
    // TX cap makes the backend queue a close and reentrantly deliver dispatch(connection_closed),
    // which schedules the connection into _closed_connections. Erasing (freeing) it while its
    // read is on the stack calls nghttp3_conn_del mid-read (use-after-free), so
    // after_dispatch_events DEFERS the reap while this is >0; dispatch(stream_data) reaps once
    // the outermost read unwinds.
    int _read_depth = 0;
    /// Whether this server lives, read by its sessions (life()).
    std::shared_ptr<bool> _life = std::make_shared<bool>(true);
    /// What listen() started the endpoint with (http3_transport_settings()).
    std::optional<qb::io::quic::settings> _listen_settings;
    /// Asks the transport again for what it refused a connection (settle_refusals()): made with a generation's first
    /// connection, gone with the generation.
    std::unique_ptr<qb::http::detail::refusal_timer> _refusals;
    /// set_request_limits(): `protocol_limits`' defaults, but a body limit of this server's own 64 MiB.
    qb::http::request_limits _request_limits = [] {
        qb::http::request_limits limits;
        limits.max_body_size = 64 * 1024 * 1024;
        return limits;
    }();

    [[nodiscard]] h3_connection *
    connection(std::uint64_t connection_id) noexcept {
        auto it = _connections.find(connection_id);
        return it == _connections.end() ? nullptr : it->second.get();
    }

    /// An owed generation's end (end_generation()), ended now.
    void
    pay_owed_generation_end() noexcept {
        if (_generation_end_owed)
            end_generation();
    }

    /// Room for @p needed ids in all, grown as an insertion grows it.
    static void
    make_room(std::vector<std::uint64_t> &ids, std::size_t needed) {
        if (ids.capacity() < needed)
            ids.reserve(std::max(needed, 2 * ids.capacity()));
    }

    /// Nothing of the connection @p connection_id exists above the transport: recorded refused until its close is told, and
    /// closed. Without the memory to record one, no connection is begun before the batch that brought it ends, whose
    /// events alone may still name it: each is refused in its turn (Huly QB-1284).
    void
    refuse_connection(std::uint64_t connection_id, std::uint64_t app_error_code, std::string_view reason) {
        try {
            _refused_connections.insert(connection_id);
        } catch (std::bad_alloc const &) {
            _refusal_unrecorded = true;
        }
        close_http3_connection(connection_id, app_error_code, reason);
    }

    /// The connection @p connection_id, made at its first event; `nullptr` for one refused. Its own streams -- the
    /// control stream and the two QPACK streams, which the client's transport parameters MUST allow (RFC 9114 §6.2) --
    /// are bound first, by the engine's one table (h3_connection::bind_own_streams()): a client whose credit says it
    /// allows one or two is closed H3_GENERAL_PROTOCOL_ERROR with nothing opened; any other failure of the bind --
    /// nghttp3's refusal, an allocation, the first write, an open refused where the credit established nothing -- is
    /// this side's, H3_INTERNAL_ERROR. Refused either way, the connection never exists for anything above it: not
    /// kept, no session made, what its streams deliver dropped, its `connected` and its close not told to the
    /// application. The refusal is logged as the ALPN refusal beside it is treated -- that one logs nothing of its own
    /// --: one line at the debug level, since a peer chooses its pace. nghttp3 takes no response before the QPACK encoder
    /// stream is bound: a connection is kept once all three are (Huly QB-1287).
    [[nodiscard]] h3_connection *
    ensure_connection(std::uint64_t connection_id) {
        pay_owed_generation_end(); // first: a connection reusing an id of an ended generation gets a fresh engine
        auto it = _connections.find(connection_id);
        if (it != _connections.end()) {
            return it->second.get();
        }
        if (_refused_connections.find(connection_id) != _refused_connections.end()) {
            return nullptr;
        }
        if (_refusal_unrecorded) [[unlikely]] {
            refuse_connection(connection_id, NGHTTP3_H3_INTERNAL_ERROR, "no memory to serve the connection");
            return nullptr;
        }
        // The engine opens this endpoint's own call_scope around the connection's drain: never the no-op of an owner that is
        // no endpoint (Huly QB-1283).
        static_assert(
            std::is_same_v<typename qb::protocol::http3::detail::owner_call_scope<server>::type, qb::io::async::quic::endpoint::call_scope>,
            "the HTTP/3 server's connection drains under its endpoint's call_scope");
        std::unique_ptr<h3_connection>              conn;
        h3_connection                              *ref = nullptr;
        typename h3_connection::own_streams_outcome outcome;
        try {
            if (!_refusals)
                _refusals = std::make_unique<qb::http::detail::refusal_timer>([this]() noexcept { settle_refusals(); });
            // Its places in the lists its end is told by, which nothing refuses then.
            const auto live = _connections.size() + 1;
            make_room(_closed_connections, _closed_connections.size() + live);
            if (_deadline_room.capacity() != 0)
                make_room(_deadline_room, live);
            conn    = std::make_unique<h3_connection>(*this, connection_id, h3_connection::role::server);
            ref     = conn.get();
            outcome = conn->bind_own_streams(this->unidirectional_streams_left(connection_id));
            if (outcome.bound())
                _connections.emplace(connection_id, std::move(conn));
        } catch (std::exception const &failure) { // the engine's own making: nghttp3's allocation, or ours
            outcome = {NGHTTP3_H3_INTERNAL_ERROR, qb::http::detail::reason_text("making its HTTP/3 engine: ", failure.what()), nullptr};
        }
        if (!outcome.bound()) {
            LOG_HTTP_DEBUG("HTTP/3 connection " << connection_id << " refused: its control and QPACK streams: " << outcome.cause);
            conn.reset();
            refuse_connection(connection_id, outcome.close_code,
                              outcome.close_code == NGHTTP3_H3_GENERAL_PROTOCOL_ERROR ? "HTTP/3 control and QPACK streams not allowed"
                                                                                      : "HTTP/3 control and QPACK streams could not be opened");
            return nullptr;
        }
        return ref;
    }

    // A connection that is shutting down closes once no request stream is OPEN — not once the last
    // response has been handed to the transport. "Handed" is not "sent": the QUIC send queue holds
    // whatever the congestion window or the pacer would not let out, and CONNECTION_CLOSE, which
    // neither holds back, overtakes it. Closing as soon as no handler context was left truncated every response
    // wider than one flight, and on a real round trip any response at all (the pacer alone defers
    // the second packet). A request stream stays open until its QUIC stream closes, which the transport reports
    // once the peer has acknowledged the last byte: that is the event to wait for. The GOAWAY is
    // waited for the same way: the close comes once the peer has acknowledged the control stream that
    // carries it, or the client could miss the one frame that says which requests were never processed
    // (Huly QB-91). The close carries H3_NO_ERROR; it carried 0, which is no HTTP/3 code, until 3.3.
    void
    maybe_finish_graceful_shutdown(std::uint64_t connection_id) {
        auto it = _shutdown_connections.find(connection_id);
        if (it == _shutdown_connections.end()) {
            return;
        }
        // Every request stream it accepted, an upload under way included (Huly QB-1284): the connection counts them, so the
        // ask reads one number whatever the server's other connections hold. A session never outlives its stream's state
        // (the session goes first), so the count alone answers.
        if (auto *conn = connection(connection_id); conn && conn->has_open_request_stream()) {
            return;
        }
        if (auto *conn = connection(connection_id); conn && !conn->control_stream_acknowledged()) {
            return; // on_http3_control_stream_acked() calls again
        }
        // Once: several streams can close in one batch of transport events.
        _shutdown_connections.erase(it);
        close_http3_connection(connection_id, NGHTTP3_H3_NO_ERROR, "HTTP/3 graceful shutdown");
    }

    /// Whether @p conn closes in the dispatch under way, its reap to come: the mark its engine holds (Huly QB-1284).
    [[nodiscard]] bool
    closing(h3_connection const &conn) const noexcept {
        ++_step_reads.closing_entries; // one mark
        return conn.closing();
    }

    /// Two of this peer's smoothed round trips, at least 1 ms. Older custom backends keep the aggregate fallback.
    [[nodiscard]] qb::duration
    shutdown_notice_wait(std::uint64_t connection_id) const noexcept {
        auto estimate = this->smoothed_rtt(connection_id);
        if (!estimate) {
            const auto aggregate = this->stats().smoothed_rtt_us;
            const auto limit     = std::chrono::duration_cast<std::chrono::microseconds>(qb::duration::max()).count();
            estimate = aggregate > static_cast<std::uint64_t>(limit)
                           ? qb::duration::max()
                           : std::chrono::duration_cast<qb::duration>(std::chrono::microseconds{static_cast<std::int64_t>(aggregate)});
        }
        const auto rtt   = std::max(*estimate, qb::duration::zero());
        const auto twice = rtt > qb::duration::max() / 2 ? qb::duration::max() : 2 * rtt;
        return std::max<qb::duration>(twice, std::chrono::milliseconds(1));
    }

    /// One step of a graceful shutdown on @p connection_id. The output the transport refused in it is asked again
    /// (settle_refusals()); a connection there is no memory to shut down is closed: nothing else would end it (Huly
    /// QB-1284). Anything else that leaves the step is a handler's, logged.
    template <typename Step>
    void
    shutdown_step(std::uint64_t connection_id, char const *what, Step &&step) noexcept {
        contained_step(what, [&] {
            auto const *conn = connection(connection_id);
            const bool  owed = conn && conn->owes_transport();
            try {
                step();
            } catch (std::bad_alloc const &) {
                conn = connection(connection_id);
                if (!conn || closing(*conn) || (!owed && conn->owes_transport()))
                    return;
                LOG_HTTP_WARN("HTTP/3 server: no memory to shut a connection down; it is closed");
                close_http3_connection(connection_id, NGHTTP3_H3_INTERNAL_ERROR, "no memory to shut the connection down");
            }
        });
    }

    /// The notice's timer, made idle before a first notice is sent.
    void
    make_notice_timer() {
        if (!_notice_timer)
            _notice_timer = std::make_unique<qb::http::detail::loop_timer>(qb::duration::zero(), [this]() noexcept { send_final_goaways(); });
    }

    void
    arm_notice_timer(qb::mono_time now) noexcept {
        if (_noticed_connections.empty()) {
            if (_notice_timer)
                _notice_timer->stop();
            return;
        }
        assert(_notice_timer && "make_notice_timer() comes before a first notice");
        ++_step_reads.notice_entries; // the earliest instant: the queue's first entry
        const auto due = _noticed_connections.next_due();
        // A zero timeout stops loop_timer. An overdue deadline must run on the next loop turn.
        _notice_timer->restart(due <= now ? qb::duration{1} : std::chrono::duration_cast<qb::duration>(due - now));
    }

    /// The connections that have no notice yet, listed in @p out.
    void
    list_unnoticed(std::vector<std::uint64_t> &out) const {
        for (auto const &[connection_id, engine] : _connections) {
            if (_shutdown_connections.find(connection_id) == _shutdown_connections.end() && !_noticed_connections.contains(connection_id)
                && !closing(*engine)) {
                out.push_back(connection_id);
            }
        }
    }

    /// Phase 1 of the shutdown (RFC 9114 section 5.2, Huly QB-91): a GOAWAY naming the largest stream id on each of
    /// @p connection_ids (list_unnoticed()), so that clients stop opening requests and none they opened is lost; the timer
    /// of the final GOAWAY (make_notice_timer()) comes shutdown_notice_wait() later, or at @p cap.
    void
    begin_shutdown_notices(std::vector<std::uint64_t> const &connection_ids, qb::duration cap) noexcept {
        const auto now = qb::mono_now();
        for (auto connection_id : connection_ids) {
            shutdown_step(connection_id, "shutdown notice", [&] {
                auto *conn = connection(connection_id);
                if (!conn || closing(*conn) || _shutdown_connections.find(connection_id) != _shutdown_connections.end())
                    return; // a send before this one closed it, or a handler under one shut it down
                // Queued first: a notice the transport refused still has its final GOAWAY to come, and a close that its send
                // causes takes the connection out.
                const auto wait =
                    std::min({shutdown_notice_wait(connection_id), cap, std::chrono::duration_cast<qb::duration>(qb::mono_time::max() - now)});
                if (_noticed_connections.emplace(connection_id, now + wait) && !conn->submit_shutdown_notice())
                    _noticed_connections.erase(connection_id);
            });
        }
        arm_notice_timer(now);
    }

    /// Phase 2: finalize only peers whose own notice delay elapsed, then rearm the shared timer.
    void
    send_final_goaways() noexcept {
        // A firing reads the peers due at it, in the order of their instants, and the next instant (Huly QB-1284).
        // One at a time: a send can close another peer or start another notice, due later than now.
        const auto now = qb::mono_now();
        while (const auto connection_id = _noticed_connections.take_due(now, _step_reads.notice_entries)) {
            // The GOAWAY's send, and the close it may bring, are calls of the endpoint from a timer: what goes on from
            // one connection's is logged, and the others are still sent.
            shutdown_step(*connection_id, "final GOAWAY", [&] { send_final_goaway(*connection_id); });
        }
        arm_notice_timer(now);
    }

    void
    send_final_goaway(std::uint64_t connection_id) {
        auto *conn = connection(connection_id);
        if (!conn || _shutdown_connections.find(connection_id) != _shutdown_connections.end() || closing(*conn)) {
            return;
        }
        _shutdown_connections.insert(connection_id); // first: a close the GOAWAY's send causes erases it
        (void) conn->shutdown();
        maybe_finish_graceful_shutdown(connection_id);
    }

    void
    drain_deadline_reached() noexcept {
        if (!_drain.pending()) {
            return;
        }
        _drain_aborting = true; // the closes below reap connections: the report is the deadline's
        std::vector<std::uint64_t> connection_ids;
        connection_ids.swap(_deadline_room); // each connection has its place there
        for (auto const &[connection_id, engine] : _connections) {
            if (!closing(*engine)) {
                connection_ids.push_back(connection_id);
            }
        }
        _noticed_connections.clear();
        if (_notice_timer)
            _notice_timer->stop();
        // Each step is a call of the endpoint from the deadline's timer: what a handler under it throws -- the
        // on(connection_closed) hook -- is logged there, and the other connections are still closed, the drain still
        // reported (it went on into this noexcept frame and ended the process).
        for (auto connection_id : connection_ids) {
            contained_step("drain deadline's GOAWAY", [this, connection_id] {
                if (auto *conn = connection(connection_id); conn && _shutdown_connections.find(connection_id) == _shutdown_connections.end()) {
                    _shutdown_connections.insert(connection_id);
                    (void) conn->shutdown(); // the final GOAWAY the notice was waiting for
                }
            });
            contained_step("drain deadline's close",
                           [this, connection_id] { close_http3_connection(connection_id, NGHTTP3_H3_NO_ERROR, "HTTP/3 drain deadline"); });
        }
        _drain_aborting = false;
        LOG_HTTP_WARN("HTTP/3 drain deadline reached: the connections still open are closed.");
        _drain.report(qb::http::drain_outcome::deadline, "HTTP/3");
    }

    /// The session of @p stream_id, if any, marked given up by this side (Huly QB-1288).
    void
    mark_given_up_here(std::uint64_t connection_id, std::uint64_t stream_id) noexcept {
        if (auto own = _sessions.find(connection_id); own != _sessions.end())
            if (auto it = own->second.find(stream_id); it != own->second.end())
                it->second->mark_given_up_here();
    }

    /// The connection the endpoint acts on for @p connection_id: itself, or for 0 the sole connected peer, by the endpoint's
    /// own rule -- a refused one counted (Huly QB-1288), a closed one no more, whether its engine is still held or not (Huly
    /// QB-1380). 0 when there is none or more than one.
    [[nodiscard]] std::uint64_t
    sole_peer(std::uint64_t connection_id) const noexcept {
        return this->connection_for(connection_id);
    }

    /**
     * @brief The client's cancellation of a request -- its RESET_STREAM of its half, its STOP_SENDING alone, or a close
     *        of the stream by a reset this side did not make -- counted once per request (Huly QB-1288), by the rule the
     *        module's HTTP/2 guard keeps (Envoy's shape) and with that guard's two constants: a premature one
     *        (@p premature: the session's premature_cancellation(), read before its context is cancelled -- no work done,
     *        a streamed response its producer still writes being none, within RAPID_RESET_WINDOW_SECONDS) adds to the
     *        connection's count. What this side reset or stopped itself is never the client's: its session's mark is
     *        read at both doors. Past MAX_RAPID_RESETS, with the premature cancellations outnumbering half the requests
     *        dispatched on the connection, the connection is closed at once, as the module closes every HTTP/3
     *        connection error: close_http3_connection(), H3_EXCESSIVE_LOAD (RFC 9114 §8.1, §10.5), after which nothing
     *        more of it is served. No GOAWAY precedes the close, so the client cannot tell which of its requests were
     *        processed, where HTTP/2's GOAWAY tells it. A request that completes licenses one premature cancellation (the
     *        ratio), and one cancelled after the window is not counted.
     */
    void
    count_client_cancellation(std::uint64_t connection_id, bool const premature) {
        if (!premature)
            return;
        auto *conn = connection(connection_id);
        if (!conn)
            return;
        auto &count = conn->cancellations();
        ++count.premature;
        if (conn->close_asked() || count.premature <= ::qb::http2::protocol_limits::MAX_RAPID_RESETS
            || count.premature * 2u <= count.dispatched)
            return;
        // At the debug level, as a refusal of its own streams is logged: a peer chooses its pace (Huly QB-1287).
        LOG_HTTP_DEBUG("HTTP/3 connection " << connection_id << ": excessive premature request cancellations, closed H3_EXCESSIVE_LOAD");
        close_http3_connection(connection_id, NGHTTP3_H3_EXCESSIVE_LOAD, "Excessive premature request cancellations (HTTP/3)");
    }

    [[nodiscard]] std::shared_ptr<SessionType>
    ensure_session(std::uint64_t connection_id, std::uint64_t stream_id) {
        if (auto const *session = find_session(connection_id, stream_id))
            return *session;
        auto session = std::make_shared<SessionType>(static_cast<Derived &>(*this));
        session->bind_http3_stream(connection_id, stream_id);
        _sessions[connection_id].emplace(stream_id, session);
        return session;
    }

    /// The refusal timer's turn: what the transport refused each connection is asked again -- a response that waits for
    /// memory leaves whole once there is some (Huly QB-1284). Nothing here allocates; a connection's turn runs the program's
    /// code, which may end others: the next one is looked up by its id. One refused again, or refused under this very turn,
    /// is told to the timer, which comes back.
    void
    settle_refusals() noexcept {
        std::uint64_t last = 0;
        for (;;) {
            std::uint64_t next = std::numeric_limits<std::uint64_t>::max();
            for (auto const &[connection_id, engine] : _connections) {
                if (connection_id > last && connection_id < next && engine->owes_transport())
                    next = connection_id;
            }
            if (next == std::numeric_limits<std::uint64_t>::max())
                break;
            last = next;
            contained_step("output its transport had refused", [&] { connection(next)->settle(); });
        }
    }

    /**
     * @brief Hand a response, its head or its end, to @p connection_id's connection by @p step.
     * @param had Whether the connection has it, asked when the step throws: a send refused after that is the refusal timer's
     *            to write, and no failure of the response.
     * @return What the step answers; false when the connection is gone.
     * @throws What refused it before the connection had it: nothing was submitted.
     */
    template <typename Step, typename Had>
    [[nodiscard]] bool
    hand_over(std::uint64_t connection_id, Step &&step, Had &&had) {
        auto *conn = connection(connection_id);
        if (!conn)
            return false;
        call_scope call{*this};
        bool       taken = false;
        try {
            taken = step(*conn);
        } catch (...) {
            conn = connection(connection_id);
            if (!conn || !had(*conn))
                throw;
            taken = true;
        }
        call.finish();
        return taken;
    }

    /// @p connection_id's session on @p stream_id, or null.
    [[nodiscard]] std::shared_ptr<SessionType> const *
    find_session(std::uint64_t connection_id, std::uint64_t stream_id) const noexcept {
        const auto own = _sessions.find(connection_id);
        if (own == _sessions.end())
            return nullptr;
        const auto it = own->second.find(stream_id);
        return it == own->second.end() ? nullptr : &it->second;
    }

    /// @p connection_id's session on @p stream_id out of the map, if it is there; the connection's entry stays to
    /// the connection's close.
    void
    erase_session(std::uint64_t connection_id, std::uint64_t stream_id) noexcept {
        if (const auto own = _sessions.find(connection_id); own != _sessions.end())
            own->second.erase(stream_id);
    }

protected:
    /// The QUIC endpoint replaced its backend, or starts it again after its close: the connections it named are over
    /// (end_generation()). `noexcept`, as the endpoint's `set_backend()`: an allocation that fails there leaves the
    /// generation whole and its end owed to the next entry (Huly QB-1284).
    void
    dispatch(qb::io::async::quic::backend_replaced const &) noexcept override {
        end_generation();
    }

    // QUIC event dispatch overrides: translate endpoint events into HTTP/3
    // connection/session lifecycle operations. User-provided `Derived::on(ev)`
    // hooks are invoked when present (detected via `requires`).
    void
    dispatch(qb::io::async::quic::event::connected const &ev) override {
        if (ev.negotiated_alpn != "h3") { // a connection code: H3_REQUEST_CANCELLED cancels a stream (RFC 9114 §8.1, Huly QB-1267)
            // Recorded refused, as a connection refused for its own streams is (ensure_connection()): what the batch still
            // holds of it makes no engine and asks no second close, and its close is not told to the application, which
            // never heard it connected (Huly QB-1288). No engine exists for it yet: one is made at the start, below.
            assert(_connections.find(ev.connection_id) == _connections.end() && "an engine made before the ALPN refusal");
            refuse_connection(ev.connection_id, NGHTTP3_H3_GENERAL_PROTOCOL_ERROR, "HTTP/3 ALPN mismatch");
            return;
        }
        if (!ensure_connection(ev.connection_id)) {
            return; // refused for its own streams, and closed: the application never hears of it (ensure_connection())
        }
        if (_drain.started()) {
            // The server drains: this connection serves nothing. Its GOAWAY, sent before any request stream is
            // read, names stream 0 -- no request was processed, the client may retry every one elsewhere -- and
            // nghttp3 rejects each that comes; the connection closes, H3_NO_ERROR, once the GOAWAY is acknowledged
            // (Huly QB-91).
            shutdown_step(ev.connection_id, "GOAWAY to a connection met while it drains", [&] { send_final_goaway(ev.connection_id); });
        }
        if constexpr (requires(Derived &derived, qb::io::async::quic::event::connected const &e) { derived.on(e); }) {
            static_cast<Derived &>(*this).on(ev);
        }
    }

    void
    dispatch(qb::io::async::quic::event::connection_closed const &ev) override {
        if (ev.connection_id == 0) {
            end_generation(); // the listener's own close: its generation ends with it (end_generation())
        }
        if (_refused_connections.erase(ev.connection_id) != 0
            || (_refusal_unrecorded && ev.connection_id != 0 && !connection(ev.connection_id))) {
            return; // refused (refuse_connection()): nothing above it existed, its close neither
        }
        // The connection's own sessions, found by its id: the close reads them and nothing of the other connections'
        // (Huly QB-1284). Out of the map before the first is cancelled: a cancellation runs the program's code.
        if (auto own = _sessions.find(ev.connection_id); own != _sessions.end()) {
            auto sessions = std::move(own->second);
            _sessions.erase(own);
            for (auto const &[stream_id, session] : sessions) {
                ++_step_reads.sessions_at_close;
                session->cancel_context(qb::http::detail::cancel_cause::session_disconnected);
            }
        }
        if (auto *conn = connection(ev.connection_id); conn && !closing(*conn)) {
            _closed_connections.push_back(ev.connection_id); // its place is there since its beginning
            conn->mark_closing();
        }
        _shutdown_connections.erase(ev.connection_id);
        _noticed_connections.erase(ev.connection_id);
        if constexpr (requires(Derived &derived, qb::io::async::quic::event::connection_closed const &e) { derived.on(e); }) {
            static_cast<Derived &>(*this).on(ev);
        }
    }

    void
    dispatch(qb::io::async::quic::event::stream_data const &ev) override {
        auto *const conn = ensure_connection(ev.connection_id);
        if (!conn) {
            return; // a refused connection's streams: dropped (ensure_connection())
        }
        if (conn->close_asked()) {
            return; // its close asked by this side, told at the end of the batch: nothing more of it read (Huly QB-1288)
        }
        // Guard the read: a request callback reached from nghttp3_conn_read_stream2 can
        // reentrantly close this (or another) connection. While the read is on the stack the
        // erase is deferred (after_dispatch_events becomes a no-op); reap once it unwinds.
        // `*conn` stays valid across the read — _connections holds unique_ptr (heap-stable), so
        // a deferred-but-not-yet-erased connection is not freed here. The RAII guard restores
        // _read_depth on every exit (including an exception escaping read_stream) so a throw
        // cannot wedge the counter ≥1 and leak every future closed connection.
        struct DepthGuard {
            int &d;
            explicit DepthGuard(int &d_) noexcept
                : d(d_) {
                ++d;
            }
            ~DepthGuard() {
                --d;
            }
        };
        {
            DepthGuard guard(_read_depth);
            conn->read_stream(ev.id, ev.payload, ev.fin);
        }
        if (_read_depth == 0) {
            reap_closed_connections();
        }
    }

    void
    dispatch(qb::io::async::quic::event::stream_data_acked const &ev) override {
        if (auto *conn = connection(ev.connection_id)) {
            conn->add_ack_offset(ev.id, ev.bytes); // a shutting-down connection's GOAWAY ACK: on_http3_control_stream_acked
        }
    }

    void
    dispatch(qb::io::async::quic::event::stream_closed const &ev) override {
        // The peer's half of a request stream ended alone (a close of one half, Huly QB-1283) -- its reset, or our own
        // STOP_SENDING. A response that has all it will carry goes on to its end: what of it waits for room in QUIC still
        // leaves, and the stream's whole close, told once the peer has acknowledged it, ends the exchange (Huly QB-1284).
        // Anything less is given up with the peer's reset -- every direction still open is terminated (RFC 9114 §4.1.1).
        bool give_up_ours = false;
        if (ev.one_half && (ev.id & 0x3u) == 0) [[unlikely]] {
            if (auto *conn = connection(ev.connection_id)) {
                if (conn->response_complete(ev.id))
                    return;
                give_up_ours = ev.reason == qb::io::quic::stream_close_reason::reset;
            }
        }
        if (auto const *found = find_session(ev.connection_id, ev.id)) {
            const auto session = *found; // the cancellation runs the program's code
            // Closed by a reset this side did not make -- the client's, or the one its STOP_SENDING drew where the transport
            // does not tell the stop at its receipt --: the client's cancellation (Huly QB-1288), read before the context's
            // answers anything, and told in the stop's words (Huly QB-1367). A stop heard first took the request away then.
            const bool clients =
                ev.reason == qb::io::quic::stream_close_reason::reset && !session->given_up_here(); // sessions: request streams alone
            const bool premature = clients && session->premature_cancellation();
            using qb::http::detail::cancel_cause;
            session->cancel_context(clients ? cancel_cause::request_stopped : cancel_cause::stream_closed, !ev.one_half);
            erase_session(ev.connection_id, ev.id);
            if (clients)
                count_client_cancellation(ev.connection_id, premature);
        }
        // Left open, our half waited for a response nobody would finish -- an incomplete request nobody answers, a
        // handler still working, a streamed response under way --: the peer waited, and the stream never closed, its
        // slot never given back.
        if (give_up_ours && !cancel_http3_response(ev.connection_id, ev.id))
            return; // its reset is owed, and the stream's state alone says so: that goes with the close the reset tells
        // nghttp3 frees a stream only when told, and the per-stream state of the HTTP/3 connection
        // (request, response, body copy) goes with it; until 3.2 nobody told it, and a long-lived
        // connection kept every request it had ever served. The engine asks whether a graceful shutdown can end once
        // the state is gone (on_http3_stream_released()), now or when a close it parks is replayed (Huly QB-1284).
        if (auto *conn = connection(ev.connection_id)) {
            conn->close_stream(ev.id, ev.error_code);
        }
    }

    /**
     * @brief The client's STOP_SENDING on a request stream, at its receipt (`event::peer_stop_sending`, Huly QB-1284):
     *        the client will not read the response, and the request is cancelled now (RFC 9114 §4.1.1), as a request
     *        whose client reset its half is: its context reads cancelled -- a streamed response's producer told, its
     *        next write refused --, and the stream given up the same way, by cancel_http3_response(): nghttp3 writes
     *        nothing more on it and the stream is reset, both directions -- what the client still sends is dropped by
     *        the transport, and the stream's state, a streamed response's queued pieces included, goes with the close
     *        that reset tells. Any other stream of this side: as before. A backend that does not hear the receipt
     *        (`backend::tells_received_stop_sending()`: the native one before ngtcp2 1.24.0) tells nothing of the stop,
     *        and the request is cancelled at the stream's close, as in 3.3.0.
     */
    void
    dispatch(qb::io::async::quic::event::peer_stop_sending const &ev) override {
        // A connection refused, or whose close this side asked: nothing of it is served, its stops included -- the
        // application hears none of them, as it hears nothing else of such a connection (Huly QB-1288).
        if (auto *conn = connection(ev.connection_id); !conn || conn->close_asked())
            return;
        if ((ev.id & 0x3u) == 0) { // a client-initiated bidirectional stream: a request
            if (auto const *found = find_session(ev.connection_id, ev.id)) {
                const auto session = *found; // the cancellation runs the program's code
                // What this side gave up itself is not the client's cancellation, at this door as at the stream's close;
                // read before the cancellation answers anything (Huly QB-1288).
                const bool clients   = !session->given_up_here();
                const bool premature = clients && session->premature_cancellation();
                session->cancel_context(qb::http::detail::cancel_cause::request_stopped);
                erase_session(ev.connection_id, ev.id);
                if (clients)
                    count_client_cancellation(ev.connection_id, premature);
            }
            if (connection(ev.connection_id))
                cancel_http3_response(ev.connection_id, ev.id);
        } else if (auto *conn = connection(ev.connection_id)) {
            static_cast<void>(conn->own_critical_stream_stopped(ev.id)); // its control or QPACK stream: 0x0104 (Huly QB-1287)
        }
        if constexpr (requires(Derived &derived, qb::io::async::quic::event::peer_stop_sending const &e) { derived.on(e); }) {
            static_cast<Derived &>(*this).on(ev);
        }
    }

    void
    after_dispatch_events() override {
        // Defer the reap while an HTTP/3 read is on the stack: this hook runs at the end of
        // EVERY drain_backend_events(), including one re-entered from a send inside
        // nghttp3_conn_read_stream2. Erasing a connection there frees it mid-read (UAF). The
        // outermost dispatch(stream_data) reaps once _read_depth returns to 0.
        if (_read_depth > 0) {
            return;
        }
        _refusal_unrecorded = false; // the batch is over, its closes told
        reap_closed_connections();
    }

    /**
     * @brief The end of a generation of connections: what each of them left goes, as its own close would take it (Huly
     *        QB-1284).
     * @details The QUIC endpoint ends a generation two ways besides each connection's close. Its listener's own close,
     *          connection 0, ends every connection of it: told after each peer's close when the endpoint could queue them,
     *          ALONE when it could not -- an allocation that fails while a failed transport queues them --, and the
     *          endpoint's contract then says every session is cleared by it. A replaced backend ends them too, with no
     *          close told (`dispatch(backend_replaced)`: `set_backend()` on a live endpoint, or a start after a close). Either way
     *          a `listen()` again counts connection ids from 1, and the server kept the old ones' state: a new connection
     *          met the former peer's engine -- its first request failed, H3_STREAM_CREATION_ERROR --, and its close
     *          cancelled the former peer's request. Now every session is cancelled as its own close cancels it, every
     *          engine leaves the map at once -- no lookup finds it, a new connection reusing its id gets a fresh one --
     *          and is destroyed by the reap, never under a read; the graceful shutdown forgets them, its notice timer
     *          stopped. A peer's close told after it finds nothing of its own, and is told to the application once, as
     *          before; `close()`, which tells the listener's close first, cancels the sessions there. Its one allocation
     *          comes before its first effect: when it fails, nothing of the end is done -- the generation is whole --
     *          and the end is owed, paid by the next end -- the start of the next generation, a listen() after a close,
     *          ends it before any connection of it is met -- or by a connection's lookup (ensure_connection()), should
     *          one come without a start.
     */
    void
    end_generation() noexcept {
        try {
            _ended_engines.reserve(_ended_engines.size() + _connections.size());
        } catch (...) {
            _generation_end_owed = true;
            LOG_HTTP_WARN("HTTP/3 server: a generation's end could not be allocated; owed to the next entry");
            return;
        }
        _generation_end_owed = false;
        auto sessions        = std::move(_sessions); // out of the map before the first is cancelled: it runs the program's code
        _sessions.clear();
        for (auto const &[connection_id, own] : sessions)
            for (auto const &[stream_id, session] : own)
                session->cancel_context(qb::http::detail::cancel_cause::session_disconnected);
        _shutdown_connections.clear();
        _noticed_connections.clear();
        if (_notice_timer)
            _notice_timer->stop();
        if (_refusals && !_refusals->asking())
            _refusals.reset();
        // The connections refused for their own streams: a record kept for one of them, its close never told, refused in
        // silence a new connection that reuses its id (Huly QB-1287).
        _refused_connections.clear();
        for (auto &[connection_id, engine] : _connections) {
            engine->mark_closing(); // a turn it asked of the loop writes nothing: its id may be another connection's by then
            _ended_engines.push_back(std::move(engine));
        }
        _connections.clear();
    }

    void
    reap_closed_connections() {
        // The engine listed, by its mark: under its id the map may hold a new generation's by now, unmarked -- the listed
        // one left it for the ended engines destroyed below (end_generation()).
        for (auto connection_id : _closed_connections) {
            if (const auto it = _connections.find(connection_id); it != _connections.end() && it->second->closing())
                _connections.erase(it);
        }
        _closed_connections.clear();
        _ended_engines.clear();
        if (_drain.pending() && !_drain_aborting && _connections.empty()) {
            _drain.report(qb::http::drain_outcome::drained, "HTTP/3");
        }
    }

public:
    server() = default;
    ~server() {
        *_life = false; // first: a session its program keeps past its stream reads nothing of the server from here
        for (auto const &[connection_id, sessions] : _sessions)
            for (auto const &[stream_id, session] : sessions)
                session->server_ended();
    }

    /// Session hook: true while this server lives, false from its destruction on, whoever holds it. A session leaves the
    /// server's table with its stream, and its program may keep it longer than the server (Huly QB-1433).
    [[nodiscard]] std::shared_ptr<bool const>
    life() const noexcept {
        return _life;
    }

    [[nodiscard]] Router &
    router() noexcept {
        return _router;
    }
    [[nodiscard]] Router const &
    router() const noexcept {
        return _router;
    }

    /**
     * @brief Set the limits this server applies to every request it reads (Huly QB-94); 0 in any of them means
     *        no limit of that kind.
     *
     * Same call on the HTTP/1.1, HTTP/2 and dual-stack servers. Read live: a request whose header section
     * begins after the call is judged under the new limits, to its end (Huly QB-1437). A request over a limit is
     * answered on its stream --
     * `414 URI Too Long` for its `:path`, `431 Request Header Fields Too Large` for a field name, a field value
     * or the number of fields of its header or trailer section, `413 Content Too Large` for a declared
     * `content-length` or for DATA that passes the body limit -- then STOP_SENDING with `H3_NO_ERROR` asks the
     * client to stop sending the rest (RFC 9114 §4.1.1); the connection keeps serving. The fields were reset
     * with H3_MESSAGE_ERROR against constants until 3.3. The defaults are `qb::http::protocol_limits`'
     * constants, with a body limit of 64 MiB. nghttp3 bounds a field by itself before these: a QPACK-decoded
     * name past 256 bytes is a connection error. A section past the 1 MiB this server advertises is a section
     * over the limits, answered 431 (Huly QB-1196, QB-1203), which a well-formed request within the defaults never reaches.
     * @param limits The limits.
     */
    void
    set_request_limits(qb::http::request_limits const &limits) noexcept {
        _request_limits = limits;
    }

    /**
     * @brief The limits set_request_limits() set, as given (0 = none).
     */
    [[nodiscard]] qb::http::request_limits const &
    request_limits() const noexcept {
        return _request_limits;
    }

    /**
     * @brief Set the request body limit alone, in bytes; 0 means none (set_request_limits() for the rest).
     * @param value Maximum body size in bytes.
     */
    void
    set_max_body_size(std::size_t value) noexcept {
        _request_limits.max_body_size = value;
    }
    /**
     * @brief Current request body limit, in bytes; 0 when there is none.
     */
    [[nodiscard]] std::size_t
    max_http3_body_size() const noexcept {
        return _request_limits.max_body_size;
    }

    /**
     * @brief Connection hook: the limits of the requests this server reads (Huly QB-94). Public because the
     *        connection detects it through a `requires`-expression.
     */
    [[nodiscard]] qb::http::request_limits const &
    http3_request_limits() const noexcept {
        return _request_limits;
    }

    /**
     * @brief Number of streams the HTTP/3 connections still keep state for, all connections together.
     *
     * Each connection keeps its control and QPACK streams for its whole life and a request stream
     * until that stream closes: the figure follows the requests IN FLIGHT, not the requests served.
     */
    [[nodiscard]] std::size_t
    http3_stream_state_count() const noexcept {
        std::size_t total = 0;
        for (auto const &[_, conn] : _connections) {
            if (conn) {
                total += conn->stream_state_count();
            }
        }
        return total;
    }

    /**
     * @brief Sweep the request streams of every connection once (Huly QB-1304). Reset with `H3_REQUEST_CANCELLED`: a response
     *        its peer has not taken, once nothing of it was handed to QUIC and nothing of it acknowledged for
     *        `qb::http3::constants::STREAM_IDLE_TIMEOUT`; a request not complete, once no octet of its body came for
     *        `STREAM_INCOMPLETE_TIMEOUT`.
     *
     * Each connection's own timer sweeps its streams every `CLEANUP_INTERVAL` while it has some, whoever else calls this.
     * Public as the HTTP/2 session's `http2_sweep_streams()` is: for a test, which steps @p now, and for an application that
     * wants a sweep before the next tick. Neither a request its handler has not answered, nor a streamed response whose
     * producer has nothing to say, is bounded here. A reset cancels nothing the handler still does: the request's context has
     * ended with its answer, a streamed one's producer is told as for any stream that ends.
     *
     * @param now The time of the sweep: the steady clock's (`std::chrono::steady_clock::now()`), or a test's stepped from it,
     *            and never earlier than a previous sweep's, the timers' included: the streams' progress is stamped with it.
     * @return The number of streams reset.
     */
    std::uint32_t
    http3_sweep_streams(std::chrono::steady_clock::time_point now) noexcept {
        std::vector<std::uint64_t> connection_ids; // first, each found again: a reset runs the program's code
        try {
            connection_ids.reserve(_connections.size());
        } catch (...) {
            return 0; // no memory: each connection's timer sweeps it
        }
        for (auto const &[connection_id, engine] : _connections)
            connection_ids.push_back(connection_id);
        std::uint32_t reset = 0;
        for (auto const connection_id : connection_ids) {
            if (auto *conn = connection(connection_id))
                reset +=
                    conn->cleanup_idle_streams(now, qb::http3::constants::STREAM_IDLE_TIMEOUT, qb::http3::constants::STREAM_INCOMPLETE_TIMEOUT);
        }
        return reset;
    }

    /**
     * @brief Start listening for HTTP/3 (QUIC) connections.
     * @param uri       Bind URI (scheme/host/port).
     * @param cert_file Path to the TLS certificate (PEM).
     * @param key_file  Path to the TLS private key (PEM).
     * @return True if the endpoint is now listening, false on failure.
     */
    bool
    listen(qb::io::uri const &uri, std::filesystem::path const &cert_file, std::filesystem::path const &key_file) {
        const auto settings = this->settings();
        if (!qb::io::async::quic::endpoint::listen(uri, cert_file, key_file, {"h3"}))
            return false;
        _listen_settings = settings;
        if (_drain.started())
            (void) this->set_accepting_connections(false);
        return true;
    }

    /**
     * @brief Start listening for HTTP/3 connections from a string URI.
     * @param uri       Bind URI string, parsed into a @c qb::io::uri.
     * @param cert_file Path to the TLS certificate (PEM).
     * @param key_file  Path to the TLS private key (PEM).
     * @return True if the endpoint is now listening, false on failure.
     */
    bool
    listen(std::string const &uri, std::filesystem::path const &cert_file, std::filesystem::path const &key_file) {
        return listen(qb::io::uri(uri), cert_file, key_file);
    }

    /**
     * @brief Begin HTTP/3 graceful shutdown of the connections open now, in two phases (RFC 9114 section 5.2,
     *        Huly QB-91).
     *
     * Each connection is sent the shutdown notice -- a GOAWAY naming the largest stream id: the client stops
     * opening requests, and none it opened is lost -- then, two smoothed round trips later (at least 1 ms), the
     * final GOAWAY naming the first request it has not read: one at or above it is rejected (H3_REQUEST_REJECTED,
     * safe to retry), the others are served. A connection closes, H3_NO_ERROR, once its last request stream has
     * -- after the handler has answered AND the peer has acknowledged the response -- and the peer has
     * acknowledged the GOAWAY. The call returns at once: keep the loop running until they are gone.
     *
     * Unlike drain(), a connection that arrives afterwards is served, and nothing reports the end. Refused the
     * memory it asks for, it throws std::bad_alloc with nothing begun. Until 3.3 the two GOAWAYs went back to back,
     * no round trip left for the requests on their way, and the close carried 0, which is no HTTP/3 code.
     */
    void
    graceful_shutdown() {
        // What asks for memory comes first: refused, it throws with nothing begun. Then one call of the endpoint, never
        // finished, as begin_drain()'s (Huly QB-1284): what a handler under a notice's send throws is logged once every
        // connection has its notice and the notice timer is armed.
        std::vector<std::uint64_t> unnoticed;
        list_unnoticed(unnoticed);
        make_notice_timer();
        const call_scope call{*this};
        begin_shutdown_notices(unnoticed, qb::duration::max());
    }

    /**
     * @brief Drain the server (Huly QB-91): end every connection gracefully, serve none that arrives, and report
     *        when no connection is left or @p deadline came.
     *
     * - Each connection open now shuts down as graceful_shutdown() does: the notice, then -- two smoothed round
     *   trips later, at least 1 ms, at most @p deadline -- the final GOAWAY; it closes once its last request
     *   stream has and its GOAWAY is acknowledged.
     * - The native QUIC listener refuses new Initial packets without allocating a connection or completing a handshake.
     *   A handshake already in progress (or an older custom backend without admission control) serves nothing: its GOAWAY,
     *   sent before any request stream is read, names stream 0 -- no request was processed, the client may retry
     *   every one elsewhere -- every request on it is rejected (H3_REQUEST_REJECTED) without reaching the router,
     *   and it closes, H3_NO_ERROR, once the GOAWAY is acknowledged. The UDP endpoint stays bound until close().
     * - @p on_drained runs once, on the server's loop: with `drain_outcome::drained` when no connection is left,
     *   or with `drain_outcome::deadline` when @p deadline came first -- then each connection still open is sent
     *   its final GOAWAY, unless it was, and closed, H3_NO_ERROR, abandoning its requests. With no connection
     *   open the report comes before drain() returns; a deadline of zero or less ends the drain at once -- the
     *   deadline's own steps, run now. What a handler under a drain's sends and closes throws is logged, from drain()
     *   as from its timers: a drain that has begun throws nothing, one that throws has not begun (Huly QB-1284). Do
     *   not destroy the server from @p on_drained: one instance of the class's contract (`Server`).
     *
     * Same contract as the HTTP/1.1 and HTTP/2 servers' drain().
     * @param deadline   How long the connections have, from now.
     * @param on_drained Told how the drain ended; may be empty.
     * @return False when a drain is already under way: the call changes nothing.
     */
    bool
    drain(qb::duration deadline, std::function<void(qb::http::drain_outcome)> on_drained = {}) {
        if (_drain.started())
            return false;
        return begin_drain(prepare_drain(std::move(on_drained)), deadline);
    }

private:
    template <typename, typename>
    friend class qb::http::dual_stack_server; // drains two servers, or neither when there is no memory for one

    /// What a drain asks memory for, made before anything of it begins (Huly QB-1284).
    struct prepared_drain {
        qb::http::detail::drain_state::prepared drain;
        std::vector<std::uint64_t>              unnoticed; ///< room for each connection
    };
    [[nodiscard]] prepared_drain
    prepare_drain(std::function<void(qb::http::drain_outcome)> on_drained) {
        prepared_drain made{qb::http::detail::drain_state::prepare(std::move(on_drained), [this]() noexcept { drain_deadline_reached(); }), {}};
        made.unnoticed.reserve(_connections.size());
        _deadline_room.reserve(_connections.size() + 1); // never none: from here each connection makes its own
        make_notice_timer();
        return made;
    }

    /// drain(), what it asks memory for made (prepare_drain()).
    bool
    begin_drain(prepared_drain made, qb::duration deadline) {
        if (!_drain.begin(std::move(made.drain), deadline))
            return false; // begun as the callback moved, which is the program's code
        (void) this->set_accepting_connections(false);
        if (_connections.empty()) {
            _drain.report(qb::http::drain_outcome::drained, "HTTP/3");
            return true;
        }
        if (deadline <= qb::duration::zero()) {
            drain_deadline_reached();
            return true;
        }
        // One call of the endpoint, never finished: the drain has begun, and nothing is thrown from here (Huly QB-1284).
        // What a dispatch under a notice's send threw -- the documented on(connection_closed), for a close that send
        // delivered; the memory of the transport's own queue, whose packets it keeps -- is logged as the scope ends, every
        // connection noticed and the timers armed. It went on from drain(), whose caller read a drain that had not begun
        // and could not begin it again.
        const call_scope call{*this};
        list_unnoticed(made.unnoticed);
        begin_shutdown_notices(made.unnoticed, deadline);
        return true;
    }

public:
    /**
     * @brief Whether drain() was called (the drain may be over: see its callback).
     */
    [[nodiscard]] bool
    draining() const noexcept {
        return _drain.started();
    }

    /// The QUIC settings the server listens with, whatever `set_settings()` said since: a connection keeps its output
    /// within their bounds (Huly QB-1284).
    [[nodiscard]] qb::io::quic::settings const &
    http3_transport_settings() const noexcept {
        return _listen_settings ? *_listen_settings : this->settings();
    }

    /**
     * @brief Open a new unidirectional stream on a connection.
     * @param connection_id Target QUIC connection.
     * @return Identifier of the newly opened unidirectional stream.
     * @throws std::runtime_error "Cannot open a QUIC stream on an unknown connection", the QUIC endpoint's rule forwarded:
     *         for a connection never told `connected`, and for one whose close has been told or is being told -- from
     *         the program's own `on(connection_closed)` of that connection too.
     */
    std::uint64_t
    open_http3_unidirectional_stream(std::uint64_t connection_id) {
        return this->open_unidirectional_stream(connection_id).id();
    }

    /**
     * @brief Send raw bytes on a stream.
     * @param connection_id Target QUIC connection.
     * @param stream_id     Target stream.
     * @param data          Payload to write.
     * @param fin           Whether this write closes the stream's write side.
     */
    void
    send_http3_stream_data(std::uint64_t connection_id, std::uint64_t stream_id, std::string_view data, bool fin) {
        this->send_stream_data(connection_id, stream_id, data, fin);
    }

    /**
     * @brief Grant additional flow-control credit to a stream.
     * @param connection_id Target QUIC connection.
     * @param stream_id     Target stream.
     * @param bytes         Extra credit to extend, in bytes.
     */
    void
    extend_http3_stream_credit(std::uint64_t connection_id, std::uint64_t stream_id, std::uint64_t bytes) {
        this->extend_stream_credit(connection_id, stream_id, bytes);
    }

    /**
     * @brief Reset (abort the write side of) a stream.
     * @param connection_id  Target QUIC connection.
     * @param stream_id      Target stream.
     * @param app_error_code Application error code to signal on the stream.
     */
    void
    reset_http3_stream(std::uint64_t connection_id, std::uint64_t stream_id, std::uint64_t app_error_code) {
        reset_stream(connection_id, stream_id, app_error_code);
    }

    /**
     * @brief Request the peer stop sending on a stream (abort the read side).
     * @param connection_id  Target QUIC connection.
     * @param stream_id      Target stream.
     * @param app_error_code Application error code to signal on the stream.
     */
    void
    stop_http3_stream(std::uint64_t connection_id, std::uint64_t stream_id, std::uint64_t app_error_code) {
        stop_stream(connection_id, stream_id, app_error_code);
    }

    /**
     * @brief Close a connection with an application error code.
     * @param connection_id  Target QUIC connection.
     * @param app_error_code Application error code (0 for a clean close).
     * @param reason         Human-readable close reason.
     */
    void
    close_http3_connection(std::uint64_t connection_id, std::uint64_t app_error_code, std::string_view reason) {
        close_connection(connection_id, app_error_code, reason);
    }

    /**
     * @brief The endpoint's close of a connection, hidden by the server's own (Huly QB-1288): once this side asks it --
     *        by this member called on the server, close_http3_connection(), a cut, an ALPN refusal, a connection error
     *        it raises --, nothing more of the connection is served: its close is told at the end of the batch of
     *        transport events, and what the batch still holds of its streams is not read, no request after the
     *        decision dispatched (dispatch(stream_data)). @p connection_id 0 names the sole peer, as the endpoint
     *        resolves it. A close the transport decides itself -- its send queue overflowing, a protocol error it
     *        raises -- is known when told, at the batch's end: what that batch had read of the connection is dispatched.
     */
    void
    close_connection(std::uint64_t connection_id, std::uint64_t application_error_code = 0, std::string_view reason = {}) {
        if (auto *conn = connection(sole_peer(connection_id)))
            conn->mark_close_asked();
        qb::io::async::quic::endpoint::close_connection(connection_id, application_error_code, reason);
    }
    /// The endpoint's close of the listener and of every connection, through the server: from a handler the closes are
    /// told at the end of its batch, and nothing more of any connection is served meanwhile (Huly QB-1288).
    void
    close(std::uint64_t application_error_code = 0, std::string_view reason = {}) {
        for (auto const &[id, conn] : _connections)
            conn->mark_close_asked();
        qb::io::async::quic::endpoint::close(application_error_code, reason);
    }
    /// The QUIC endpoint's reset of a stream, through the server: a stream this side resets is never the client's
    /// cancellation, whatever member asked it (Huly QB-1288). @p connection_id 0 names the sole peer.
    void
    reset_stream(std::uint64_t stream_id, std::uint64_t application_error_code = 0) {
        reset_stream(0, stream_id, application_error_code);
    }
    void
    reset_stream(std::uint64_t connection_id, std::uint64_t stream_id, std::uint64_t application_error_code) {
        mark_given_up_here(sole_peer(connection_id), stream_id); // first: its close may be told under the call
        qb::io::async::quic::endpoint::reset_stream(connection_id, stream_id, application_error_code);
    }
    /// The QUIC endpoint's stop of a stream's reading, through the server: as reset_stream() (Huly QB-1288).
    void
    stop_stream(std::uint64_t stream_id, std::uint64_t application_error_code = 0) {
        stop_stream(0, stream_id, application_error_code);
    }
    void
    stop_stream(std::uint64_t connection_id, std::uint64_t stream_id, std::uint64_t application_error_code) {
        mark_given_up_here(sole_peer(connection_id), stream_id); // first: its close may be told under the call
        qb::io::async::quic::endpoint::stop_stream(connection_id, stream_id, application_error_code);
    }

    /**
     * @brief Protocol callback: stream data acknowledged by the peer.
     *
     * Default no-op; provided as a customization point. The connection calls the three-argument form below when
     * it exists, as it does here.
     */
    void
    on_http3_stream_acked(std::uint64_t, std::uint64_t) {}

    /**
     * @brief Protocol callback: the peer acknowledged `bytes` of `stream_id`'s output (Huly QB-86). A streamed
     *        response's producer parked on `drain()` may resume (session::http3_stream_acked).
     */
    void
    on_http3_stream_acked(std::uint64_t connection_id, std::uint64_t stream_id, std::uint64_t) {
        if (auto const *session = find_session(connection_id, stream_id))
            (*session)->http3_stream_acked();
    }

    /// Protocol callback: QUIC took all that a stream short of room had to write (Huly QB-1284): its producer may go on.
    void
    on_http3_stream_has_room(std::uint64_t connection_id, std::uint64_t stream_id) noexcept {
        if (auto const *session = find_session(connection_id, stream_id))
            (*session)->http3_stream_acked();
    }

    /**
     * @brief Protocol callback: a stream has been closed -- told once nghttp3 has returned, the stream's state still kept.
     *
     * Erases the stream's session, if one is left: the server's own close of a stream (dispatch(stream_closed)) erases it
     * before it closes the stream in the connection. It asks nothing of a graceful shutdown: the stream's state is still
     * there, and on_http3_stream_released() follows once it is gone (Huly QB-1284).
     *
     * @param connection_id Owning QUIC connection.
     * @param stream_id     Closed stream.
     */
    void
    on_http3_stream_closed(std::uint64_t connection_id, std::uint64_t stream_id, std::uint64_t) {
        erase_session(connection_id, stream_id);
    }

    /**
     * @brief Protocol callback: a stream's state left the connection -- its close told or refused by nghttp3, once
     *        nghttp3 has returned -- and nothing of the connection is read after this call (Huly QB-1284).
     *
     * A graceful shutdown ends here at the close of the last request stream it waited for: whoever told that close (the
     * transport at once, or a close the connection parked under one of its calls and replayed as that call unwound), and
     * however the call under which it was told ends.
     *
     * @param connection_id Owning QUIC connection.
     */
    void
    on_http3_stream_released(std::uint64_t connection_id) {
        maybe_finish_graceful_shutdown(connection_id);
    }

    /**
     * @brief Protocol callback: a stream's output buffer has fully drained.
     *
     * Marks the matching session's response as sent. A graceful shutdown is not asked here: the stream is still open --
     * its close, which on_http3_stream_released() follows, comes once the peer has acknowledged the response.
     *
     * @param connection_id Owning QUIC connection.
     * @param stream_id     Drained stream.
     */
    void
    on_http3_stream_output_drained(std::uint64_t connection_id, std::uint64_t stream_id) {
        // Handed after this side asked the connection's close, the response never leaves: it is not told sent, and no
        // POST_RESPONSE_SEND runs for bytes the closing connection drops (Huly QB-1288).
        if (!answer_left(connection_id, stream_id)) {
            return;
        }
        if (auto const *found = find_session(connection_id, stream_id))
            std::shared_ptr<SessionType>{*found}->mark_response_sent(); // on a reference of its own: the call runs the program's hook
    }

    /**
     * @brief Protocol callback: the peer acknowledged control-stream bytes of a connection that is shutting down
     *        (Huly QB-91). Its close may have been waiting for the GOAWAY to arrive (maybe_finish_graceful_shutdown).
     * @param connection_id Owning QUIC connection.
     */
    void
    on_http3_control_stream_acked(std::uint64_t connection_id) {
        maybe_finish_graceful_shutdown(connection_id);
    }

    /**
     * @brief Protocol callback: peer-initiated shutdown notice.
     *
     * Default no-op; provided as a customization point.
     */
    void
    on_http3_shutdown(std::uint64_t, std::uint64_t) {}

    /**
     * @brief Protocol callback: a complete HTTP/3 request was received.
     *
     * Resolves (or creates) the session for the stream, routes the request, and
     * either attaches the produced context or sends a 404 when no route matches.
     *
     * @param connection_id Owning QUIC connection.
     * @param stream_id     Request stream.
     * @param request       Parsed HTTP request (consumed by routing).
     */
    void
    on_http3_request(std::uint64_t connection_id, std::uint64_t stream_id, qb::http::Request request) {
        auto session      = ensure_session(connection_id, stream_id);
        request.stream_id = stream_id;
        session->mark_dispatched(); // counted below the premature cancellations (Huly QB-1288)
        if (auto *conn = connection(connection_id))
            ++conn->cancellations().dispatched;
        session->bind_http3_request_method(request.method());
        // The cookies, as the HTTP/1.1 and HTTP/2 servers parse them; HTTP/3 parsed none (Huly QB-1174). A header the
        // parser refuses is served without cookies.
        try {
            request.parse_cookie_header();
        } catch (std::bad_alloc const &) {
            // Without its cookies the application would judge another request: this stream alone is answered 503 (Huly QB-1284).
            qb::http::Response unavailable(qb::http::status::SERVICE_UNAVAILABLE);
            unavailable.stream_id = stream_id;
            send_response(connection_id, stream_id, unavailable);
            return;
        } catch (const std::exception &e) {
            LOG_HTTP_WARN("Failed to parse Cookie header: " << e.what());
        } catch (...) {
            LOG_HTTP_WARN("Failed to parse Cookie header: unknown exception");
        }
        std::shared_ptr<ContextType> context;
        try { // the stream alone: left to nghttp3's callback, it ended the connection with its every request (Huly QB-1284)
            context = _router.route(session, std::move(request));
        } catch (const std::exception &e) {
            LOG_HTTP_ERROR("HTTP/3 request handling threw on stream " << stream_id << ": " << e.what());
            cancel_http3_response(connection_id, stream_id); // its session ends as the stream closes
            return;
        } catch (...) {
            LOG_HTTP_ERROR("HTTP/3 request handling threw an unknown exception on stream " << stream_id);
            cancel_http3_response(connection_id, stream_id);
            return;
        }
        if (!context) {
            qb::http::Response not_found(qb::http::status::NOT_FOUND);
            not_found.stream_id = stream_id;
            send_response(connection_id, stream_id, not_found);
            return;
        }
        session->attach_context(context);
    }

    /**
     * @brief Encode and submit an HTTP response onto a stream.
     *
     * On submission failure the stream is reset with H3_REQUEST_CANCELLED, a response abandoned (RFC 9114 §4.1.1;
     * H3_MESSAGE_ERROR, a malformed request's code, until Huly QB-1241); a close it tells asks the graceful shutdown itself.
     * What the transport refuses of a response the connection has -- its memory -- is written on the server's next turns
     * (Huly QB-1284): the response leaves whole, and is not the caller's any more.
     *
     * @param connection_id Owning QUIC connection.
     * @param stream_id     Target stream.
     * @param response      Response to encode and send.
     * @return True if the response was submitted; false if the stream was reset, or has closed -- nothing of the response is
     *         kept then (Huly QB-1305) --, the connection is gone, or the stream had a response, which goes on: it was reset,
     *         and an answer that had left was taken back.
     * @throws What refused the response its memory before the connection had it: nothing was submitted, the stream is as it
     *         was, and the caller may answer it again. Or what a handler threw under the sends of one it has
     *         (response_submitted() tells): answered again, that stream refuses the second.
     */
    bool
    send_response(std::uint64_t connection_id, std::uint64_t stream_id, qb::http::Response const &response) {
        // Lookup-only, NOT ensure_connection(): if the connection was reaped (peer closed) before the
        // app produced its response, drop the response. Resurrecting it via create-if-absent would
        // emplace a dead entry and bind_local_streams() on a nonexistent QUIC connection (a zombie
        // that never reaps), or open control streams on whichever connection now holds that id.
        if (hand_over(
                connection_id, [&](h3_connection &conn) { return conn.submit_response(stream_id, response); },
                [&](h3_connection &conn) { return conn.response_submitted(stream_id); }))
            return true;
        if (!response_submitted(connection_id, stream_id)) // a second answer is refused, and the first goes on, as on HTTP/2
            cancel_http3_response(connection_id, stream_id);
        return false;
    }

    /// Whether @p stream_id was answered: the connection has its response, or had it.
    [[nodiscard]] bool
    response_submitted(std::uint64_t connection_id, std::uint64_t stream_id) const noexcept {
        const auto it = _connections.find(connection_id);
        return it != _connections.end() && it->second->response_submitted(stream_id);
    }

    /**
     * @brief Begin a streamed response on a stream (Huly QB-86; session::stream_head): its header section leaves now,
     *        the body follows through write_streamed_body(). A head the connection refuses resets the stream,
     *        H3_REQUEST_CANCELLED, as a response it cannot submit is.
     * @return True once the head is submitted; false when the connection is gone or the head was refused.
     * @throws What refused it when that was memory, the stream reset too: the producer hears it from begin_stream().
     */
    bool
    begin_streamed_response(std::uint64_t connection_id, std::uint64_t stream_id, qb::http::Response const &response) {
        try {
            if (hand_over(
                    connection_id, [&](h3_connection &conn) { return conn.begin_streamed_response(stream_id, response); },
                    [&](h3_connection &conn) { return conn.response_submitted(stream_id); }))
                return true;
        } catch (...) {
            if (!response_submitted(connection_id, stream_id))
                cancel_http3_response(connection_id, stream_id);
            throw;
        }
        if (!response_submitted(connection_id, stream_id))
            cancel_http3_response(connection_id, stream_id);
        return false;
    }

    /// Append a piece to a streamed response (Huly QB-86): handed to nghttp3, sent as the stream's credit allows. The
    /// bytes taken are added to @p taken, when given, before any of them is sent; what the transport refuses of them is the
    /// server's to write, on its next turns. It throws what refused the piece its memory, nothing of it taken, and what a
    /// handler threw under the sends.
    bool
    write_streamed_body(std::uint64_t connection_id, std::uint64_t stream_id, std::string_view bytes, std::uint64_t *taken = nullptr) {
        std::uint64_t  own    = 0;
        std::uint64_t &count  = taken ? *taken : own;
        const auto     before = count;
        return hand_over(
            connection_id, [&](h3_connection &conn) { return conn.write_streamed_body(stream_id, bytes, &count); },
            [&](h3_connection &) { return bytes.empty() || count != before; });
    }

    /**
     * @brief End a streamed response (Huly QB-86): the trailer section of `final_response` when it has one, then FIN
     *        after the pieces still waiting. A trailer section the connection refuses resets the stream,
     *        H3_REQUEST_CANCELLED: the message cannot be completed as the producer asked. So does its memory refused.
     */
    bool
    end_streamed_response(std::uint64_t connection_id, std::uint64_t stream_id, qb::http::Response const *final_response) {
        const auto ended = [&](h3_connection &conn) {
            return conn.streamed_response_ended(stream_id);
        };
        try {
            if (hand_over(connection_id, [&](h3_connection &conn) { return conn.end_streamed_response(stream_id, final_response); }, ended))
                return true;
        } catch (...) {
            if (auto *conn = connection(connection_id); conn && ended(*conn))
                throw; // a handler's, under the sends of an end that was taken
            LOG_HTTP_WARN("HTTP/3 server: a streamed response could not be ended; its stream is reset");
        }
        cancel_http3_response(connection_id, stream_id);
        return false;
    }

    /**
     * @brief Give up a response whatever it reached (Huly QB-1283): nghttp3's write of the stream shut first, as
     *        abandon_streamed_response() shuts it -- what nghttp3 still held for it is never handed to a reset stream --,
     *        then the stream reset, H3_REQUEST_CANCELLED; the connection serves on.
     * @details The reset is the one word the client has of its request's end: refused its memory, it is asked again on the
     *          server's next turns (Huly QB-1284).
     * @return Whether nothing of it is owed: the reset left, or the connection is gone.
     */
    bool
    cancel_http3_response(std::uint64_t connection_id, std::uint64_t stream_id) noexcept {
        auto *conn = connection(connection_id);
        return !conn || conn->cancel_response(stream_id);
    }

    /// Give up a streamed response (Huly QB-86): the stream is reset, H3_REQUEST_CANCELLED; the connection serves on.
    void
    abandon_streamed_response(std::uint64_t connection_id, std::uint64_t stream_id) noexcept {
        auto *conn = connection(connection_id);
        if (!conn || !conn->abandon_streamed_response(stream_id)) {
            return;
        }
        cancel_http3_response(connection_id, stream_id);
    }

    /// Protocol callback: the transport refused a connection's send, or a reset -- it threw, nothing of it taken --, and no
    /// event may ever come to ask again: the refusal timer does, from the server's next turn on (Huly QB-1284).
    void
    on_http3_transport_refused() noexcept {
        if (_refusals)
            _refusals->refused();
    }

    /// Whether QUIC has the whole answer of @p stream_id, its end included (connection::answer_left()).
    [[nodiscard]] bool
    answer_left(std::uint64_t connection_id, std::uint64_t stream_id) const noexcept {
        const auto it = _connections.find(connection_id);
        return it != _connections.end() && it->second->answer_left(stream_id);
    }

    /// Whether QUIC has no room for more of @p stream_id now (Huly QB-1284): its producer is told to wait, whatever little
    /// it wrote.
    [[nodiscard]] bool
    streamed_body_held_back(std::uint64_t connection_id, std::uint64_t stream_id) const noexcept {
        const auto it = _connections.find(connection_id);
        return it != _connections.end() && it->second->held_back(stream_id);
    }

    /// The bytes of a streamed response the peer has not acknowledged (Huly QB-86); 0 for any other stream.
    [[nodiscard]] std::uint64_t
    streamed_body_pending(std::uint64_t connection_id, std::uint64_t stream_id) const noexcept {
        const auto it = _connections.find(connection_id);
        return it != _connections.end() && it->second ? it->second->streamed_body_pending(stream_id) : 0;
    }
};

} // namespace internal

/**
 * @brief CRTP helper exposing the session/server templates for a user type.
 *
 * Lets a user-defined @p Derived type select the HTTP/3 session and server base
 * classes via convenient member aliases.
 *
 * @tparam Derived User type deriving the HTTP/3 server or session.
 */
template <typename Derived>
struct use {
    /// HTTP/3 session base bound to @p Derived and the given server handler.
    template <typename ServerHandler>
    using session = internal::session<Derived, ServerHandler>;

    /// HTTP/3 server base bound to @p Derived and the given session type.
    template <typename SessionType>
    using server = internal::server<Derived, SessionType>;
};

template <typename SessionType>
class Server;

/**
 * @brief Default HTTP/3 session used by @ref Server when none is supplied.
 */
class DefaultSession : public qb::http3::use<DefaultSession>::session<Server<DefaultSession>> {
public:
    using Base = qb::http3::use<DefaultSession>::session<Server<DefaultSession>>;

    explicit DefaultSession(Server<DefaultSession> &server)
        : Base(server) {}
};

/**
 * @brief Ready-to-use HTTP/3 server.
 *
 * A server is not destroyed from inside its own handlers, hooks, middleware, cancel or completion callbacks, nor from
 * a session type's constructor or destructor: stop it and let the call return, or hand its destruction to
 * `qb::io::async::defer()`. What happens otherwise is undefined, as it was in 3.3.0 -- an HTTP/3 server's QUIC endpoint
 * refuses with a line on stderr if control reaches it, and nothing promises it does. `std::exit()` from any of them is
 * legal: the process exits (Huly QB-1284).
 *
 * @tparam SessionType Per-stream session type (defaults to @ref DefaultSession).
 */
template <typename SessionType = DefaultSession>
class Server : public qb::http3::internal::server<Server<SessionType>, SessionType> {
public:
    using Session = SessionType;
    Server()      = default;
};

/**
 * @brief Construct a default-configured HTTP/3 server.
 * @tparam Session Per-stream session type (defaults to @ref DefaultSession).
 * @return Owning pointer to a new @ref Server instance.
 */
template <typename Session = DefaultSession>
[[nodiscard]] std::unique_ptr<Server<Session>>
make_server() {
    return std::make_unique<Server<Session>>();
}

/// Convenience lowercase alias for @ref Server.
template <typename Session = DefaultSession>
using server = Server<Session>;

} // namespace qb::http3
