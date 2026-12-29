/**
 * @file qbm/http/1.1/http.h
 * @brief HTTP/1.1 server and client implementation for qb-io framework
 *
 * This file provides a comprehensive HTTP/1.1 server and client implementation
 * built on top of the qb-io asynchronous framework. It includes:
 *
 * - Complete HTTP/1.1 protocol support with request/response handling
 * - Asynchronous and synchronous client implementations
 * - Full-featured HTTP server with routing capabilities
 * - Session management with timeout handling
 * - Content compression/decompression support (with zlib)
 * - SSL/TLS support for secure HTTPS connections
 * - Event-driven architecture for high performance
 * - Template-based extensibility for custom session types
 *
 * @code
 * // Example HTTP/1.1 server usage:
 * auto server = qb::http::make_server();
 * server->router().get("/api/data", [](auto ctx) {
 *     ctx->json(qb::json{{"message", "Hello HTTP/1.1!"}}); // sets the body and its type, and completes the request
 * });
 * if (server->listen(qb::io::uri("http://0.0.0.0:8080"))) // a numeric address: binds, and starts accepting
 *     qb::io::async::run();
 * @endcode
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#pragma once
#ifdef QB_HAS_COMPRESSION
#include <qb/io/compression.h>
#endif
#include <qb/string.h> // the event's message: a fixed inline string, so the event stays trivially copyable
#include <cctype>
#include <concepts>
#include <cstddef>
#include <deque>
#include <memory>
#include <optional>
#include <string_view>
#include <system_error>
#include <type_traits>
#include <utility>
#include "../coro.h"
#include "../detail/client_callback.h"
#include "../detail/drain.h"
#include "../detail/server_tls.h"
#include "../logger.h"
#include "../origin.h"
#include "../routing.h"
#include "./protocol/client.h"
#include "./protocol/server.h"

namespace qb::http {
/**
 * @brief Event types for HTTP session
 *
 * Contains event structures used in the HTTP event-driven architecture.
 * These events facilitate non-blocking I/O operations and session management.
 * The event system enables asynchronous handling of HTTP sessions, allowing
 * the server to process multiple connections simultaneously.
 */
namespace event {
/**
 * @brief End-of-stream event
 *
 * Triggered when all buffered data has been sent.
 * Usually indicates that a response has been fully transmitted.
 * This event allows the application to perform actions once transmission
 * is complete, such as cleaning up resources or initiating follow-up actions.
 */
struct eos {};

/**
 * @brief Disconnection event
 *
 * Triggered when a session is disconnected.
 * Contains the reason for disconnection from DisconnectedReason enum.
 * Applications can use this event to properly handle session termination,
 * such as logging, cleanup, or attempting reconnection when appropriate.
 * A reason of 0 is `DisconnectedReason::ByUser` and also the peer's end of the connection (qb-io's reason for a peer
 * that closed it, cleanly or not): `error_code` tells them apart -- empty for a clean end, the system's error for a reset,
 * a write the socket refused, the event loop's kill of the connection, and over TLS `qb::io::ssl::error::stream_truncated`
 * for a stream ended without close_notify or OpenSSL's error ("qb.ssl") for a TLS failure (Huly QB-1284).
 */
struct disconnected {
    int             reason;       ///< Disconnection reason code
    std::error_code error_code{}; ///< The error the connection ended with, as qb-io told it; empty when none (Huly QB-1284)
    /// qb-io's message of that end -- OpenSSL's reason for a TLS failure, then the certificate verification's own; empty
    /// when none. A fixed inline string, so that the event stays trivially copyable and trivially destructible, as it was
    /// in 3.3.0: an application event may carry it where qb requires that. 191 characters: the longest message measured
    /// is 140 (OpenSSL 4.1.0 and 3.5.9: a reason of 69, ": ", a verification error of 69; 3.0.13 not measured). A longer
    /// one is truncated to 191, never refused, and the copy does not throw (`qb::string::assign`).
    qb::string<191> message{};
};
static_assert(std::is_trivially_copyable_v<disconnected> && std::is_trivially_destructible_v<disconnected>,
              "qb::http::event::disconnected is an event: an application event that carries it must stay trivially "
              "copyable and trivially destructible, as in 3.3.0 (qb requires it of a QoS-0 event)");

/**
 * @brief Request event
 *
 * Triggered when a complete HTTP request is received.
 * Indicates that the request is ready for processing.
 * This event allows the application to handle incoming requests
 * in an asynchronous manner, without blocking while waiting for requests.
 */
struct request {};

/**
 * @brief Timeout event
 *
 * Triggered when a session times out due to inactivity.
 * Used to clean up resources for idle connections.
 * Timeouts help prevent resource leaks when clients disconnect
 * without properly closing the connection.
 */
struct timeout {};
} // namespace event

namespace detail {
/**
 * @brief The reason a server session tells for the end of its connection (Huly QB-1284). The close that follows its
 *        last response (@p closing) is told `ResponseTransmitted` -- the whole response written to the socket, which is
 *        all a server can know: a peer that reset after reading part of what the sockets held is told so too -- or
 *        `ServerDraining` for the drain's own close (@p drain_cut), when its end is the peer's (@p reason 0) with no
 *        error, or with one once nothing was left to write (@p pending 0: the loop's kill after the last octet was
 *        written). An error that ended it while the response was still being written keeps the peer's end, 0. Any other
 *        end keeps @p reason.
 */
[[nodiscard]] constexpr int
closing_reason(bool closing, bool drain_cut, int reason, bool error, std::size_t pending) noexcept {
    if (closing && reason == 0 && (!error || pending == 0))
        return drain_cut ? DisconnectedReason::ServerDraining : DisconnectedReason::ResponseTransmitted;
    return reason;
}

/**
 * @brief qb-io's end of a connection as the module's event (Huly QB-1284): its reason, its error and its message,
 *        forwarded whole. The one conversion every site that tells a derived class uses -- the HTTP/1.1 session, the
 *        HTTP/1.1 and HTTP/2 listeners -- so that none keeps a field list of its own.
 */
[[nodiscard]] inline qb::http::event::disconnected
forwarded_disconnection(qb::io::async::event::disconnected const &told) noexcept {
    return qb::http::event::disconnected{told.reason, told.error_code, told.message};
}

/// Has each session a server still holds hear, through @p tell, that the server ends: qb-io ends with it one the program keeps,
/// without an event of its own (Huly QB-1433). A copy of a server holds the sessions of its source, whose server lives: it tells
/// them nothing.
template <typename Derived, typename Handler, typename Tell>
void
tell_server_end(Handler &handler, Tell const &tell) noexcept {
    const volatile void *const ending = (Derived *) std::addressof(handler); // an address alone: Derived has ended
    for (auto const &[id, session] : handler.sessions())
        if (session && static_cast<const volatile void *>(std::addressof(session->server())) == ending)
            tell(*session);
}
} // namespace detail

namespace internal {
/**
 * @brief Base HTTP session implementation
 * @tparam Derived Derived class type (CRTP pattern)
 * @tparam Transport Transport layer type
 * @tparam TProtocol Protocol template type
 * @tparam Handler Handler type
 *
 * Implements core HTTP session functionality for both client and
 * server side. Handles request processing, timeouts, and transmission.
 */
template <typename Derived, typename Transport, template <typename T> typename TProtocol, typename Handler>
class session
    : public qb::io::async::tcp::client<session<Derived, Transport, TProtocol, Handler>, Transport, Handler>
    , public qb::io::use<session<Derived, Transport, TProtocol, Handler>>::timeout
    , public std::enable_shared_from_this<Derived> {
public:
    using Protocol    = TProtocol<session<Derived, Transport, TProtocol, Handler>>;
    using string_type = typename Protocol::string_type;
    /// The session's inactivity timer (`setTimeout()`), named for qb-io: `io_handler::extractSession()` stops this one,
    /// so that a `use<S>::timeout` a session type keeps of its own is not taken for it -- that one was stopped, and this
    /// one left to time out a session held past its extraction (Huly QB-1248).
    using inactivity_timer_t = qb::io::async::with_timeout<session<Derived, Transport, TProtocol, Handler>>;

private:
    friend qb::io::async::io<session>;
    friend class qb::io::async::io_handler<Handler, Derived>;
    // The detector is befriended whole (Huly QB-1182). io<> probes this base for pending_write, eos and disconnected,
    // but io_handler::extractSession() probes the session it registered -- the concrete type deriving from this one --
    // for extracted: befriended for `session` alone, that handler was invisible there, and no extraction of an
    // HTTP/1.1 session ran it. Befriended whole, the detector sees every on() of this session from a probe on any
    // type, a session registered as a class deriving from the concrete one included.
    template <typename, typename, typename...>
    friend struct ::has_method_on;
    friend Protocol;
    friend qb::io::async::with_timeout<session>;

    using ContextType = Context<Derived>;

    std::shared_ptr<ContextType> _context{};
    std::deque<Request>          _pending_requests{};
    std::optional<Response>      _ready_response{};
    qb::http::method             _active_request_method{qb::http::method::GET};
    bool                         _active_should_keep_alive{false};
    bool                         _keep_alive{false}; ///< Application override for persistent connections
    std::size_t                  _max_pipelined_requests{128};
    std::size_t                  _queued_octets{0}; ///< The octets the queued requests hold (queue_request(), Huly QB-1280)
    int  _refusal_status{0}; ///< The answer owed to a request the parser refused (a limit, a target, Host) once the ones before it are answered
    bool _closing{false};    ///< The connection's last response is published: the io closes once it is delivered
    bool _draining{false};   ///< The server drains (http1_begin_drain()): the last request received is answered `close`
    bool _drain_cut{false};  ///< Closed by the drain while idle: it reports DisconnectedReason::ServerDraining
    bool _reading_held{false}; ///< The queue passed its bound: the session suspended its reading until it drains (queue_request())
    /// Why the connection is this session's no more -- it ended, or an extraction took it --, once it is. A request whose handler
    /// was still running then is not the session's yet: start_request() cancels it, as HTTP/2 does (Huly QB-1402).
    std::optional<qb::http::detail::cancel_cause> _connection_left{};
    /// The active context's incremental body while its head is out and its end() is not (Huly QB-86). Weak: the
    /// producer owns the stream; a stream dropped without end() aborts, which reaches stream_abort().
    std::weak_ptr<ResponseStream<Derived>> _stream{};
    std::size_t                            _stream_high_watermark{qb::http::default_stream_high_watermark};
    bool                                   _stream_live{false}; ///< a streamed head is out and its end() is not: eos does not end the response
    /// The original HTTP/1.1 protocol. An in-place WebSocket upgrade participates through its cold drain hook;
    /// a transport extracted to another owner is no longer this server's.
    qb::io::async::IProtocol const *_http_protocol{nullptr};

    /// The connection's last response is published: the io closes once it is delivered -- after the peer, at most the
    /// session's linger() later (qb-io close_after_deliver(), Huly QB-1089) -- so a peer still sending, a refused
    /// upload's included, reads it before the close; disconnect() at its eos closed at once, which a peer still
    /// sending turns into a reset that can destroy the response before it is read (Huly QB-168). What the peer
    /// sends meanwhile is not read.
    void
    close_after_response() noexcept {
        _closing = true;
        this->close_after_deliver();
    }

    /// A live stream ends with the connection: its producer is told (Huly QB-86).
    void
    cancel_live_stream() noexcept {
        if (!_stream_live)
            return;
        _stream_live    = false;
        const auto live = std::exchange(_stream, {}); // out of the session first: a stream begun as this one ends stays its own
        if (auto stream = live.lock())
            stream->cancel();
    }

    /// Whether a request follows the one being answered: bytes past its own in the input while the protocol hands it
    /// over, a message begun afterwards -- a chunked body leaves no byte there (Protocol::request_follows(), Huly QB-1280).
    [[nodiscard]] bool
    another_request_buffered() noexcept {
        return static_cast<Protocol const *>(_http_protocol)->request_follows(this->in().size());
    }

    void
    prepare_response_for_active_request(Response &response) {
        if (qb::http::detail::names_connection_option(response, "close")) {
            _active_should_keep_alive = false;
        }
        // The server drains (Huly QB-167): the answer to the last request received -- none queued behind it, none
        // being read -- closes the connection. A request still arriving keeps it open until it is answered in turn,
        // or the drain's deadline.
        if (_draining && _pending_requests.empty() && !another_request_buffered()) [[unlikely]] {
            _active_should_keep_alive = false;
        }

        if (_active_request_method == qb::http::method::HEAD) {
            qb::http::detail::keep_the_head_of(response);
        }

        // What becomes of the connection is said beside the options a handler wrote in the Connection field (RFC 9112 §9.3, §9.6;
        // Huly QB-1280); a 1xx, which ends no exchange, says nothing of it.
        if (response.status().code() < 200) [[unlikely]]
            return;
        if (!_active_should_keep_alive) {
            qb::http::detail::add_connection_option(response, "close");
        } else if (_context && _context->request().major_version == 1 && _context->request().minor_version == 0) {
            qb::http::detail::add_connection_option(response, "keep-alive");
        }
    }

    void
    drain_ready_response() {
        if (!_context || !_ready_response) {
            return;
        }
        // Serializing the response (*this << response) can throw (oversized
        // response, invalid header). This is reached synchronously from
        // start_request AND asynchronously from send_response (a coroutine/
        // callback completion) — both noexcept contexts. Contain a throw so
        // it cannot escape the noexcept boundary and call std::terminate.
        try {
            auto response = std::move(*_ready_response);
            _ready_response.reset();
            prepare_response_for_active_request(response);
            if (_active_request_method == qb::http::method::HEAD)
                *this << MessageHead{response}; // the header section only: no body, no last-chunk
            else
                *this << response;
            this->updateTimeout();
            if (!_active_should_keep_alive)
                close_after_response();
        } catch (const std::exception &e) {
            LOG_HTTP_ERROR_PA(this->id(), "HTTP/1.1 response send threw: " << e.what());
            end_session(DisconnectedReason::ServerError);
        } catch (...) {
            LOG_HTTP_ERROR_PA(this->id(), "HTTP/1.1 response send threw an unknown exception");
            end_session(DisconnectedReason::ServerError);
        }
    }

    void
    start_request(Request &&request) {
        // Runs synchronously from the protocol's noexcept onMessage (and eos event). Routing — a Context, path parameters, lifecycle hooks, the
        // handler chain — and serializing the response can each throw: contained here, a throw fails the connection rather than reach
        // std::terminate through noexcept. The keep-alive override fills a silence: it keeps no request with a Connection or a Proxy-Connection
        // field (the parser reads both; `close` in either ends the connection, RFC 9112 §9.6), nor one with a Transfer-Encoding (§6.1).
        try {
            _active_request_method    = request.method();
            _active_should_keep_alive = request.keep_alive;
            if (!request.keep_alive && _keep_alive && !request.has_header("Connection") && !request.has_header("Proxy-Connection")) [[unlikely]]
                _active_should_keep_alive = !request.has_header("Transfer-Encoding"); // HTTP/1.0 alone gets here: faulty framing (QB-1248)
            _ready_response.reset();

            auto context = this->server().router().route(this->shared_from_this(), std::move(request));
            if (!context) {
                LOG_HTTP_WARN_PA(this->id(), "HTTP/1.1 request not routed, disconnecting.");
                end_session(DisconnectedReason::Undefined);
                return;
            }

            if (_connection_left) [[unlikely]] {    // under the handler: nothing answers the request any more (Huly QB-1402)
                context->cancel(*_connection_left); // a no-op for one it answered or suppressed
                _ready_response.reset();
                return;
            }
            _context = std::move(context);
            drain_ready_response();
        } catch (const std::exception &e) {
            LOG_HTTP_ERROR_PA(this->id(), "HTTP/1.1 request handling threw: " << e.what());
            end_session(DisconnectedReason::Undefined);
        } catch (...) {
            LOG_HTTP_ERROR_PA(this->id(), "HTTP/1.1 request handling threw an unknown exception");
            end_session(DisconnectedReason::Undefined);
        }
    }

    /// Answers the request the parser refused (http1_refuse_request()): its status, an empty body,
    /// `Connection: close`. on(eos) closes the connection once it is written.
    void
    send_refusal() {
        const qb::http::Status status{_refusal_status};
        _refusal_status = 0;
        try {
            Response response{status};
            response.set_header("Connection", "close");
            _active_request_method    = qb::http::method::GET; // the answer carries no body either way
            _active_should_keep_alive = false;
            _ready_response.reset();
            *this << response;
            this->updateTimeout();
            close_after_response();
        } catch (const std::exception &e) {
            LOG_HTTP_ERROR_PA(this->id(), "HTTP/1.1 refusal send threw: " << e.what());
            end_session(DisconnectedReason::ServerError);
        } catch (...) {
            LOG_HTTP_ERROR_PA(this->id(), "HTTP/1.1 refusal send threw an unknown exception");
            end_session(DisconnectedReason::ServerError);
        }
    }

    void
    start_next_request_if_possible() {
        if (_context) {
            return;
        }
        if (_pending_requests.empty()) {
            if (_refusal_status != 0) [[unlikely]]
                send_refusal(); // every request received before the refused one is answered
            return;
        }
        start_request(dequeue_request());
    }

    /// Queues @p request behind the one being answered: what it holds (Protocol::held_octets()) joins the queue's count, and
    /// past the queue's bound (Protocol::queue_bound()) the session suspends its reading (qb-io's pause_reading()) -- this
    /// request is the last of its read pass, what the input buffer holds waits unframed, and the connection is read no more
    /// until the queue has drained (Huly QB-1280). Each request queued past the bound suspends it, so that a
    /// resume_reading() a handler made meanwhile lets one request in, not a queue without a bound. Throws what the queue's
    /// allocation throws, the count unchanged.
    void
    queue_request(Request &&request) {
        const auto octets = Protocol::held_octets(request);
        _pending_requests.emplace_back(std::move(request));
        _queued_octets += octets;
        if (_queued_octets > static_cast<Protocol const *>(_http_protocol)->queue_bound()) [[unlikely]] {
            _reading_held = true;
            this->pause_reading();
        }
    }

    /// The first request queued, what it holds taken off the count; with the last one, the reading the queue suspended
    /// resumes (qb-io's resume_reading(): the loop frames what the input buffer holds, then reads the connection). The
    /// suspension is one state of the session: a pause_reading() a handler made under the queue's ends with it.
    [[nodiscard]] Request
    dequeue_request() {
        _queued_octets -= Protocol::held_octets(_pending_requests.front());
        auto request = std::move(_pending_requests.front());
        _pending_requests.pop_front();
        if (_pending_requests.empty() && std::exchange(_reading_held, false))
            this->resume_reading();
        return request;
    }

    /// Empties the queue of a session that has ended -- extracted, disconnected --, its count and its hold with it: the
    /// suspension ends with the connection.
    void
    clear_queue() noexcept {
        _pending_requests.clear();
        _queued_octets = 0;
        _reading_held  = false;
    }

    /**
     * @brief Handle incoming HTTP request
     * @param request Incoming request to start or queue.
     *
     * Routes the incoming HTTP request to the appropriate handler.
     * If the request is not routed, the session is disconnected.
     */
    void
    on(typename Protocol::request &&request) {
        if (_connection_left) [[unlikely]] // extracted under the request before it, in one read with this one: nobody's to serve (Huly QB-1434)
            return;
        LOG_HTTP_INFO_PA(this->id(), "Received HTTP/1.1 request: " << request.method() << " " << request.uri().source());

        if (_context) {
            if (_pending_requests.size() >= _max_pipelined_requests) {
                LOG_HTTP_WARN_PA(this->id(), "HTTP/1.1 pipelined request queue limit reached.");
                end_session(DisconnectedReason::ByProtocolError);
                return;
            }
            try {                                  // from the protocol's noexcept onMessage, as start_request()
                queue_request(std::move(request)); // past the queue's bound, the connection is read no more (Huly QB-1280)
            } catch (...) {
                LOG_HTTP_ERROR_PA(this->id(), "HTTP/1.1 request handling threw: no memory for a pipelined request");
                end_session(DisconnectedReason::Undefined);
                return;
            }
            LOG_HTTP_DEBUG_PA(this->id(), "HTTP/1.1 request queued behind active response.");
            return;
        }
        start_request(std::move(request));
    }

    /**
     * @brief Handle session timeout
     * The event carries no data used by this handler.
     *
     * Called when the session timer expires without activity. This method
     * either:
     * 1. Calls the derived class's timeout handler if one exists
     * 2. Disconnects the session with a timeout reason code
     *
     * Timeouts are used to prevent idle connections from consuming
     * server resources indefinitely.
     *
     * Nothing for a session that has ended (end_session()), a session type's own handler included: one ended earlier
     * in this pass of the loop, released a dispatch later, or held by a capture after its release, whose timer still
     * ticks -- it keeps the reason it ended with (Huly QB-1248; the handler ran there,
     * and its disconnection, or the session's ByTimeout, was reported over that reason). Nor for one in qb-io's
     * lingering close -- a response delivered with `Connection: close`, waiting for its peer: the linger has its own
     * bound, and the timeout cut it, the socket closed under a peer that may not have read the response (Huly
     * QB-1248).
     */
    void
    on([[maybe_unused]] qb::io::async::event::timeout const &) { // handler-access: with_timeout (a friend) calls it
        if (!this->is_connected() || this->lingering())
            return;
        LOG_HTTP_WARN_PA(this->id(), "HTTP/1.1 session timed out.");

        // disconnect session on timeout
        // add reason for timeout
        if constexpr (qb::has_on<Derived, event::timeout const &>) {
            // User timeout handler runs from a noexcept event dispatch;
            // contain a throw so it cannot call std::terminate.
            try {
                static_cast<Derived &>(*this).on(event::timeout{});
            } catch (const std::exception &e) {
                LOG_HTTP_ERROR_PA(this->id(), "HTTP/1.1 user timeout handler threw: " << e.what());
                end_session(DisconnectedReason::ByTimeout);
            } catch (...) {
                LOG_HTTP_ERROR_PA(this->id(), "HTTP/1.1 user timeout handler threw an unknown exception");
                end_session(DisconnectedReason::ByTimeout);
            }
        } else
            end_session(DisconnectedReason::ByTimeout);
    }

    /// Ends the session for @p reason -- unless something ended it first: it keeps the reason it ended with. qb-io's
    /// disconnect() updates the reason at each call; a session ended in a pass of the loop is released a dispatch
    /// later -- after the timers and the deferred completions of that pass when the poll had made its watcher pending
    /// (output queued, or input arrived), before them otherwise -- and, held by a capture after its release, still
    /// takes the ticks of its timers: a later disconnection reported its reason over the cause (Huly QB-1248).
    /// Every disconnection of the session's own goes through here.
    void
    end_session(DisconnectedReason reason) noexcept {
        if (this->is_connected())
            this->disconnect(reason);
    }

    /**
     * @brief Handle pending write operation
     * @param pending Write event with the number of bytes still queued.
     *
     * Called when data is being written to the client socket. This
     * method updates the session timeout timer to prevent disconnection
     * during active data transfer operations.
     */
    void
    on(qb::io::async::event::pending_write &&pending) {
        LOG_HTTP_TRACE_PA(this->id(), "Pending write event, updating timeout.");
        this->updateTimeout();
        if (_stream_live) {
            if (auto stream = _stream.lock()) // a strong reference for the call (Huly QB-86)
                stream->notify_drain(pending.bytes);
        }
    }

    /**
     * @brief Handle end-of-stream event
     * The event marks an empty output buffer.
     *
     * A live stream can write more. After the response ends, a keep-alive
     * session can start the next request. Other sessions close.
     */
    void
    on([[maybe_unused]] qb::io::async::event::eos &&) {
        if (_stream_live) {
            // A streamed response: everything written so far is delivered, the producer may write on. The response
            // ends at the stream's end(), whose last write brings the eos that takes the path below (Huly QB-86).
            if (auto stream = _stream.lock())
                stream->notify_drain(0);
            return;
        }
        LOG_HTTP_DEBUG_PA(this->id(), "End of stream (eos) event - response fully transmitted.");

        // Reached from the noexcept eos event. The POST_RESPONSE_SEND
        // hooks can throw. The catch blocks below handle that case.
        // start_next_request_if_possible() routes the next queued request.
        // start_request() handles exceptions from routing.
        try {
            if (const auto context = _context) { // held across its hooks: one may extract the session (Huly QB-1246)
                context->execute_hook(HookPoint::POST_RESPONSE_SEND);
                _context.reset();
            }
        } catch (const std::exception &e) {
            LOG_HTTP_ERROR_PA(this->id(), "HTTP/1.1 POST_RESPONSE_SEND hook threw: " << e.what());
            _context.reset();
        } catch (...) {
            LOG_HTTP_ERROR_PA(this->id(), "HTTP/1.1 POST_RESPONSE_SEND hook threw an unknown exception");
            _context.reset();
        }
        if (!_active_should_keep_alive) {
            // The io closes after this delivery (close_after_response()); a response that did not go through it
            // still closes here, at once, as before.
            if (!_closing)
                end_session(DisconnectedReason::ResponseTransmitted);
            return;
        }
        start_next_request_if_possible();
    }

    void
    on(qb::io::async::event::extracted &&) {
        LOG_HTTP_DEBUG_PA(this->id(), "HTTP/1.1 session extracted.");
        // Stop the libev watcher immediately so this event loop stops monitoring
        // the socket before it is moved to another io_handler (e.g. a WebSocket
        // server on a different actor).  Without this, the watcher keeps the fd
        // registered in the current backend until the session destructor runs,
        // causing spurious read events to fire in the wrong handler.
        this->stop();
        _connection_left = qb::http::detail::cancel_cause::session_extracted;
        if (_stream_live) // the transport leaves under a response it cut: whoever ends its stream must not say it is whole
            mark_cut_tls_stream();
        cancel_live_stream();
        if (const auto context = _context) { // held across its cancellation: a hook may extract the session again (Huly QB-1246)
            context->cancel(qb::http::detail::cancel_cause::session_extracted); // no-op when suppress_response() was already called
            _context.reset();
        }
        clear_queue();
        _ready_response.reset();
        _refusal_status = 0;
        http1_handed_over();
    }

    /**
     * @brief Handle disconnection event
     * @param e Disconnection event
     *
     * Called when the session is disconnected. If the response was already
     * received, this should not generate a 410 Gone response.
     */
    void
    on(qb::io::async::event::disconnected &&e) {
        _connection_left = qb::http::detail::cancel_cause::session_disconnected;
        if (_stream_live) // whoever ended the connection, a streamed response is cut: TLS says so, before any handler runs
            end_cut_tls_stream();
        // The close that follows the last response (close_after_response()) ends without a reason of the io's own: it is
        // the one it always reported -- unless an error ended it before the response was all written to the socket.
        e.reason = detail::closing_reason(_closing, _drain_cut, e.reason, static_cast<bool>(e.error_code), this->out().size());
        if constexpr (qb::has_on<Derived, event::disconnected>) {
            static_cast<Derived &>(*this).on(detail::forwarded_disconnection(e));
        } else {
            [[maybe_unused]] static const auto reason = [](auto why) {
                switch (why) {
                    case DisconnectedReason::ByUser:
                        return "by user, or by the peer";
                    case DisconnectedReason::ByTimeout:
                        return "by timeout";
                    case DisconnectedReason::ResponseTransmitted:
                        return "response transmitted";
                    case DisconnectedReason::ServerError:
                        return "server error";
                    default:
                        return "unhandled reason";
                }
            };
            // A connection that ended with an error is told by it, never "by user" (Huly QB-1284).
            // Neither line allocates past its logger: the context is cancelled below (Huly QB-1284).
            if (e.error_code)
                LOG_HTTP_INFO_PA(this->id(), "HTTP/1.1 session disconnected -> connection error: "
                                                 << qb::http::detail::logged_error_text(e.error_code, e.message));
            else
                LOG_HTTP_INFO_PA(this->id(), "HTTP/1.1 session disconnected -> " << reason(e.reason));
        }
        // No answer can leave any more, whoever ended the connection: the producer of a streamed response is told
        // (Huly QB-86), and the request ends cancelled, as on HTTP/2 and HTTP/3 (Huly QB-1284).
        if (_stream_live)
            cancel_live_stream();
        if (const auto context = _context) { // held across its cancellation: a hook it runs may extract the session (Huly QB-1246)
            if (!context->is_completed()) {
                LOG_HTTP_DEBUG_PA(this->id(), "Cancelling the request its connection left incomplete.");
                context->cancel(qb::http::detail::cancel_cause::session_disconnected);
            }
            _context.reset(); // the request ends with its connection, however long its program keeps the session (Huly QB-1432)
        }
        clear_queue();
        _ready_response.reset();
        _refusal_status = 0;
    }

public:
    using handler_type = Handler;

    /**
     * @brief Default constructor is deleted
     *
     * Sessions must be created with a server reference.
     * This enforces the requirement that each session belongs to a server,
     * ensuring proper lifecycle management and access to server resources.
     */
    session() = delete;

    /**
     * @brief Constructor with server handler
     * @param server Server handler reference
     *
     * Initializes the session with a reference to the server handler,
     * sets the default response, and configures a 60-second timeout.
     * The server handler provides access to shared resources like the router,
     * which is needed to process incoming requests.
     */
    explicit session(Handler &server)
        : qb::io::async::tcp::client<session<Derived, Transport, TProtocol, Handler>, Transport, Handler>(server) {
        // The name qb-io reads for the timer an extraction stops is this session's (inactivity_timer_t): a session type
        // that declared one of its own hid it, and the extraction stopped another timer (Huly QB-1248).
        //
        static_assert(std::is_same_v<typename Derived::inactivity_timer_t, inactivity_timer_t>,
                      "inactivity_timer_t is the HTTP session's name for its inactivity timer: a session type cannot declare "
                      "one of its own");
        LOG_HTTP_DEBUG_PA(this->id(), "HTTP/1.1 session created with 60s timeout.");
        this->setTimeout(std::chrono::seconds(60));
        // The HTTP/1.1 protocol bounds every request itself -- its header limits, the server's body cap --
        // and answers a breach. The transport's generic message cap (QB_MAX_MESSAGE_SIZE, 100 MiB) would
        // cut a request the server accepts with no answer at all: a body at the default cap plus its
        // header section is over it (Huly QB-168). The input-buffer cap (QB_MAX_READ_BUFFER_SIZE) stays.
        this->set_max_message_size(std::numeric_limits<std::size_t>::max());
        _http_protocol = this->protocol(); // the tcp::client base installed it
    }

    /**
     * @brief A session destroyed under a live stream tells its producer, as a disconnection would (Huly QB-86).
     *
     * The io_handler destroys its sessions with the server, without a disconnected event: nothing else would. A parked
     * `drain()` is resumed with `false`; an `on_drain()` callback is deferred, which runs it or releases it with the
     * event loop -- a callback that holds the stream would otherwise keep the stream, and itself, alive for good. The
     * context is not cancelled here: its hooks are user code, and this is a destructor.
     */
    ~session() {
        http1_server_ended();
    }

    /**
     * @brief Server hook (Huly QB-1433): the server ends, and this session with it, however long its program keeps it. Its
     *        producer is told, as above: it waited for the end of the session, its writes taken meanwhile. The transport's
     *        close follows: under a live stream it must not tell the peer the stream is whole.
     */
    void
    http1_server_ended() noexcept {
        if (_stream_live)
            end_cut_tls_stream();
        cancel_live_stream();
    }

    /**
     * @brief Server hook (Huly QB-1182): the session is being extracted -- what its `on(event::extracted)` does: the
     *        watcher stops, the context being answered is cancelled (a no-op after `suppress_response()`) and
     *        released, the queued requests are dropped. The server's extractSession() calls it when io_handler's
     *        probe cannot see that handler: a session class that declares an `on()` of its own -- the
     *        `on(qb::http::event::disconnected &&)` this session forwards to it, say -- hides the base's overloads.
     */
    void
    http1_extracted() {
        on(qb::io::async::event::extracted{});
    }

    /**
     * @brief Server hook (Huly QB-1434): the transport has left. The read pass the extraction may run in ends here: what the
     *        input holds behind the request is not framed, neither served nor refused. The server calls it after every
     *        extraction: a session class may answer `event::extracted` itself.
     */
    void
    http1_handed_over() noexcept {
        if (!_connection_left)
            _connection_left = qb::http::detail::cancel_cause::session_extracted;
        this->pause_reading();
    }

    /**
     * @brief Server hook (Huly QB-167): whether the session still speaks HTTP/1.1. A session switched to another
     *        protocol is handled by its own shutdown hook when it supports the server's drain.
     */
    [[nodiscard]] bool
    http1_speaks_http() const noexcept {
        return this->protocol() == _http_protocol;
    }

    /// Whether the server drains this session (http1_begin_drain()): its next answer closes the connection. Public
    /// because the SSE helper reads it through a requires-expression (Huly QB-86).
    [[nodiscard]] bool
    http1_draining() const noexcept {
        return _draining;
    }

    /**
     * @brief Server hook (Huly QB-167): the server drains. An idle session -- no request being answered, none
     *        queued, none being read -- closes now, gracefully: its sending side shut down, what the
     *        client still sends read and dropped until it closes (qb-io's lingering close), reporting
     *        DisconnectedReason::ServerDraining. Otherwise the answer to the last request received carries
     *        `Connection: close` and the connection closes after it. A session already closing, or one that no
     *        longer speaks HTTP/1.1, is left to its own protocol's drain hook.
     */
    void
    http1_begin_drain() noexcept {
        if (_draining)
            return;
        _draining = true;
        if (_closing || this->lingering() || !http1_speaks_http())
            return;
        if (_context || !_pending_requests.empty() || _refusal_status != 0 || static_cast<Protocol const *>(_http_protocol)->message_begun())
            return; // work in progress -- a request being read or handed over included: its last answer closes the connection
        _drain_cut                = true;
        _active_should_keep_alive = false;
        close_after_response();
        this->ready_to_write(); // nothing to deliver: the write path closes at once, after the client
    }

    /// Server hook (Huly QB-167): the drain's deadline came: the session is aborted.
    void
    http1_abort_drain() noexcept {
        end_session(DisconnectedReason::ServerDraining);
    }

    /**
     * @brief Get the context for the session
     * @return Shared pointer to the context
     *
     * Returns a shared pointer to the context for the session.
     * The context contains information about the current request and response.
     */
    [[nodiscard]] std::shared_ptr<Context<Derived>>
    context() const {
        return _context;
    }

    /**
     * @brief Set the session's keep-alive override
     * @param value Whether the session keeps a connection its request left to its version's default
     *
     * It fills a silence: it applies to a request that does not keep its connection and carries neither a `Connection` nor a
     * `Proxy-Connection` field -- HTTP/1.0 with none -- and never to one that says `close` or carries a `Transfer-Encoding`.
     */
    void
    keep_alive(bool value = true) {
        _keep_alive = value;
    }

    void
    max_pipelined_requests(std::size_t value) noexcept {
        _max_pipelined_requests = value;
    }

    /**
     * @brief Protocol hook: the limits of the next request, the server's `request_limits()` read live.
     *
     * The HTTP/1.1 protocol reads them when a request begins (Huly QB-168, QB-94); a server without
     * the setting keeps the defaults, `protocol_limits`' constants. Public because the protocol detects
     * it through a `requires`-expression, which would not see a private member.
     */
    [[nodiscard]] qb::http::request_limits
    http_request_limits() noexcept { // by value: a server's own may be made by its call (Huly QB-1437)
        if constexpr (requires(Handler &h) { h.request_limits(); })
            return this->server().request_limits();
        else
            return {};
    }

    /**
     * @brief Protocol hook: a request was refused -- 414 for its target, 431 for its fields, 413 for its body or a chunk, 400 for a
     *        target that names no resource, a bad Host or a framing refused (501: a coding before chunked), 505 for a version not 1.x.
     * @param status The status that answers it.
     *
     * The answer -- the status, an empty body, `Connection: close` -- goes out once every request
     * received before the refused one is answered, so responses keep their order; the connection
     * closes after it, and the protocol drops what the peer sends meanwhile (Huly QB-168). Public for
     * the same reason as http_request_limits().
     */
    void
    http1_refuse_request(qb::http::Status status) noexcept {
        LOG_HTTP_WARN_PA(this->id(), "HTTP/1.1 request refused with " << status.code() << "; the connection closes after the answer.");
        _refusal_status = status.code();
        if (!_context && _pending_requests.empty())
            send_refusal();
    }

    // --- the streaming hooks of qb::http::ResponseStream (Huly QB-86; the streaming_session concept) ----------------

    /// Whether this session can stream the response to `ctx` now: it answers `ctx`, or `ctx` is the context being
    /// routed for THIS session -- when the handler runs synchronously inside the routing (a middleware, a handler that
    /// does not suspend), start_request() has not stored it yet; stream_head() adopts it. A query: nothing changes,
    /// so a response that ends up buffered keeps the timing of any other.
    [[nodiscard]] bool
    stream_can_answer(ContextType &ctx) {
        if (_stream_live || _closing || _connection_left)
            return false;
        if (_context)
            return _context.get() == &ctx;
        return ctx.session().get() == static_cast<Derived *>(this);
    }

    /// The request being answered is a HEAD: a streamed response sends its head alone.
    [[nodiscard]] bool
    stream_request_is_head(ContextType const &) const noexcept {
        return _active_request_method == qb::http::method::HEAD;
    }

    /// HTTP/1.1 delimits a message by its framing header, never by the end of its stream: a stream is chunked.
    [[nodiscard]] static constexpr bool
    stream_delimits_messages() noexcept {
        return false;
    }

    /// Write the head of `ctx.response()` now -- the keep-alive and HEAD rules of any response applied -- adopting
    /// `ctx` when it is the context being routed for this session, and keep the stream to notify. The answer to a
    /// HEAD request is whole at its head: its exchange ends there, as a buffered HEAD's does once written, and the
    /// next request is served when it is delivered; the stream is not kept. `false` when the head could not be
    /// written -- the session can no longer answer `ctx` (a PRE_RESPONSE_SEND hook changed it after
    /// stream_can_answer()), or the serializer refused it: the connection is then closed.
    [[nodiscard]] bool
    stream_head(ContextType &ctx, std::shared_ptr<ResponseStream<Derived>> const &stream) {
        if (!stream_can_answer(ctx)) {
            end_session(DisconnectedReason::ServerError);
            return false;
        }
        if (!_context)
            _context = ctx.shared_from_this(); // start_request()'s own assignment then stores the same object
        try {
            auto &response = ctx.response();
            prepare_response_for_active_request(response);
            *this << MessageHead{response}; // the status line and the header section: the body follows
            this->updateTimeout();
            if (_active_request_method == qb::http::method::HEAD) {
                if (!_active_should_keep_alive)
                    close_after_response();
                return true;
            }
            _stream      = stream;
            _stream_live = true;
            return true;
        } catch (const std::exception &e) {
            LOG_HTTP_ERROR_PA(this->id(), "HTTP/1.1 streamed response head threw: " << e.what());
        } catch (...) {
            LOG_HTTP_ERROR_PA(this->id(), "HTTP/1.1 streamed response head threw an unknown exception");
        }
        end_session(DisconnectedReason::ServerError);
        return false;
    }

    /// Append a piece of a streamed body. Each piece refreshes the inactivity timeout. One stream at a time on a
    /// connection: the stream handed in is the live one, and is not read.
    void
    stream_write(ResponseStream<Derived> const &, std::string_view bytes) {
        if (!_stream_live)
            return;
        *this << bytes;
        this->updateTimeout();
    }
    void
    stream_write(ResponseStream<Derived> const &, Chunk const &chunk) {
        if (!_stream_live)
            return;
        *this << chunk;
        this->updateTimeout();
    }

    /// The bytes queued for the socket, not yet written: the session's output buffer (what `pendingWrite()` reads --
    /// the transport is a private base of the tcp client, `out()` the part of its buffers a session sees).
    [[nodiscard]] std::size_t
    stream_pending(ResponseStream<Derived> const &) noexcept {
        return this->out().size();
    }

    /// The hard cap of the output: the session's write-buffer cap (`max_write_buffer_size()`, its transport's:
    /// `QB_MAX_WRITE_BUFFER_SIZE` unless `set_max_write_buffer_size()` changed it; Huly QB-86), which `publish()` enforces
    /// by disconnecting.
    [[nodiscard]] std::size_t
    stream_write_cap() const noexcept {
        return this->max_write_buffer_size();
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

    /// The end of a streamed body: the last-chunk when chunked, then what follows any response's last byte. The
    /// message may end with nothing left to write (a declared length already delivered): the eos that completes a
    /// response comes only from a write pass, so the write path is armed again -- with nothing queued it finds
    /// nothing to send and reports eos, on every transport (qb-io's stream::write() hands TLS no empty write, Huly
    /// QB-1176), the outcome http1_begin_drain()'s empty arm relies on too.
    void
    stream_end(ResponseStream<Derived> const &, bool chunked) {
        if (!_stream_live)
            return;
        if (chunked)
            *this << Chunk{};
        _stream_live = false;
        _stream.reset();
        this->updateTimeout();
        // The server drains (Huly QB-167): decided at the head for a request answered then, re-read here for one
        // whose drain began while it streamed. Closing a persistent connection after a complete response is legal.
        if (_draining && _pending_requests.empty() && !another_request_buffered())
            _active_should_keep_alive = false;
        if (!_active_should_keep_alive)
            close_after_response(); // not at the head: the io would have closed once the head drained
        this->ready_to_write();
    }

    /// A streamed body cannot be completed correctly: the context ends now and the connection is closed -- over TLS
    /// without the close_notify that would announce the cut message whole (Huly QB-1270).
    void
    stream_abort(ResponseStream<Derived> const &) noexcept {
        if (!_stream_live)
            return;
        end_cut_tls_stream(); // first: nothing may be queued, and qb-io would end such a connection as a whole stream
        _stream_live = false;
        _stream.reset();
        if (_context && !_context->is_completed())
            _context->cancel(qb::http::detail::cancel_cause::response_aborted);
        end_session(DisconnectedReason::ServerError);
    }

    void
    send_response(ContextType &ctx) {
        if (ctx.is_streaming())
            return; // its head left at begin_stream() and its body through the stream (Huly QB-86)
        if (_context && _context.get() != &ctx) {
            LOG_HTTP_WARN_PA(this->id(), "HTTP/1.1 response completed for a non-active context; closing session.");
            end_session(DisconnectedReason::ServerError);
            return;
        }
        try {
            _ready_response = ctx.response();
        } catch (...) { // not taken, and nobody makes it again: the client is not left waiting (Huly QB-1284)
            end_session(DisconnectedReason::ServerError);
            throw;
        }
        drain_ready_response();
    }

    /// Protocol hook: a read brought part of a request -- its first byte, a piece of its body: the inactivity timeout restarts
    /// (Huly QB-1248). Public for the same reason as http_request_limits().
    void
    http1_request_progress() noexcept {
        this->updateTimeout();
    }

private:
    /// The connection ends under a streamed response its end() did not complete (Huly QB-1270): a TLS transport ends its
    /// session without a close_notify, which would tell the peer the stream is whole -- qb-io sends one whenever what it
    /// queued is written, and cannot know that the response still owed bytes -- so the peer reads the cut as one (OpenSSL's
    /// unexpected EOF). A plain transport has no TLS session: the call compiles away.
    void
    end_cut_tls_stream() noexcept {
        if constexpr (requires(typename Transport::transport_io_type &io) { io.quiet_shutdown(); })
            this->transport().quiet_shutdown();
    }

    /// The transport leaves this session (an extraction) under a streamed response its end() did not complete: the TLS
    /// stream goes on with its next owner, marked cut, so that whoever ends it sends no close_notify (Huly QB-1270).
    void
    mark_cut_tls_stream() noexcept {
        if constexpr (requires(typename Transport::transport_io_type &io) { io.mark_cut(); })
            this->transport().mark_cut();
    }
};

/**
 * @brief IO handler for HTTP sessions: it routes their requests and dispatches their events, and holds the router a server
 *        configures before it handles requests. CRTP, so a derived class specializes it with static polymorphism.
 * @tparam Derived Derived class type (CRTP pattern)
 * @tparam Session Session type
 */
template <typename Derived, typename Session>
class io_handler : public qb::io::async::io_handler<Derived, Session> {
public:
    using Router     = typename qb::http::Router<Session>;
    using Route      = typename qb::http::ICustomRoute<Session>;
    using RouteGroup = typename qb::http::RouteGroup<Session>;
    using Controller = typename qb::http::Controller<Session>;
    using Context    = typename qb::http::Context<Session>;

private:
    Router                   _router;
    qb::http::request_limits _request_limits{};

public:
    /**
     * @brief Default constructor
     *
     * Initializes the IO handler with an empty router.
     * The router will need to be configured with routes before
     * the server can handle requests.
     */
    io_handler() = default;

    io_handler(io_handler const &)            = default;
    io_handler(io_handler &&)                 = default;
    io_handler &operator=(io_handler const &) = default;
    io_handler &operator=(io_handler &&)      = default;

    /// The sessions its program keeps end with their server (session::http1_server_ended()): qb-io tells them nothing.
    ~io_handler() {
        qb::http::detail::tell_server_end<Derived>(*this, [](auto &session) noexcept {
            if constexpr (requires { session.http1_server_ended(); }) // a session class written without the module's has none
                session.http1_server_ended();
        });
    }

    /**
     * @brief Set the limits this server applies to every request it reads (Huly QB-94); 0 in any of them means
     *        no limit of that kind.
     *
     * Same call on the HTTP/2, HTTP/3 and dual-stack servers. Read live: the next request a session begins is
     * judged under the new limits, one half read keeps the ones it began with. A request over a limit is
     * answered with `Connection: close`, after every request the client sent before it, and the connection
     * closes after that answer: `414 URI Too Long` for its target, `431 Request Header Fields Too Large` for a
     * field name, a field value, the number of fields (trailer fields included) or a header or trailer section
     * longer than those limits allow, `413 Content Too Large` for its body -- a declared `Content-Length` before a
     * body byte is read, a chunked body when it passes the limit -- or one chunk. Until 3.3 each closed the
     * connection with no answer, against constants. The defaults are `qb::http::protocol_limits`' constants, but for
     * `max_chunk_size`, 0. With a
     * body limit of 0 the session's read cap (`max_read_buffer_size()`, `QB_MAX_READ_BUFFER_SIZE` unless the session
     * sets its own) is the only bound left on a body: `413` past it.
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
     *
     * Same name and contract as the HTTP/3 server's (Huly QB-168): a request over it is answered `413 Content
     * Too Large`, as set_request_limits() says. The default is `qb::http::protocol_limits::MAX_BODY_SIZE`
     * (100 MiB).
     * @param value The limit in bytes.
     */
    void
    set_max_body_size(std::size_t value) noexcept {
        _request_limits.max_body_size = value;
    }

    /**
     * @brief The request body limit; 0 when there is none.
     */
    [[nodiscard]] std::size_t
    max_body_size() const noexcept {
        return _request_limits.max_body_size;
    }

    /**
     * @brief Access the router
     * @return Reference to the router
     *
     * Provides access to the HTTP router for configuring routes
     * and handling HTTP requests. Routes can be added to the router
     * to define how different URI paths should be handled.
     */
    Router &
    router() {
        return _router;
    }
};

/**
 * @brief HTTP server implementation
 * @tparam Derived Derived class type (CRTP pattern)
 * @tparam Session Session type
 * @tparam Transport Transport type for accepting connections
 *
 * Implements an HTTP server that accepts connections and
 * creates sessions to handle requests.
 */
template <typename Derived, typename Session, typename Transport>
class server
    : public qb::io::async::tcp::acceptor<server<Derived, Session, Transport>, Transport>
    , public io_handler<Derived, Session> {
    friend qb::io::async::tcp::acceptor<server<Derived, Session, Transport>, Transport>;
    friend io_handler<Derived, Session>;
    // The acceptor finds on(disconnected) through qb::has_own_on, which sees a private handler
    // only through this friend -- befriending the acceptor is not enough (Huly QB-252).
    friend struct has_method_on<server, void, qb::io::async::event::disconnected>;
    using acceptor_type = qb::io::async::tcp::acceptor<server<Derived, Session, Transport>, Transport>;

    /**
     * @brief Handle new client connection
     * @param new_io Socket IO object for the new connection
     *
     * Called when a new client connects to the server. Creates a new
     * session to handle the client's requests using the provided IO object.
     * The session is registered with the server and started immediately.
     */
    void
    on(typename acceptor_type::accepted_socket_type &&new_io) {
        LOG_HTTP_INFO("New HTTP/1.1 client connection accepted.");
        this->registerSession(std::forward<typename acceptor_type::accepted_socket_type>(new_io));
    }

    /**
     * @brief Handle server disconnection event
     * @param event Disconnection event information
     *
     * Called when the server is disconnected. If the derived class
     * implements a handler for disconnection events, it will be called.
     * Otherwise, a warning is logged.
     */
    void
    on(qb::io::async::event::disconnected &&event) {
        if constexpr (qb::has_on<Derived, event::disconnected>) {
            static_cast<Derived &>(*this).on(detail::forwarded_disconnection(event));
        }
        // Named by its error when it has one -- the loop's kill (Huly QB-1284: it said the reason alone).
        LOG_HTTP_WARN("HTTP/1.1 server disconnected. Reason: "
                      << event.reason
                      << (event.error_code ? ", " + qb::http::detail::error_text(event.error_code, event.message) : std::string()));
    }

    qb::http::detail::drain_state _drain; ///< drain() (Huly QB-167): begun once -- the listener closed -- reported once

    /// Whether the session type has the drain's hooks (this module's session does; a bare qb-io session served by this
    /// server does not, and is waited for as it is, then aborted at the deadline).
    static constexpr bool drainable_sessions = requires(Session &s) {
        s.http1_begin_drain();
        s.http1_abort_drain();
        { s.http1_speaks_http() } -> std::convertible_to<bool>;
    };

    [[nodiscard]] static qb::http::detail::websocket_drain *
    upgraded_drain(Session &session) noexcept {
        if constexpr (requires { session.protocol(); })
            return dynamic_cast<qb::http::detail::websocket_drain *>(session.protocol());
        else
            return nullptr;
    }

    [[nodiscard]] static bool
    participates_in_drain(Session &session) noexcept {
        if constexpr (drainable_sessions)
            return session.http1_speaks_http() || upgraded_drain(session) != nullptr;
        else
            return true;
    }

    /// Whether the drain waits for a session (owned HTTP, upgraded WebSocket, lingering). A session's part changes with no function of the
    /// server running -- a program switches it to a protocol of its own --, so no count is kept: the sessions that took part at the last
    /// walk of the table are asked, the first of them that is left. An end asks one session and reads no slot of the table, which is
    /// walked again when none of them is left (drain_state::a_session_takes_part(), shared with the HTTP/2 server; Huly QB-1284).
    [[nodiscard]] bool
    a_session_takes_part() noexcept {
        return _drain.a_session_takes_part(this->sessions(), [](Session &session) noexcept { return participates_in_drain(session); });
    }

    /// The suites' door to what the drain's question read (defined by a test alone).
    friend struct qb::http::detail::drain_test_peer;

    void
    drain_deadline_reached() noexcept {
        if (!_drain.pending())
            return;
        for (auto const &[id, session] : this->sessions()) {
            if constexpr (drainable_sessions) {
                if (session && participates_in_drain(*session))
                    session->http1_abort_drain();
            } else if (session && session->is_connected()) { // one already ended keeps its reason, as end_session() does
                session->disconnect(qb::http::DisconnectedReason::ServerDraining);
            }
        }
        LOG_HTTP_WARN("HTTP/1.1 drain deadline reached: the sessions still open are aborted.");
        _drain.report(qb::http::drain_outcome::deadline, "HTTP/1.1");
    }

public:
    /**
     * @brief Default constructor
     *
     * Initializes the HTTP server with default configurations.
     * The server must be started separately by binding to a port
     * and calling the listen method.
     */
    server() = default;

    /**
     * @brief Drain the server (Huly QB-167): stop taking connections, close the ones that wait, answer the
     *        requests already received, and report when every HTTP session has closed or @p deadline came.
     *
     * - The listening socket is closed: a new connection is refused, and the port is free.
     * - An idle session -- no request being answered, none queued, none being read -- closes now,
     *   gracefully: its sending side shut down, what its client still sends dropped until the client closes
     *   (qb-io's lingering close); it reports `DisconnectedReason::ServerDraining`.
     * - A session at work answers every request it has received; the answer to the last one carries
     *   `Connection: close`, and the connection closes after it. A request still arriving is answered in turn.
     * - @p on_drained runs once, on the server's loop: with `drain_outcome::drained` when the last HTTP session has
     *   closed -- a lingering session counts until it is gone -- or with `drain_outcome::deadline` when @p deadline
     *   came first, after aborting the sessions still open (`ServerDraining`). With no HTTP session open it runs
     *   before drain() returns. A deadline of zero or less aborts what is still open at once.
     * - An owned WebSocket upgraded in place receives Close `1001 Going Away` and is counted until it closes or
     *   the deadline aborts it (Huly QB-1097). A connection extracted to another owner remains outside this drain;
     *   its new owner is responsible for closing it.
     *
     * A server of bare qb-io sessions (no drain hooks) closes its listener and waits for them as they are, aborting
     * them at the deadline. The server cannot listen again afterwards. drain_outcome is the HTTP/2 and HTTP/3
     * servers' too.
     * @param deadline   How long the sessions have, from now.
     * @param on_drained Told how the drain ended; may be empty.
     * @return False when a drain is already under way: the call changes nothing.
     */
    bool
    drain(qb::duration deadline, std::function<void(qb::http::drain_outcome)> on_drained = {}) {
        if (_drain.started())
            return false;
        auto made = qb::http::detail::drain_state::prepare(std::move(on_drained), [this]() noexcept { drain_deadline_reached(); });
        if (!_drain.begin(std::move(made), deadline))
            return false;          // begun as the callback moved, which is the program's code
        this->stop();              // the accept watcher
        this->transport().close(); // and the listening socket: a new connection is refused
        for (auto const &[id, session] : this->sessions()) {
            if (session) {
                if (auto *upgraded = upgraded_drain(*session))
                    upgraded->begin_server_drain();
                else if constexpr (drainable_sessions)
                    session->http1_begin_drain();
            }
        }
        if (!a_session_takes_part()) {
            _drain.report(qb::http::drain_outcome::drained, "HTTP/1.1");
            return true;
        }
        if (deadline <= qb::duration::zero())
            drain_deadline_reached();
        return true;
    }

    /**
     * @brief Whether drain() was called (the drain may be over: see its callback).
     */
    [[nodiscard]] bool
    draining() const noexcept {
        return _drain.started();
    }

    /**
     * @brief Session hook: a session of this server is gone. The base forgets it; a drain that waited for it may end.
     * @param ident The session's id.
     */
    void
    disconnected(qb::uuid ident) {
        qb::io::async::io_handler<Derived, Session>::disconnected(ident);
        if (_drain.pending() && !a_session_takes_part())
            _drain.report(qb::http::drain_outcome::drained, "HTTP/1.1");
    }

    /**
     * @brief Extract a session's transport, as io_handler::extractSession does -- a WebSocket upgrade handing its
     *        connection to another actor. A drain that waited for that session may end: it is no longer this
     *        server's (Huly QB-167).
     * @param ident The session's id.
     * @return The transport and whether the session was found.
     */
    [[nodiscard]] std::pair<typename Session::transport_io_type, bool>
    extractSession(qb::uuid const &ident) {
        // io_handler runs the session's on(event::extracted) itself when its probe sees it. A session class that
        // declares an on() of its own hides that handler from the probe (C++ name hiding): it is run from here
        // then, before the transport leaves, so every HTTP/1.1 session is extracted the same way (Huly QB-1182).
        const auto it      = this->sessions().find(ident);
        const auto session = it != this->sessions().end() ? it->second : nullptr; // its handler may cancel a context whose hooks change them
        if constexpr (!qb::has_on<Session, qb::io::async::event::extracted>) {
            if (session)
                session->http1_extracted();
        }
        auto extracted = qb::io::async::io_handler<Derived, Session>::extractSession(ident);
        if (extracted.second && session)
            session->http1_handed_over();
        if (_drain.pending() && !a_session_takes_part())
            _drain.report(qb::http::drain_outcome::drained, "HTTP/1.1");
        return extracted;
    }

    /**
     * @brief Bind the listening socket **and start accepting**.
     *
     * @param uri The URI to listen on.
     * @param cert_file The path to the certificate file.
     * @param key_file The path to the key file.
     * @return True if the server is bound and accepting, false otherwise.
     *
     * @note **Same contract as the base, with the ALPN this protocol requires.** This
     *       shadows `qb::io::async::tcp::acceptor::listen()` only to pin `http/1.1` as the
     *       advertised ALPN — the base takes the list as a parameter and would otherwise be
     *       called with none. Binding and starting is what the base's `listen()` means
     *       ("Auto-start"), so the pair here mirrors the pair there: `listen()` to serve,
     *       `listen_no_start()` when the accept watcher must be armed later.
     *
     *       Until 3.0 this override bound *without* starting, under the base's other name.
     *       Forgetting the second step failed silently and expensively: `listen()` returned
     *       `true`, the port was held so nothing else could take it, and no accept watcher
     *       was ever registered — every client `connect()` hung to its own timeout with
     *       nothing in any log naming the cause. Calling `start()` yourself afterwards is
     *       still correct and still supported: `ev_io_start` returns early on an already
     *       active watcher, so the redundant call is a no-op.
     * @see listen_no_start
     * @see qb::io::async::tcp::acceptor::listen
     */
    [[nodiscard]] bool
    listen(qb::io::uri uri, std::filesystem::path cert_file = {}, std::filesystem::path key_file = {}) {
        if (!listen_no_start(std::move(uri), std::move(cert_file), std::move(key_file)))
            return false;
        this->start();
        return true;
    }

    /**
     * @brief Bind the listening socket without registering the accept watcher.
     *
     * Identical to `listen()` but leaves the server idle until `start()` is called — for a
     * server that must finish wiring (routers, hooks, session limits) before the first
     * accept can fire. Mirrors `qb::io::async::tcp::acceptor::listen_no_start()`, and
     * shadows it for the same reason `listen()` does: to pin the `http/1.1` ALPN.
     * @see listen
     */
    [[nodiscard]] bool
    listen_no_start(qb::io::uri uri, std::filesystem::path cert_file = {}, std::filesystem::path key_file = {}) {
#ifdef QB_HAS_SSL
        // Declared inside the guard, not above it: the alias is only ever consumed by the
        // if constexpr below. Hoisted out, it is an unused local typedef in every SSL-off
        // translation unit that includes this header -- one declaration, 47 warnings.
        using tpt = std::decay_t<decltype(this->transport())>;
        if constexpr (tpt::is_secure()) {
            if (!reload_certificates(std::move(cert_file), std::move(key_file)))
                return false;
        }
#else
        static_cast<void>(cert_file);
        static_cast<void>(key_file);
#endif
        return !this->transport().listen(std::move(uri));
    }

#ifdef QB_HAS_SSL
    /**
     * @brief Install a fresh TLS configuration for future accepts, pinning ALPN to http/1.1.
     *
     * Call on the listener's owner thread. Invalid configurations return false and leave
     * the listener unchanged. Established and already accepted connections retain their
     * old context, including handshakes not yet begun; no socket is closed or rebound.
     * Context copies share SSL_CTX: supply a fresh, fully configured, unpublished context,
     * never a copy of one already serving connections. This call changes its ALPN list.
     * SNI callbacks are preserved; prepare every context they return with http/1.1 ALPN
     * before publication. Rotation replaces the full configuration and its session cache.
     * TLS server and generic methods are supported, including fresh adopt/share contexts;
     * client-only and DTLS contexts are refused. This checks usability and role, not every
     * handshake prerequisite: the caller provides identity, SNI and/or custom authentication.
     */
    [[nodiscard]] bool
    set_tls_context(qb::io::ssl::Context context)
    requires(Transport::is_secure())
    {
        return qb::http::detail::set_server_tls_context(this->transport(), std::move(context), false);
    }

    /**
     * @brief Load a new certificate/key with Context::server defaults, then install it.
     *
     * Synchronous cold operation; failure keeps the serving context. This replaces ALL
     * configuration: mTLS policy, cipher settings, callbacks and session cache are not
     * retained. For custom policy, build a fresh Context and use set_tls_context instead.
     */
    [[nodiscard]] bool
    reload_certificates(std::filesystem::path cert_file, std::filesystem::path key_file)
    requires(Transport::is_secure())
    {
        return set_tls_context(qb::io::ssl::Context::server(std::move(cert_file), std::move(key_file)));
    }

    /** @brief Install a fresh Context, bind and start accepting. See set_tls_context for ownership and SNI. */
    template <typename TLSContext>
    requires(Transport::is_secure() && std::same_as<std::remove_cvref_t<TLSContext>, qb::io::ssl::Context>)
    [[nodiscard]] bool
    listen(qb::io::uri uri, TLSContext &&context) {
        if (!listen_no_start(std::move(uri), std::forward<TLSContext>(context)))
            return false;
        this->start();
        return true;
    }

    /** @brief Install a fresh Context and bind, deferring accepts until start(). */
    template <typename TLSContext>
    requires(Transport::is_secure() && std::same_as<std::remove_cvref_t<TLSContext>, qb::io::ssl::Context>)
    [[nodiscard]] bool
    listen_no_start(qb::io::uri uri, TLSContext &&context) {
        return set_tls_context(std::forward<TLSContext>(context)) && !this->transport().listen(std::move(uri));
    }
#endif
};

template <typename IO_Handler, bool has_server = IO_Handler::has_server>
struct side {
    using protocol = qb::protocol::http::server<IO_Handler>;
};

/**
 * @brief Protocol selector specialization for client-side IO handlers
 * @tparam IO_Handler The IO handler type
 *
 * Selects client protocol implementations for client-side IO handlers.
 */
template <typename IO_Handler>
struct side<IO_Handler, false> {
    using protocol = qb::protocol::http::client<IO_Handler>;
};
} // namespace internal

/**
 * @brief Get the appropriate protocol type for an IO handler
 * @tparam IO_Handler The IO handler type
 */
template <typename IO_Handler>
using protocol = typename internal::side<IO_Handler>::protocol;

namespace detail {
/// A response an HTTP client makes itself: @p status, `Response::failure` @p why (Huly QB-1284).
[[nodiscard]] inline Response
made_by_the_client(Status status, client_errc why) noexcept {
    Response response{status};
    response.failure = why;
    return response;
}
} // namespace detail

/**
 * @brief Asynchronous HTTP client implementation namespace
 *
 * Contains classes and functions for asynchronous HTTP client operations.
 * This namespace provides a complete asynchronous HTTP client implementation
 * using the QB Actor Framework's event-driven I/O system. Key features include:
 *
 * - Non-blocking HTTP request/response processing
 * - Support for both HTTP and HTTPS connections
 * - Automatic content compression/decompression
 * - Timeouts and connection management
 * - Callback-based response handling
 * - Exception safety and error handling
 * - Request/response pipeline management
 *
 * The implementation follows HTTP/1.1 standards and provides both high-level
 * convenience functions for common HTTP methods (GET, POST, etc.) and
 * low-level session management for advanced use cases.
 */
/**
 * @brief Whether a one-shot request gives up the truncation check on a close-delimited TLS response (Huly QB-1284): the
 *        last argument of the overloads of the one-shot verbs that take it; the others check.
 * @details A response with neither `Content-Length` nor `Transfer-Encoding` ends where its connection ends (RFC 9112 §6.3),
 *          and over TLS RFC 9112 §9.8 holds it complete only once the server's closure alert (`close_notify`) was received:
 *          without it, whoever can close the TCP connection -- an on-path attacker, a middlebox -- cuts the body unseen. The
 *          verbs fail such a response with a 502 by default. Some servers end a close-delimited response without the alert:
 *          `tls_truncation::ignore()` accepts their TCP close as the body's end, and gives up that check ALONE -- a reset,
 *          any error the connection ends with, the event loop's kill of the connection still fail the request. Built by its
 *          two factories only: a `{}` in that place stays the `RedirectOptions` of the redirect-following overloads.
 */
class tls_truncation {
public:
    /// The default: a close-delimited TLS response ended without the server's close_notify fails (502).
    [[nodiscard]] static constexpr tls_truncation
    check() noexcept {
        return tls_truncation{false};
    }
    /// The check given up: such a response is delivered as complete.
    [[nodiscard]] static constexpr tls_truncation
    ignore() noexcept {
        return tls_truncation{true};
    }
    /// Whether the check is given up.
    [[nodiscard]] constexpr bool
    ignored() const noexcept {
        return _ignored;
    }

private:
    explicit constexpr tls_truncation(bool ignored) noexcept
        : _ignored(ignored) {}
    bool _ignored;
};

namespace async {
/**
 * @brief HTTP reply container
 *
 * Contains both the original request and the server's response.
 */
struct Reply {
    Request  request;
    Response response;
};

/**
 * @brief HTTP session implementation
 * @tparam Func Callback function type
 * @tparam Transport Transport layer type
 *
 * Handles an HTTP client session, including connection establishment,
 * request transmission, and response handling.
 *
 * The callback runs EXACTLY once: with the response, with 504 on a timeout, with 503 when
 * the connection cannot be made, with 400 when the request cannot be put on the wire, and
 * with 502 when the session is disposed before any of those -- a peer close before a
 * complete response, a protocol error, a read limit. A response delimited by the connection
 * close (no Content-Length, no Transfer-Encoding, RFC 9112 §6.3) is complete at EOF and is
 * delivered then (Huly QB-507).
 *
 * One request never hears: the one in flight when the loop it waits on is torn down -- its thread ends, the process
 * exits. The session is the loop's: it is destroyed with it, its connection closed, its callback released without
 * being run (Huly QB-1246).
 */
template <typename Func, typename Transport>
class session
    : public io::async::tcp::client<session<Func, Transport>, Transport>
    , public io::use<session<Func, Transport>>::timeout {
public:
    using http_protocol = http::protocol<session<Func, Transport>>;

private:
    static_assert(qb::detail::owns_callable<Func, Reply &&>::value); // the call answer() makes
    qb::detail::owned_callable_t<Func> _func;                        ///< The callback, the session's own
    Request                            _request;
    http_protocol                     *_http_protocol = nullptr; ///< Typed handle, for the EOF delivery of a close-delimited response
    bool                               _answered      = false;   ///< The callback ran; it never runs twice
    bool                               _flushing_eof  = false;   ///< Inside the EOF delivery, which a disposal is already tearing down
    bool                               _in_callback = false; ///< The callback runs, or ends: a loop torn down from it leaves the session alone
    bool _truncation_ok = false; ///< set_tls_truncation(): a close-delimited TLS body needs no close_notify (Huly QB-1284)

    /// Run the callback, at most once.
    void
    answer(Response &&response) {
        if (_answered)
            return;
        _answered = true;
        struct running {
            bool &flag;
            explicit running(bool &inside) noexcept
                : flag(inside) {
                flag = true;
            }
            ~running() {
                flag = false;
            }
        } const scope{_in_callback};
        qb::http::detail::contained("HTTP/1.1", [&] { _func(Reply{std::move(_request), std::move(response)}); });
    }

    /**
     * @brief The loop this session waits on is torn down -- its thread ends, the process exits -- before the request
     *        ended: the session goes with it (Huly QB-1246).
     * @details A session deletes itself when its request ends, so nothing else would: it stayed for the life of the
     *          process with its buffers and its connection, open until the process was gone. Its callback is not
     *          run -- the loop drops what it owns, as it drops an `async::callback` -- and the connection is
     *          closed with the session. A session that answered and waits for its disposal goes the same way. One
     *          whose callback is RUNNING, or ends with the session, is left alone: the program's code called
     *          `listener::clear()`, or `exit()`, and the path that runs it, on the stack, ends the session itself.
     */
    static void
    on_loop_teardown(void *self) noexcept {
        auto *const request = static_cast<session *>(self);
        if (!request->_in_callback)
            delete request;
    }

public:
    /**
     * @brief Constructor
     * @param func Callback function for the response
     * @param request HTTP request to send
     */
    session(Func &&func, Request &request)
        : _func(qb::detail::to_own<Func>(func))
        , _request(std::move([](auto &req) -> auto & {
            if (!req.has_header("User-Agent"))
                req.set_header("User-Agent", default_user_agent);
            req.set_header("Accept-Encoding", accept_encoding());
            return req;
        }(request))) {
        LOG_HTTP_DEBUG("HTTP/1.1 client session created for " << _request.method() << " " << _request.uri().source());
        _http_protocol = this->template switch_protocol<http_protocol>(*this);
        this->setTimeout(qb::duration::zero());
        this->set_max_message_size(std::numeric_limits<std::size_t>::max()); // the parser bounds a response (Huly QB-1248)
        // Loop-owned, through the registration of its timer: `listener::clear()` destroys the session it finds there.
        this->qb::io::async::with_timeout<session>::_async_event._interface->set_owner(this, &session::on_loop_teardown);
    }

    ~session() {
        _in_callback = true; // what the callback's closure holds ends with the members: the loop may be torn down from there
    }

    [[nodiscard]] bool
    http1_response_body_forbidden() const noexcept {
        return _request.method() == qb::http::Method::HEAD;
    }

    /**
     * @brief Sets, before connect(), whether a close-delimited response over TLS may end without the server's close_notify.
     * @param truncation `tls_truncation::ignore()`: the check given up; a reset or an error still fails the response
     *        (Huly QB-1284).
     */
    void
    set_tls_truncation(tls_truncation truncation) noexcept {
        _truncation_ok = truncation.ignored();
    }

    /**
     * @brief Connect to the request's server
     * @param timeout Connection timeout (zero: none).
     * @param verify_peer Whether TLS verifies the server's certificate.
     */
    void
    connect(qb::duration timeout = qb::duration::zero(), bool verify_peer = true) {
        LOG_HTTP_INFO("HTTP/1.1 client connecting to " << _request.uri().source() << " with timeout " << qb::detail::to_ev_seconds(timeout)
                                                       << "s");

        qb::io::async::tcp::connect<typename Transport::transport_io_type>(
            _request.uri(),
            [this, timeout, remote_uri = _request.uri().source()](auto &&transport, std::error_code const &code) {
                if (!transport.is_open()) {
                    // The connect's error, typed: no slot of the thread is read (Huly QB-1284).
                    auto const failed = qb::http::detail::failed_connect_of(transport, code);
                    auto const why    = qb::http::detail::logged_error_text(failed.error, failed.message);
                    LOG_HTTP_ERROR("HTTP/1.1 client connection failed to " << remote_uri << (failed.error ? ": " : "")
                                                                           << (failed.error ? why : ""));
                    // Never written: `unavailable` whatever failed -- a TLS handshake refused included --, the cause
                    // named in the text (Huly QB-1284).
                    answer(failed.error
                               ? qb::http::detail::made_by_the_client(qb::http::status::SERVICE_UNAVAILABLE,
                                                                      qb::http::detail::reason_text("HTTP/1.1 connection failed: ", why),
                                                                      make_error_code(client_errc::unavailable))
                               : qb::http::detail::made_by_the_client(qb::http::status::SERVICE_UNAVAILABLE, client_errc::unavailable));
                    delete this;
                } else {
                    LOG_HTTP_DEBUG("HTTP/1.1 client connection established to " << remote_uri);
                    this->transport() = std::forward<decltype(transport)>(transport);
                    this->start();
                    // Compressing and serializing can refuse the request (an unknown coding, a header or a
                    // request-target the serializer rejects). That is this request's answer, given here:
                    // the exception must not leave the connect completion.
                    try {
#ifdef QB_HAS_COMPRESSION
                        if (_request.has_header("Content-Encoding")) {
                            LOG_HTTP_DEBUG("Compressing request body with " << _request.header("Content-Encoding"));
                            _request.body().compress(_request.header("Content-Encoding"));
                        }
#else
                        _request.remove_header("Content-Encoding");
#endif
                        LOG_HTTP_DEBUG("Sending HTTP/1.1 request: " << _request.method() << " " << _request.uri().source());
                        *this << _request;
                    } catch (std::exception const &e) {
                        LOG_HTTP_ERROR("HTTP/1.1 client cannot send the request: " << e.what());
                        // With no memory for it, nothing of it leaves: what was put of it goes with the output.
                        this->out().reset();
                        answer(qb::http::detail::refused_memory(e)
                                   ? qb::http::detail::made_by_the_client(qb::http::status::SERVICE_UNAVAILABLE, client_errc::unavailable)
                                   : qb::http::detail::made_by_the_client(qb::http::status::BAD_REQUEST, client_errc::refused));
                        this->disconnect(1);
                        return;
                    }
                    this->setTimeout(timeout);
                }
            },
            timeout, verify_peer);
    }

    /**
     * @brief Handle response event
     * @param response Response received from the server.
     */
    void
    on(typename http_protocol::response response) {
        const auto status = response.status().code();
        if (status >= 100 && status < 200 && status != 101) [[unlikely]]
            return; // Keep this session and its deadline alive until the final response (RFC 9110 section 15.2).
        if (status == 101 && !qb::http::detail::switch_was_offered(_request, response)) [[unlikely]]
            response = qb::http::detail::made_by_the_client(qb::http::status::BAD_GATEWAY, // a switch the request did not offer
                                                            client_errc::protocol);        // (RFC 9110 §7.8, QB-1248)
        LOG_HTTP_INFO("HTTP/1.1 client received response. Status: " << response.status().code());

#ifdef QB_HAS_COMPRESSION
        try {
            if (response.has_header("Content-Encoding")) {
                LOG_HTTP_DEBUG("Decompressing response body with " << response.header("Content-Encoding"));
                response.body().uncompress(response.header("Content-Encoding"));
            }
        } catch (std::exception &e) {
            LOG_HTTP_WARN("Failed to decompress response: " << e.what());
            response.status() = qb::http::status::BAD_GATEWAY; // the client cannot take the server's response (QB-1284)
            response.failure  = qb::http::detail::refused_memory(e) ? std::make_error_code(std::errc::not_enough_memory)
                                                                    : make_error_code(client_errc::protocol);
        }
#endif
        answer(std::move(response));
        if (!_flushing_eof)
            this->disconnect(1);
    }

    /**
     * @brief Handle timeout event
     * @param event Timeout event
     */
    void
    on(qb::io::async::event::timeout const &) {
        LOG_HTTP_WARN("HTTP/1.1 client request timed out.");
        answer(qb::http::detail::made_by_the_client(qb::http::status::GATEWAY_TIMEOUT, client_errc::timeout));
        this->disconnect(2);
    }

    /**
     * @brief Handle disconnection event
     * @param event Disconnection event
     *
     * Every disposal passes here before on(dispose). A CLEAN peer close (ends_cleanly(): reason 0, no error, over TLS the
     * close_notify, Huly QB-1284) first completes a close-delimited response the protocol has buffered; flush_eof() never delivers
     * a failed or oversized message. A session still unanswered then -- whatever the end -- answers 502, naming what cut it.
     */
    void
    on(qb::io::async::event::disconnected const &event) {
        if (!_answered && _http_protocol && _http_protocol->ends_cleanly(event, _truncation_ok)) {
            _flushing_eof = true;
            _http_protocol->flush_eof(); // dispatches to on(response) when a close-delimited body is pending
            _flushing_eof = false;
        }
        if (!_answered) {
            LOG_HTTP_WARN("HTTP/1.1 client disconnected before a complete response. Reason: "
                          << event.reason << (event.error_code ? ", " : "")
                          << qb::http::detail::logged_error_text(event.error_code, event.message));
            // A response a bound cut -- the body limit, the read cap -- comes from a server that is still sending what this
            // client refused: the peer to reset, closed at once (a linger of zero, read by the dispose() this handler runs
            // under), not handed to the loop to be read for linger() (Huly QB-1270).
            if (_http_protocol && !_http_protocol->cut_by(event, _truncation_ok).empty())
                this->set_linger(qb::duration::zero());
            // The second arm is read by nothing (Huly QB-1284): the constructor installs the protocol -- ok() when made, so
            // switch_protocol() never returns null for it -- and nothing clears it.
            answer(_http_protocol ? _http_protocol->failed_response(event, _truncation_ok)
                                  : qb::http::detail::made_by_the_client(qb::http::status::BAD_GATEWAY, client_errc::connection_closed));
        } else {
            LOG_HTTP_DEBUG("HTTP/1.1 client disconnected. Reason: " << event.reason);
        }
    }

    /**
     * @brief Handle disposal event
     * @param event Disposal event
     */
    void
    on(qb::io::async::event::dispose const &) {
        LOG_HTTP_DEBUG("HTTP/1.1 client session disposed.");
        delete this;
    }
};

// These are the session types for HTTP and HTTPS connections.
// The _Func template parameter is the type of the callback function
// that will be invoked with an async::Reply.
template <typename Func>
using HTTP = session<Func, qb::io::transport::tcp>;

#if QB_HAS_SSL
template <typename Func>
using HTTPS = session<Func, qb::io::transport::stcp>;
#endif // QB_HAS_SSL

} // namespace async

/**
 * @brief Compute the value for the HTTP @c Host header derived from @p uri:
 *        qb::http::origin::authority, the authority every protocol writes (Huly QB-1064).
 *
 * The host is bracketed when it is an IPv6 literal, whose zone identifier is left out, and the
 * port is appended only when it is non-default for the URI scheme (http and ws 80, https and wss
 * 443 are omitted). The scheme is compared case-insensitively (ASCII).
 *
 * @param uri The source URI to derive the @c Host header value from.
 * @return The @c Host header value (host, optionally bracketed, with a
 *         non-default port appended).
 */
[[nodiscard]] std::string host_header_value(const qb::io::uri &uri);

namespace detail {
/// Sends @p request for one of the verbs. A name the request may not own is refused here, before the session is made of it: the
/// message that says what to write is the only error.
template <typename _Func>
void
_execute_async_request_internal(Request request, _Func &&func, qb::duration timeout, const char *method_name_for_log, bool verify_peer = true,
                                tls_truncation truncation = tls_truncation::check()) {
    static_assert(qb::detail::owns_callable<_Func, async::Reply &&>::value);
    if constexpr (qb::detail::ownable_callable<_Func, async::Reply &&>) {
        if (!request.has_header("host")) {
            request.set_header("host", host_header_value(request.uri()));
        }
        const auto scheme   = request.uri().scheme();
        const bool is_https = origin::scheme_eq(scheme, "https");
        if (!is_https && !origin::scheme_eq(scheme, "http")) {
            detail::call_at_once<_Func>(
                func, async::Reply{std::move(request), made_by_the_client(qb::http::status::BAD_REQUEST, client_errc::refused)});
            return;
        }
#if !QB_HAS_SSL
        if (is_https) {
            detail::call_at_once<_Func>(
                func, async::Reply{std::move(request), made_by_the_client(qb::http::status::SERVICE_UNAVAILABLE, client_errc::unavailable)});
            return;
        }
#endif
        LOG_HTTP_DEBUG("Executing HTTP/1.1 " << method_name_for_log << " request: " << request.method() << " " << request.uri().source());
        // The session is its own from the moment it connects: refused before, it goes, and the exception is what the caller hears
        // (Huly QB-1284).
        const auto start = [&](auto session) {
            session->set_tls_truncation(truncation);
            session->connect(timeout, verify_peer);
            static_cast<void>(session.release());
        };
#if QB_HAS_SSL
        if (is_https) {
            start(std::make_unique<async::HTTPS<_Func>>(std::forward<_Func>(func), request));
            return;
        }
#endif
        start(std::make_unique<async::HTTP<_Func>>(std::forward<_Func>(func), request));
    }
}
} // namespace detail

// --- Asynchronous HTTP Client Functions ---

/**
 * @brief Sends a generic HTTP/1.1 request asynchronously.
 * @tparam _Func Callable type for the response callback. Signature: void(qb::http::async::Reply&&)
 * @param request The HTTP request object, its method set.
 * @param func The callable, which the request owns until it has been called: a temporary is moved in, one given by name is
 *        copied, and `std::ref(func)` shares yours, to be kept alive until it has been called. A name whose copy may not be
 *        the same callable does not compile, and the message says what to write: a type that does not copy, a
 *        `std::function`, a `mutable` lambda with a capture, a call operator that is not const on an object with a state,
 *        a polymorphic class that is not `final`, a CRTP base, a class that shares itself.
 * @param timeout Connect and inactivity timeout (a `qb::duration`); zero, the default, disables it.
 * @param verify_peer Whether TLS verifies the server's certificate (every verb takes it).
 */
template <typename _Func>
std::enable_if_t<std::is_invocable_v<_Func, async::Reply &&>, void>
REQUEST(Request request, _Func &&func, qb::duration timeout = qb::duration::zero(), bool verify_peer = true) {
    detail::_execute_async_request_internal(std::move(request), std::forward<_Func>(func), timeout, "Generic", verify_peer);
}

/**
 * @brief Sends an HTTP GET request asynchronously.
 * @tparam _Func Callable type for the response callback.
 * @param request The HTTP request object. Its method will be set to GET.
 * @param func The callback function, kept as REQUEST() keeps it: a copy of one given by name; `std::ref(func)` shares the
 *        caller's object, `std::move(func)` gives it.
 * @param timeout Optional timeout.
 */
template <typename _Func>
std::enable_if_t<std::is_invocable_v<_Func, async::Reply &&>, void>
GET(Request request, _Func &&func, qb::duration timeout = qb::duration::zero(), bool verify_peer = true) {
    request.method() = qb::http::Method::GET;
    detail::_execute_async_request_internal(std::move(request), std::forward<_Func>(func), timeout, "GET", verify_peer);
}

/**
 * @brief Sends an HTTP POST request asynchronously.
 * @tparam _Func Callable type for the response callback.
 * @param request The HTTP request object. Its method will be set to POST.
 * @param func The callback function, kept as REQUEST() keeps it: a copy of one given by name; `std::ref(func)` shares the
 *        caller's object, `std::move(func)` gives it.
 * @param timeout Optional timeout.
 */
template <typename _Func>
std::enable_if_t<std::is_invocable_v<_Func, async::Reply &&>, void>
POST(Request request, _Func &&func, qb::duration timeout = qb::duration::zero(), bool verify_peer = true) {
    request.method() = qb::http::Method::POST;
    detail::_execute_async_request_internal(std::move(request), std::forward<_Func>(func), timeout, "POST", verify_peer);
}

/**
 * @brief Sends an HTTP PUT request asynchronously.
 * @tparam _Func Callable type for the response callback.
 * @param request The HTTP request object. Its method will be set to PUT.
 * @param func The callback function, kept as REQUEST() keeps it: a copy of one given by name; `std::ref(func)` shares the
 *        caller's object, `std::move(func)` gives it.
 * @param timeout Optional timeout.
 */
template <typename _Func>
std::enable_if_t<std::is_invocable_v<_Func, async::Reply &&>, void>
PUT(Request request, _Func &&func, qb::duration timeout = qb::duration::zero(), bool verify_peer = true) {
    request.method() = qb::http::Method::PUT;
    detail::_execute_async_request_internal(std::move(request), std::forward<_Func>(func), timeout, "PUT", verify_peer);
}

/**
 * @brief Sends an HTTP DELETE request asynchronously.
 * @tparam _Func Callable type for the response callback.
 * @param request The HTTP request object. Its method will be set to DELETE.
 * @param func The callback function, kept as REQUEST() keeps it: a copy of one given by name; `std::ref(func)` shares the
 *        caller's object, `std::move(func)` gives it.
 * @param timeout Optional timeout.
 */
template <typename _Func>
std::enable_if_t<std::is_invocable_v<_Func, async::Reply &&>, void>
DEL(Request request, _Func &&func, qb::duration timeout = qb::duration::zero(), bool verify_peer = true) {
    request.method() = qb::http::Method::DEL;
    detail::_execute_async_request_internal(std::move(request), std::forward<_Func>(func), timeout, "DELETE", verify_peer);
}

/**
 * @brief Sends an HTTP HEAD request asynchronously.
 * @tparam _Func Callable type for the response callback.
 * @param request The HTTP request object. Its method will be set to HEAD.
 * @param func The callback function, kept as REQUEST() keeps it: a copy of one given by name; `std::ref(func)` shares the
 *        caller's object, `std::move(func)` gives it.
 * @param timeout Optional timeout.
 */
template <typename _Func>
std::enable_if_t<std::is_invocable_v<_Func, async::Reply &&>, void>
HEAD(Request request, _Func &&func, qb::duration timeout = qb::duration::zero(), bool verify_peer = true) {
    request.method() = qb::http::Method::HEAD;
    detail::_execute_async_request_internal(std::move(request), std::forward<_Func>(func), timeout, "HEAD", verify_peer);
}

/**
 * @brief Sends an HTTP OPTIONS request asynchronously.
 * @tparam _Func Callable type for the response callback.
 * @param request The HTTP request object. Its method will be set to OPTIONS.
 * @param func The callback function, kept as REQUEST() keeps it: a copy of one given by name; `std::ref(func)` shares the
 *        caller's object, `std::move(func)` gives it.
 * @param timeout Optional timeout.
 */
template <typename _Func>
std::enable_if_t<std::is_invocable_v<_Func, async::Reply &&>, void>
OPTIONS(Request request, _Func &&func, qb::duration timeout = qb::duration::zero(), bool verify_peer = true) {
    request.method() = qb::http::Method::OPTIONS;
    detail::_execute_async_request_internal(std::move(request), std::forward<_Func>(func), timeout, "OPTIONS", verify_peer);
}

/**
 * @brief Sends an HTTP PATCH request asynchronously.
 * @tparam _Func Callable type for the response callback.
 * @param request The HTTP request object. Its method will be set to PATCH.
 * @param func The callback function, kept as REQUEST() keeps it: a copy of one given by name; `std::ref(func)` shares the
 *        caller's object, `std::move(func)` gives it.
 * @param timeout Optional timeout.
 */
template <typename _Func>
std::enable_if_t<std::is_invocable_v<_Func, async::Reply &&>, void>
PATCH(Request request, _Func &&func, qb::duration timeout = qb::duration::zero(), bool verify_peer = true) {
    request.method() = qb::http::Method::PATCH;
    detail::_execute_async_request_internal(std::move(request), std::forward<_Func>(func), timeout, "PATCH", verify_peer);
}

// --- The same, with the truncation policy ---
//
// Overloads of their own, every argument given: a defaulted parameter would give the functions above another type, which
// `&qb::http::GET` and a table of them name (Huly QB-1284). The parameter before `_Func` leaves `GET<F>` the name of one
// function.

/**
 * @brief REQUEST(), with the truncation policy of a close-delimited response over TLS; every verb has this overload.
 * @param func The callable, kept as the REQUEST() above keeps it: `std::ref(func)` shares the caller's object, `std::move(func)`
 *        gives it.
 * @param truncation `tls_truncation::ignore()` gives up the truncation check (Huly QB-1284).
 */
template <std::nullptr_t = nullptr, typename _Func>
std::enable_if_t<std::is_invocable_v<_Func, async::Reply &&>, void>
REQUEST(Request request, _Func &&func, qb::duration timeout, bool verify_peer, tls_truncation truncation) {
    detail::_execute_async_request_internal(std::move(request), std::forward<_Func>(func), timeout, "Generic", verify_peer, truncation);
}

/// @brief GET(), with the truncation policy. See REQUEST().
template <std::nullptr_t = nullptr, typename _Func>
std::enable_if_t<std::is_invocable_v<_Func, async::Reply &&>, void>
GET(Request request, _Func &&func, qb::duration timeout, bool verify_peer, tls_truncation truncation) {
    request.method() = qb::http::Method::GET;
    detail::_execute_async_request_internal(std::move(request), std::forward<_Func>(func), timeout, "GET", verify_peer, truncation);
}

/// @brief POST(), with the truncation policy. See REQUEST().
template <std::nullptr_t = nullptr, typename _Func>
std::enable_if_t<std::is_invocable_v<_Func, async::Reply &&>, void>
POST(Request request, _Func &&func, qb::duration timeout, bool verify_peer, tls_truncation truncation) {
    request.method() = qb::http::Method::POST;
    detail::_execute_async_request_internal(std::move(request), std::forward<_Func>(func), timeout, "POST", verify_peer, truncation);
}

/// @brief PUT(), with the truncation policy. See REQUEST().
template <std::nullptr_t = nullptr, typename _Func>
std::enable_if_t<std::is_invocable_v<_Func, async::Reply &&>, void>
PUT(Request request, _Func &&func, qb::duration timeout, bool verify_peer, tls_truncation truncation) {
    request.method() = qb::http::Method::PUT;
    detail::_execute_async_request_internal(std::move(request), std::forward<_Func>(func), timeout, "PUT", verify_peer, truncation);
}

/// @brief DEL(), with the truncation policy. See REQUEST().
template <std::nullptr_t = nullptr, typename _Func>
std::enable_if_t<std::is_invocable_v<_Func, async::Reply &&>, void>
DEL(Request request, _Func &&func, qb::duration timeout, bool verify_peer, tls_truncation truncation) {
    request.method() = qb::http::Method::DEL;
    detail::_execute_async_request_internal(std::move(request), std::forward<_Func>(func), timeout, "DELETE", verify_peer, truncation);
}

/// @brief HEAD(), with the truncation policy. See REQUEST().
template <std::nullptr_t = nullptr, typename _Func>
std::enable_if_t<std::is_invocable_v<_Func, async::Reply &&>, void>
HEAD(Request request, _Func &&func, qb::duration timeout, bool verify_peer, tls_truncation truncation) {
    request.method() = qb::http::Method::HEAD;
    detail::_execute_async_request_internal(std::move(request), std::forward<_Func>(func), timeout, "HEAD", verify_peer, truncation);
}

/// @brief OPTIONS(), with the truncation policy. See REQUEST().
template <std::nullptr_t = nullptr, typename _Func>
std::enable_if_t<std::is_invocable_v<_Func, async::Reply &&>, void>
OPTIONS(Request request, _Func &&func, qb::duration timeout, bool verify_peer, tls_truncation truncation) {
    request.method() = qb::http::Method::OPTIONS;
    detail::_execute_async_request_internal(std::move(request), std::forward<_Func>(func), timeout, "OPTIONS", verify_peer, truncation);
}

/// @brief PATCH(), with the truncation policy. See REQUEST().
template <std::nullptr_t = nullptr, typename _Func>
std::enable_if_t<std::is_invocable_v<_Func, async::Reply &&>, void>
PATCH(Request request, _Func &&func, qb::duration timeout, bool verify_peer, tls_truncation truncation) {
    request.method() = qb::http::Method::PATCH;
    detail::_execute_async_request_internal(std::move(request), std::forward<_Func>(func), timeout, "PATCH", verify_peer, truncation);
}

// --- Coroutine HTTP/1.1 Client Functions ----------------------------------
//
// These overloads replace the former synchronous blocking helpers
// (`Response qb::http::GET(Request, double)` &hellip;). They return an
// `async::awaiter<async::Reply>` that must be driven by a coroutine runtime:
//
//   - From a coroutine:  `auto reply = co_await qb::http::GET(request);`
//   - From a test/main:  `auto reply = qb::http::run_sync(qb::http::GET(request));`
//
// Overload resolution is unambiguous with the callback-based async API:
//     qb::http::GET(request, callback, timeout)  // callback with a qb::duration timeout
//     qb::http::GET(request, timeout)            // awaitable with the same timeout type
// --------------------------------------------------------------------------

namespace detail {
/// Adapt a callback operation in qb::http to async::awaiter<async::Reply>.
/// The request helpers below use the same bridge with or without
/// an explicit TLS truncation policy.
template <typename AsyncOp>
[[nodiscard]] inline async::awaiter<async::Reply>
_co_invoke(AsyncOp op, Request request, qb::duration timeout) {
    return async::make_awaiter<async::Reply>(
        [op = std::move(op), req = std::move(request), timeout](std::function<void(async::Reply &&)> complete) mutable {
            op(std::move(req), [complete = std::move(complete)](async::Reply &&reply) mutable { complete(std::move(reply)); }, timeout);
        });
}
} // namespace detail

/**
 * @brief Coroutine-style HTTP/1.1 request.
 *
 * The HTTP method must be pre-set on @p request.
 *
 * @param request  Fully-formed request (uri, method, headers, body).
 * @param timeout  Connect and inactivity timeout (a `qb::duration`); zero means "no timeout".
 * @param verify_peer As the callback form's (every verb takes it).
 * @return An awaitable that yields `async::Reply` (original request + response).
 */
[[nodiscard]] inline async::awaiter<async::Reply>
REQUEST(Request request, qb::duration timeout = qb::duration::zero(), bool verify_peer = true) {
    return detail::_co_invoke([verify_peer](Request r, auto cb, qb::duration t) { REQUEST(std::move(r), std::move(cb), t, verify_peer); },
                              std::move(request), timeout);
}

/// @brief Coroutine-style HTTP GET. See `REQUEST` for the contract.
[[nodiscard]] inline async::awaiter<async::Reply>
GET(Request request, qb::duration timeout = qb::duration::zero(), bool verify_peer = true) {
    return detail::_co_invoke([verify_peer](Request r, auto cb, qb::duration t) { GET(std::move(r), std::move(cb), t, verify_peer); },
                              std::move(request), timeout);
}

/// @brief Coroutine-style HTTP POST. See `REQUEST` for the contract.
[[nodiscard]] inline async::awaiter<async::Reply>
POST(Request request, qb::duration timeout = qb::duration::zero(), bool verify_peer = true) {
    return detail::_co_invoke([verify_peer](Request r, auto cb, qb::duration t) { POST(std::move(r), std::move(cb), t, verify_peer); },
                              std::move(request), timeout);
}

/// @brief Coroutine-style HTTP PUT. See `REQUEST` for the contract.
[[nodiscard]] inline async::awaiter<async::Reply>
PUT(Request request, qb::duration timeout = qb::duration::zero(), bool verify_peer = true) {
    return detail::_co_invoke([verify_peer](Request r, auto cb, qb::duration t) { PUT(std::move(r), std::move(cb), t, verify_peer); },
                              std::move(request), timeout);
}

/// @brief Coroutine-style HTTP DELETE. See `REQUEST` for the contract.
[[nodiscard]] inline async::awaiter<async::Reply>
DEL(Request request, qb::duration timeout = qb::duration::zero(), bool verify_peer = true) {
    return detail::_co_invoke([verify_peer](Request r, auto cb, qb::duration t) { DEL(std::move(r), std::move(cb), t, verify_peer); },
                              std::move(request), timeout);
}

/// @brief Coroutine-style HTTP HEAD. See `REQUEST` for the contract.
[[nodiscard]] inline async::awaiter<async::Reply>
HEAD(Request request, qb::duration timeout = qb::duration::zero(), bool verify_peer = true) {
    return detail::_co_invoke([verify_peer](Request r, auto cb, qb::duration t) { HEAD(std::move(r), std::move(cb), t, verify_peer); },
                              std::move(request), timeout);
}

/// @brief Coroutine-style HTTP OPTIONS. See `REQUEST` for the contract.
[[nodiscard]] inline async::awaiter<async::Reply>
OPTIONS(Request request, qb::duration timeout = qb::duration::zero(), bool verify_peer = true) {
    return detail::_co_invoke([verify_peer](Request r, auto cb, qb::duration t) { OPTIONS(std::move(r), std::move(cb), t, verify_peer); },
                              std::move(request), timeout);
}

/// @brief Coroutine-style HTTP PATCH. See `REQUEST` for the contract.
[[nodiscard]] inline async::awaiter<async::Reply>
PATCH(Request request, qb::duration timeout = qb::duration::zero(), bool verify_peer = true) {
    return detail::_co_invoke([verify_peer](Request r, auto cb, qb::duration t) { PATCH(std::move(r), std::move(cb), t, verify_peer); },
                              std::move(request), timeout);
}

// The same, with the truncation policy: overloads of their own, as the callback forms'.

/// @brief Coroutine-style REQUEST(), with the truncation policy; every verb has this overload.
[[nodiscard]] inline async::awaiter<async::Reply>
REQUEST(Request request, qb::duration timeout, bool verify_peer, tls_truncation truncation) {
    return detail::_co_invoke(
        [verify_peer, truncation](Request r, auto cb, qb::duration t) { REQUEST(std::move(r), std::move(cb), t, verify_peer, truncation); },
        std::move(request), timeout);
}

/// @brief Coroutine-style GET(), with the truncation policy. See REQUEST().
[[nodiscard]] inline async::awaiter<async::Reply>
GET(Request request, qb::duration timeout, bool verify_peer, tls_truncation truncation) {
    return detail::_co_invoke(
        [verify_peer, truncation](Request r, auto cb, qb::duration t) { GET(std::move(r), std::move(cb), t, verify_peer, truncation); },
        std::move(request), timeout);
}

/// @brief Coroutine-style POST(), with the truncation policy. See REQUEST().
[[nodiscard]] inline async::awaiter<async::Reply>
POST(Request request, qb::duration timeout, bool verify_peer, tls_truncation truncation) {
    return detail::_co_invoke(
        [verify_peer, truncation](Request r, auto cb, qb::duration t) { POST(std::move(r), std::move(cb), t, verify_peer, truncation); },
        std::move(request), timeout);
}

/// @brief Coroutine-style PUT(), with the truncation policy. See REQUEST().
[[nodiscard]] inline async::awaiter<async::Reply>
PUT(Request request, qb::duration timeout, bool verify_peer, tls_truncation truncation) {
    return detail::_co_invoke(
        [verify_peer, truncation](Request r, auto cb, qb::duration t) { PUT(std::move(r), std::move(cb), t, verify_peer, truncation); },
        std::move(request), timeout);
}

/// @brief Coroutine-style DEL(), with the truncation policy. See REQUEST().
[[nodiscard]] inline async::awaiter<async::Reply>
DEL(Request request, qb::duration timeout, bool verify_peer, tls_truncation truncation) {
    return detail::_co_invoke(
        [verify_peer, truncation](Request r, auto cb, qb::duration t) { DEL(std::move(r), std::move(cb), t, verify_peer, truncation); },
        std::move(request), timeout);
}

/// @brief Coroutine-style HEAD(), with the truncation policy. See REQUEST().
[[nodiscard]] inline async::awaiter<async::Reply>
HEAD(Request request, qb::duration timeout, bool verify_peer, tls_truncation truncation) {
    return detail::_co_invoke(
        [verify_peer, truncation](Request r, auto cb, qb::duration t) { HEAD(std::move(r), std::move(cb), t, verify_peer, truncation); },
        std::move(request), timeout);
}

/// @brief Coroutine-style OPTIONS(), with the truncation policy. See REQUEST().
[[nodiscard]] inline async::awaiter<async::Reply>
OPTIONS(Request request, qb::duration timeout, bool verify_peer, tls_truncation truncation) {
    return detail::_co_invoke(
        [verify_peer, truncation](Request r, auto cb, qb::duration t) { OPTIONS(std::move(r), std::move(cb), t, verify_peer, truncation); },
        std::move(request), timeout);
}

/// @brief Coroutine-style PATCH(), with the truncation policy. See REQUEST().
[[nodiscard]] inline async::awaiter<async::Reply>
PATCH(Request request, qb::duration timeout, bool verify_peer, tls_truncation truncation) {
    return detail::_co_invoke(
        [verify_peer, truncation](Request r, auto cb, qb::duration t) { PATCH(std::move(r), std::move(cb), t, verify_peer, truncation); },
        std::move(request), timeout);
}

} // namespace qb::http

namespace qb::http {
/**
 * @brief HTTP session and I/O handler aliases.
 *
 * The nested aliases select a session or handler for the specified
 * transport and server.
 *
 * @tparam Derived Class implementing the session.
 */
template <typename Derived>
struct use {
    /**
     * @brief Standard TCP HTTP session type
     * @tparam Server Server handler type
     */
    template <typename Server>
    using session = internal::session<Derived, qb::io::transport::tcp, qb::protocol::http::server, Server>;

    /**
     * @brief Standard HTTP IO handler
     * @tparam Session Session type
     */
    template <typename Session>
    using io_handler = internal::io_handler<Derived, Session>;

    /**
     * @brief Standard HTTP server
     * @tparam Session Session type
     */
    template <typename Session>
    using server = internal::server<Derived, Session, qb::io::transport::accept>;

#if QB_HAS_SSL
    /**
     * @brief SSL/TLS transport types for secure HTTP
     */
    struct ssl {
        /**
         * @brief Secure HTTPS session type
         * @tparam Server Server handler type
         */
        template <typename Server>
        using session = internal::session<Derived, qb::io::transport::stcp, qb::protocol::http::server, Server>;

        /**
         * @brief Secure HTTPS IO handler
         * @tparam Session Session type
         */
        template <typename Session>
        using io_handler = internal::io_handler<Derived, Session>;

        /**
         * @brief Secure HTTPS server
         * @tparam Session Session type
         */
        template <typename Session>
        using server = internal::server<Derived, Session, qb::io::transport::saccept>;
    };
#endif // QB_HAS_SSL
};
} // namespace qb::http

// --- HTTP/1.1 Server Factory ---

// Forward declaration for Server to be used in DefaultSession's definition
namespace qb::http {

template <typename SessionType>
class Server;

/**
 * @brief Default session implementation for HTTP/1.1 servers.
 *
 * This session type is used by `qb::http::Server` by default for non-SSL connections.
 * It derives from the internal HTTP/1.1 session machinery.
 */
class DefaultSession : public qb::http::use<DefaultSession>::session<Server<DefaultSession>> {
public:
    using Base = qb::http::use<DefaultSession>::session<Server<DefaultSession>>;
    /**
     * @brief Constructs a DefaultSession.
     * @param server_handler Reference to the server instance that owns this session.
     */
    explicit DefaultSession(Server<DefaultSession> &server_handler)
        : Base(server_handler) {}
};

// io_handler::extractSession() runs a session's extracted handler only when its probe sees it: a session that stopped
// being seen would keep watching a socket it gave away and never cancel its context, silently (Huly QB-1182).
static_assert(qb::has_on<DefaultSession, qb::io::async::event::extracted>, "the HTTP/1.1 session's extracted handler must be visible");

/**
 * @brief Generic HTTP/1.1 application server.
 *
 * This class template serves as the base for HTTP/1.1 servers.
 * It uses CRTP with the SessionType.
 *
 * A server is not destroyed from inside its own handlers, hooks, middleware, cancel or completion callbacks, nor from
 * a session type's constructor or destructor: stop it and let the call return, or hand its destruction to
 * `qb::io::async::defer()`. What happens otherwise is undefined, as it was in 3.3.0 -- an HTTP/3 server's QUIC endpoint
 * refuses with a line on stderr if control reaches it, and nothing promises it does. `std::exit()` from any of them is
 * legal: the process exits (Huly QB-1284).
 *
 * @tparam SessionType The type of session this server will manage (e.g., DefaultSession).
 */
template <typename SessionType = DefaultSession>
class Server : public qb::http::use<Server<SessionType>>::template server<SessionType> {
public:
    Server() = default;

    /**
     * @brief Provides access to the router.
     * @return A reference to the internal HTTP router.
     */
    qb::http::Router<SessionType> &
    router() {
        return qb::http::internal::io_handler<Server, SessionType>::router();
    }
};

/**
 * @brief Factory function to create an HTTP/1.1 server instance.
 *
 * @tparam Session The session type to use. Defaults to `qb::http::DefaultSession`.
 * @return A `std::unique_ptr` to the created server.
 */
template <typename Session = DefaultSession>
[[nodiscard]] std::unique_ptr<Server<Session>>
make_server() {
    return std::make_unique<Server<Session>>();
}

/**
 * @brief Alias for the HTTP/1.1 server type, allowing custom session.
 * @tparam Session The session type to use. Defaults to `qb::http::DefaultSession`.
 */
template <typename Session = DefaultSession>
using server = Server<Session>;

// The HTTP/1.1 session streams (Huly QB-86). A session that stopped satisfying the hooks would answer every
// begin_stream() with a buffered stream, silently: a compile error instead.
static_assert(streaming_session<DefaultSession>, "the HTTP/1.1 session must offer ResponseStream's hooks");

#if QB_HAS_SSL
namespace ssl {
template <typename SessionType>
class Server;
/**
 * @brief Default session implementation for secure HTTPS/1.1 servers.
 *
 * This session type is used by `qb::http::ssl::Server` by default for SSL connections.
 * It derives from the internal HTTP/1.1 session machinery, configured for secure transport.
 */
class DefaultSecureSession : public qb::http::use<DefaultSecureSession>::ssl::session<Server<DefaultSecureSession>> {
public:
    using Base = qb::http::use<DefaultSecureSession>::ssl::session<Server<DefaultSecureSession>>;
    /**
     * @brief Constructs a DefaultSecureSession.
     * @param server_handler Reference to the server instance that owns this session.
     */
    explicit DefaultSecureSession(Server<DefaultSecureSession> &server_handler)
        : Base(server_handler) {}
};

static_assert(qb::has_on<DefaultSecureSession, qb::io::async::event::extracted>,
              "the HTTPS/1.1 session's extracted handler must be visible (Huly QB-1182)");

/**
 * @brief Generic HTTP/1.1 application server.
 *
 * This class template serves as the base for HTTP/1.1 servers.
 * It uses CRTP with the SessionType.
 *
 * A server is not destroyed from inside its own handlers, hooks, middleware, cancel or completion callbacks, nor from
 * a session type's constructor or destructor: stop it and let the call return, or hand its destruction to
 * `qb::io::async::defer()`. What happens otherwise is undefined, as it was in 3.3.0 -- an HTTP/3 server's QUIC endpoint
 * refuses with a line on stderr if control reaches it, and nothing promises it does. `std::exit()` from any of them is
 * legal: the process exits (Huly QB-1284).
 *
 * @tparam SessionType The type of session this server will manage (e.g., DefaultSession).
 */
template <typename SessionType = DefaultSecureSession>
class Server : public qb::http::use<Server<SessionType>>::ssl::template server<SessionType> {
public:
    Server() = default;

    /**
     * @brief Provides access to the router.
     * @return A reference to the internal HTTP router.
     */
    qb::http::Router<SessionType> &
    router() {
        return qb::http::internal::io_handler<Server, SessionType>::router();
    }

    /**
     * @brief Provides const access to the router.
     * @return A const reference to the internal HTTP router.
     */
    const qb::http::Router<SessionType> &
    router() const {
        return qb::http::internal::io_handler<Server, SessionType>::router();
    }
};
/**
 * @brief Factory function to create a secure HTTPS/1.1 server instance.
 *
 * @tparam Session The session type to use. Defaults to `qb::http::DefaultSecureSession`.
 * @return A `std::unique_ptr` to the created server.
 */
template <typename Session = DefaultSecureSession>
[[nodiscard]] std::unique_ptr<Server<Session>>
make_server() {
    return std::make_unique<Server<Session>>();
}

/**
 * @brief Alias for the HTTPS/1.1 server type, allowing custom session.
 * @tparam Session The session type to use. Defaults to `qb::http::DefaultSecureSession`.
 */
template <typename Session = DefaultSecureSession>
using server = Server<Session>;

static_assert(streaming_session<DefaultSecureSession>, "the HTTPS/1.1 session must offer ResponseStream's hooks");
} // namespace ssl
#endif // QB_HAS_SSL

} // namespace qb::http
