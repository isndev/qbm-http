/**
 * @file qbm/http/3/client.h
 * @brief HTTP/3 client API.
 *
 * Declares the persistent, single-origin HTTP/3 client built on top of the
 * qb-io QUIC endpoint. The client multiplexes requests over a single QUIC
 * connection (subject to the peer's concurrent-stream limit), queues requests
 * while connecting, supports both callback and coroutine-awaiter styles,
 * batches requests, enforces connect/request timeouts, and optionally
 * reconnects automatically when work is outstanding.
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

#include <chrono>
#include <deque>
#include <exception>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <qb/io/async.h>
#include <qb/io/async/quic/endpoint.h>
#include <qb/system/container/unordered_map.h>
#include <qb/utility/branch_hints.h>
#include <qb/uuid.h>

#include "../coro.h"
#include "../detail/callable.h"
#include "../detail/drain.h"
#include "../request.h"
#include "../response.h"
#include "protocol/connection.h"

namespace qb::http3 {

/// Invoked with the completed (or synthesized error) response for one request.
using ResponseCallback = std::function<void(qb::http::Response)>;
/// Invoked once with all responses when a batch of requests completes.
using BatchResponseCallback = std::function<void(std::vector<qb::http::Response>)>;
/// Invoked on connection outcome: @p connected, and @p error_message if failed.
using ConnectionCallback = std::function<void(bool connected, const std::string &error_message)>;
/// Opaque per-request identifier handed out by push_request_with_id().
using request_id = std::uint64_t;

/**
 * @brief Result of an awaited connect() attempt.
 *
 * Convertible to @c bool so it can be tested directly; @c true iff the
 * connection succeeded.
 */
struct ConnectResult {
    bool        ok{false};     ///< Whether the connection succeeded.
    std::string error_message; ///< Failure reason when @c ok is false.

    /// @return @c true iff the connection succeeded.
    explicit
    operator bool() const noexcept {
        return ok;
    }
};

class Client;

/**
 * @brief The timer of one request's timeout, owned by the request (Huly QB-1246): it goes with the request's answer,
 *        whatever gives it, so an answered request leaves no timer armed behind it. A request has one at most.
 */
class request_timer : public qb::io::async::with_timeout<request_timer> {
    Client       &_client;
    std::uint64_t _request_id;

public:
    /// @param after The request timeout, counted from the request's push: what is left of it.
    request_timer(Client &client, std::uint64_t request_id, qb::duration after)
        : qb::io::async::with_timeout<request_timer>(after)
        , _client(client)
        , _request_id(request_id) {}

    /// The request timeout has passed: the request fails, `408`, if it is still queued or in flight.
    void on(qb::io::async::event::timer const &) noexcept;
};

/**
 * @brief Internal bookkeeping for a single in-flight or queued request.
 */
struct RequestContext {
    qb::http::Request                     request;
    ResponseCallback                      callback;
    std::chrono::steady_clock::time_point created_at;
    qb::duration                          timeout{}; ///< Limit at admission, measured from created_at. A nonpositive value means no limit.
    qb::http3::request_id                 request_id  = 0; ///< Never used twice: what the request's timer looks it up by
    std::uint64_t                         stream_id   = 0;
    std::uint64_t                         batch_id    = 0;     ///< Its batch; TAKEN_BACK: its push took it back in flight
    std::size_t                           batch_index = 0;     ///< Its place in its batch; a member has no callback of its own
    bool                                  timed       = false; ///< It has come to rest -- queued, or in flight -- and was timed there
    std::optional<request_timer>          timer;               ///< Armed from there to its answer, when a request timeout is set
    /// While it waits to be sent: the request that waits ahead of it -- sent just before it -- and the one that waits
    /// behind it (Client::waiting_requests). Null in flight.
    RequestContext *waits_ahead  = nullptr;
    RequestContext *waits_behind = nullptr;

    /// A number no batch is given: the push took this request back in flight, where no reset could be written. Its answer
    /// is dropped, and its callback ends unheard with it.
    static constexpr std::uint64_t TAKEN_BACK = ~std::uint64_t{0};
};

/**
 * @brief Internal bookkeeping for a batch of requests submitted together.
 *
 * Responses are filled in by index as each member request completes; the
 * @c callback fires once @c completed_count reaches @c responses.size().
 */
struct BatchRequestContext {
    BatchResponseCallback           callback;            ///< Fired once when the whole batch finishes.
    std::vector<qb::http::Response> responses;           ///< Per-request responses, indexed by submission order.
    std::vector<bool>               completed;           ///< Per-request completion flags.
    std::size_t                     completed_count = 0; ///< Number of requests completed so far.
    /// The ids its queued members were given, one after the other: from @c first_member up to, not including,
    /// @c members_end. What takes a batch back finds its members by them.
    std::uint64_t first_member = 0;
    std::uint64_t members_end  = 0;
};

/**
 * @brief Test seam: what no call of the public surface reaches -- the addresses a lookup returned and the time it
 *        took, an attempt started with nothing left of the connect timeout, the count of attempts. Declared only; the
 *        qbm-http test suite defines it, no production code names it.
 */
struct ClientTestPeer;

/**
 * @brief Persistent single-origin HTTP/3 client over a QUIC connection.
 *
 * A Client owns one QUIC connection to a single @c https origin and
 * multiplexes requests over it. Requests issued before the connection is
 * established are queued and flushed on connect; concurrency is bounded by the
 * client's own limit (set_max_concurrent_streams()) and by the server's QUIC
 * stream credit: a request past it waits in the queue until the server raises it
 * (MAX_STREAMS). Both callback-based
 * and coroutine-awaiter APIs are provided. The client must be owned via
 * @c std::shared_ptr (it derives from @c std::enable_shared_from_this) so that
 * deferred timeout/connect callbacks can safely re-acquire it; use
 * make_client() to construct one. Its last reference may be dropped from its own callbacks (the constructors'
 * ownership note).
 *
 * @note Non-copyable. Only same-origin requests are accepted.
 */
class Client
    : public std::enable_shared_from_this<Client>
    , public qb::io::async::quic::endpoint {
public:
    using h3_connection = qb::protocol::http3::connection<Client>;
    friend struct ClientTestPeer;
    friend class request_timer;

private:
    /// Held by each dispatch override: endpoint dispatch continues after a derived callback returns, and user code may
    /// release the last external owner -- the last reference is deferred to the next listener turn, after the endpoint's
    /// outer event handler has unwound. An owed end and an owed last release are paid first.
    struct EventLifetime {
        std::shared_ptr<Client> owner;

        explicit EventLifetime(Client &client)
            : owner(client.weak_from_this().lock()) {
            client.pay_owed_end(); // an event the loop delivers pays what is owed
        }
        EventLifetime(EventLifetime const &)            = delete;
        EventLifetime &operator=(EventLifetime const &) = delete;

        ~EventLifetime() {
            if (owner && owner.use_count() == 1) {
                Client &client = *owner;
                try {
                    qb::io::async::listener::current.defer([hold = owner] {}); // a copy: a call not queued releases nothing
                } catch (...) {
                    // The last release OWED: the client keeps itself until an entry defers it again (pay_owed_end()) --
                    // never released under the dispatch. With no entry it is kept: one object kept on an allocation
                    // failure is the safe side.
                    client._release_owed = std::move(owner);
                }
            }
        }
    };
    qb::io::uri   _base_uri;
    qb::uuid      _client_id;
    std::string   _host;
    bool          _is_connected           = false;
    bool          _is_connecting          = false;
    bool          _h3_ready               = false;
    bool          _remote_shutdown        = false;
    bool          _closing_failed_attempt = false;
    bool          _starting_attempt       = false; ///< The endpoint's connect() is on the stack: a close it delivers is the attempt's
    bool          _attempt_ended_at_start = false; ///< It delivered one: this address could not start
    std::size_t   _refused_at_start       = 0;     ///< The addresses of this connect() it did so for: the network refused them
    bool          _destroying             = false; ///< The destructor runs: nothing is accepted, armed or connected (Huly QB-1246)
    bool          _connect_after_close    = false; ///< A connect() asked while a close is deferred: started when it has completed
    std::uint64_t _connect_epoch          = 0;
    // The addresses the host resolved to, and the next to dial: an attempt its address does not answer in its share of the
    // connect timeout is closed, without a word, and the next address is dialled (Huly QB-1246). One deadline for all of it.
    std::vector<qb::io::endpoint>         _connect_candidates;
    std::size_t                           _connect_next    = 0;
    std::uint64_t                         _connect_attempt = 0; ///< Counts the attempts: the one a share's timer was armed for
    std::chrono::steady_clock::time_point _connect_deadline{};  ///< When the connect() under way gives up: connect_is_bounded()
    std::chrono::steady_clock::time_point _asked_deadline{};    ///< When the connect() held back gives up, set as it was asked
    // The answers this client owes, in the order it came to owe them (Huly QB-1246). An answer the client gives by itself
    // -- a refusal, a connect() on a connected client, an empty batch, a cancellation, a coroutine push completed at
    // once -- is given inside the call only when no callback of this client is on the stack and nothing is owed; an
    // answer the loop brings -- a response, a timeout, a failure, a close -- is given at once when nothing is owed.
    // Otherwise it is kept here. What is kept is heard in two places only: the client's turn (a task in the loop's
    // deferred queue, one a loop turn at most), and its destructor. So the order is total, and what a callback pushes
    // is never answered inside that push.
    /// One answer kept, and whose it is: the request (RequestContext::request_id) or the batch it answers, 0 for neither.
    /// What a push takes back by when an exception leaves it (withdraw()).
    struct Owed {
        std::function<void()> answer;
        std::uint64_t         request = 0;
        std::uint64_t         batch   = 0;
    };
    std::deque<Owed> _owed;
    std::uint64_t    _owed_heard     = 0;     ///< How many of them were heard: a turn hears those owed as it starts
    bool             _turn_asked     = false; ///< The client's turn is in the loop's queue
    int              _callback_depth = 0;     ///< Callbacks of this client on the stack
    struct CallbackScope;                     ///< Counts one callback while it runs
    struct EndsInsideACall;                   ///< Ends what a push moved from as a scope of this client is left
    // An explicit close follows the client's delivery order and the loop's exception handling.
    enum class from : unsigned char { the_client, the_loop, disconnect };
    /// Pushes the destructor's callbacks made, being answered inside themselves, and the callbacks refused meanwhile.
    qb::http::detail::destruction_answers _destroy_answers;

    // Reentrancy guard for HTTP/3 reads. nghttp3_conn_read_stream2 (driven from
    // dispatch(stream_data)) runs response callbacks that can synchronously fail the
    // connection — a send larger than the QUIC TX cap makes the backend queue a close and
    // reentrantly delivers dispatch(connection_closed). Tearing _h3 down there would call
    // nghttp3_conn_del while the outer read is still on the stack (use-after-free), and fire
    // user callbacks reentrantly. While _read_depth > 0 the teardown is DEFERRED into
    // _deferred_close and executed once the outermost read returns.
    int _read_depth        = 0;
    int _submit_depth      = 0;
    int _failure_callbacks = 0; ///< handle_connection_failure() runs its callbacks: the coroutine connect() answers at once
    /// What was in flight fails with when this client closed its connection itself (close_http3_connection()): `protocol`
    /// for an error of the server's -- an HTTP/3 read or write error nghttp3 found --, `std::errc::not_enough_memory` when
    /// there was no memory here to read or write. None otherwise; cleared at each connect (Huly QB-1284).
    std::error_code _closed_for;
    // Empty value means explicit disconnect; a nonempty value is a transport failure.
    std::optional<std::string> _deferred_close;
    /// The QUIC backend was replaced under the connection this client held, or under its attempt (dispatch(backend_replaced)):
    /// that connection has ended, and its end is told on the client's turn (end_replaced_connection()). Until then a
    /// connect() is held as during a teardown, and the engine of the ended connection is kept aside, reached by no path
    /// (Huly QB-1284). A turn that cannot be scheduled leaves the end owed, paid by the first of: a call of the
    /// program's on the client (a push, connect(), disconnect()), a request's timeout, an event the loop delivers to
    /// it, its destruction; with none of them a request in flight waits.
    bool                           _ended_by_replacement = false;
    std::unique_ptr<h3_connection> _replaced_h3;
    /// That end could not be scheduled -- an allocation failed --: owed, paid by the next entry (pay_owed_end()), with the
    /// epoch of the replacement.
    bool          _end_owed   = false;
    std::uint64_t _owed_epoch = 0;
    /// The last release of the client a dispatch could not defer (EventLifetime): the client holds itself until an entry
    /// defers it (pay_owed_end()); with none it is kept.
    std::shared_ptr<Client> _release_owed;

    std::unique_ptr<h3_connection> _h3;
    /// Asks the transport again for what it refused `_h3`, as the server's does (Huly QB-1284): made with the first
    /// connection, kept for the others.
    std::unique_ptr<qb::http::detail::refusal_timer> _refusals;
    void                                             settle_refusals() noexcept;
    /**
     * @brief The requests in flight, by their stream, with the stream of each by its request id (Huly QB-1284): the two
     *        changed together by each member and by nothing else. A request enters through hold() and leaves through
     *        release() or release_all(): the map's own insert and erase are not reachable from the client.
     * @details A request's own timer and cancel_request() name a request by its id: it is looked up, one entry read. A
     *          walk of the map reads every slot it ever grew to, whatever it holds now. The map's keys, insertions and
     *          erasures are what they were, and so is its walk order -- the order a close and a GOAWAY answer in.
     */
    class in_flight_requests {
    public:
        /// The client's own, never copied nor moved: its map and its index change together, by its members alone.
        in_flight_requests()                                      = default;
        in_flight_requests(in_flight_requests const &)            = delete;
        in_flight_requests &operator=(in_flight_requests const &) = delete;
        in_flight_requests(in_flight_requests &&)                 = delete;
        in_flight_requests &operator=(in_flight_requests &&)      = delete;

        using map_type       = qb::unordered_map<std::uint64_t, std::unique_ptr<RequestContext>>;
        using iterator       = map_type::iterator;
        using const_iterator = map_type::const_iterator;

        [[nodiscard]] iterator
        begin() noexcept {
            return _by_stream.begin();
        }
        [[nodiscard]] iterator
        end() noexcept {
            return _by_stream.end();
        }
        [[nodiscard]] const_iterator
        begin() const noexcept {
            return _by_stream.begin();
        }
        [[nodiscard]] const_iterator
        end() const noexcept {
            return _by_stream.end();
        }
        [[nodiscard]] iterator
        find(std::uint64_t const stream_id) {
            return _by_stream.find(stream_id);
        }
        [[nodiscard]] std::size_t
        size() const noexcept {
            return _by_stream.size();
        }
        [[nodiscard]] bool
        empty() const noexcept {
            return _by_stream.empty();
        }
        /// The slots a walk of the map reads: every one it ever grew to.
        [[nodiscard]] std::size_t
        slots() const noexcept {
            return _by_stream.bucket_count();
        }
        /// @p context in flight on @p stream_id, unless a request is held there already. Nothing is held when an
        /// allocation fails, and @p context stays the caller's.
        void hold(std::uint64_t stream_id, std::unique_ptr<RequestContext> &context);
        /// The request at @p it, out of the registry and of the index; @return it.
        [[nodiscard]] std::unique_ptr<RequestContext> release(iterator it) noexcept;
        /// Every request, out: the map as it was, for what answers them in its order; the index is empty.
        [[nodiscard]] map_type release_all() noexcept;
        /// The request in flight whose id is @p id; end() with none.
        [[nodiscard]] iterator of_request(request_id id);
        /// The requests indexed: as many as requests in flight.
        [[nodiscard]] std::size_t
        indexed() const noexcept {
            return _stream_of.size();
        }

    private:
        map_type                                          _by_stream;
        qb::unordered_flat_map<request_id, std::uint64_t> _stream_of; ///< never walked by a step that concerns one request
    };

    /// The requests that wait to be sent, in the order they were pushed, which is the order they are sent in. A request
    /// leaves from the place it has, found by its id, and no request that waits beside it is read: each is linked to the
    /// one that waits ahead of it and to the one behind it (RequestContext::waits_ahead, waits_behind), and a table
    /// that no step walks owns them by id (Huly QB-1284).
    class waiting_requests {
    public:
        /// The client's own, never copied nor moved: it and its requests are linked to one another by address.
        waiting_requests()                                    = default;
        waiting_requests(waiting_requests const &)            = delete;
        waiting_requests &operator=(waiting_requests const &) = delete;
        waiting_requests(waiting_requests &&)                 = delete;
        waiting_requests &operator=(waiting_requests &&)      = delete;

        [[nodiscard]] std::size_t
        size() const noexcept {
            return _by_id.size();
        }
        [[nodiscard]] bool
        empty() const noexcept {
            return _first == nullptr;
        }
        /// The first to be sent; null with none.
        [[nodiscard]] RequestContext *
        first() const noexcept {
            return _first;
        }
        /// The last pushed; null with none.
        [[nodiscard]] RequestContext *
        last() const noexcept {
            return _last;
        }
        /// @p context waits behind every other. Nothing is queued when an allocation fails.
        void push_back(std::unique_ptr<RequestContext> context);
        /// The request whose id is @p id if it waits, null otherwise. One request is read, counted in @p reads.
        [[nodiscard]] RequestContext *of(request_id id, std::uint64_t &reads) noexcept;
        /// @p context, which waits here, out of the queue: the one ahead of it and the one behind it are joined.
        [[nodiscard]] std::unique_ptr<RequestContext> take(RequestContext &context) noexcept;
        void                                          swap(waiting_requests &other) noexcept;

    private:
        qb::unordered_flat_map<request_id, std::unique_ptr<RequestContext>> _by_id; ///< looked up, added to, erased from
        RequestContext                                                     *_first = nullptr;
        RequestContext                                                     *_last  = nullptr;
    };

    waiting_requests                                                       _pending_requests;
    in_flight_requests                                                     _active_requests;
    qb::unordered_map<std::uint64_t, std::unique_ptr<BatchRequestContext>> _active_batches;
    std::uint64_t                                                          _next_request_id = 1;
    std::uint64_t                                                          _next_batch_id   = 1;

    std::size_t  _max_concurrent_streams = 100;
    std::size_t  _max_pending_requests   = 10000; ///< Cap on queued+active requests (bounds _pending_requests)
    std::size_t  _max_body_size          = 64 * 1024 * 1024;
    qb::duration _connect_timeout        = std::chrono::seconds(30);
    qb::duration _request_timeout        = std::chrono::seconds(60);
    bool         _auto_reconnect         = true;
    bool         _verify_peer            = true;
    using connect_place                  = qb::http::detail::callable_list<ConnectionCallback>::node;
    qb::http::detail::callable_list<ConnectionCallback> _connection_callbacks;
    qb::http::detail::callable_list<ConnectionCallback>
        _deferred_connects; ///< The callbacks of the connect() calls `_connect_after_close` holds

    std::uint64_t _total_requests      = 0;
    std::uint64_t _successful_requests = 0;
    std::uint64_t _failed_requests     = 0;
    /// The entries of the requests in flight three steps read, counted for the suite's door (ClientTestPeer, Huly
    /// QB-1284): a request's timeout, its cancellation and the taking back of a push, each looking a request up by its
    /// id. And the requests that wait which those steps read, and the answers owed which a push taken back reads.
    struct step_reads {
        std::uint64_t timing_out  = 0;
        std::uint64_t cancelling  = 0;
        std::uint64_t taking_back = 0;
        std::uint64_t waiting     = 0;
        std::uint64_t owed        = 0;
    };
    step_reads _step_reads;

public:
    /**
     * @brief Construct a client bound to a base origin given as a string.
     * @param base_uri Base URI; must use the @c https scheme.
     * @throws std::invalid_argument if the scheme is not @c https.
     * @note Ownership: a client a @c std::shared_ptr owns may drop its last reference from its own callbacks -- a
     *       response's, a failure's, a connect callback --: the dispatch that runs the callback holds it to its end, and it
     *       is released on the next loop turn (kept, when that deferral cannot be allocated, until the next entry releases
     *       it). A client destroyed directly from its own callback is undefined behaviour, as in 3.3.0: let the callback
     *       own the last reference, or call `disconnect()` and destroy the client once the callback has returned. A Debug
     *       build of the module stops there and says so (Huly QB-1363).
     */
    explicit Client(std::string const &base_uri);
    /**
     * @brief Construct a client bound to a base origin given as a parsed URI.
     * @param uri Base URI; must use the @c https scheme.
     * @throws std::invalid_argument if the scheme is not @c https.
     * @note Ownership: a client a @c std::shared_ptr owns may drop its last reference from its own callbacks -- a
     *       response's, a failure's, a connect callback --: the dispatch that runs the callback holds it to its end, and it
     *       is released on the next loop turn (kept, when that deferral cannot be allocated, until the next entry releases
     *       it). A client destroyed directly from its own callback is undefined behaviour, as in 3.3.0: let the callback
     *       own the last reference, or call `disconnect()` and destroy the client once the callback has returned. A Debug
     *       build of the module stops there and says so (Huly QB-1363).
     */
    explicit Client(qb::io::uri const &uri);
    /**
     * @brief Destructor: fails all outstanding requests and tears down the connection.
     * @details Every request in flight or queued hears once, with a 503 ("HTTP/3 client destroyed"), and every
     *          `connect()` still waiting hears `false` once. From one of those callbacks a request pushed, alone or
     *          in a batch, is answered inside the push (503, "HTTP/3 client disconnect") -- and one pushed from
     *          inside THAT answer is refused by the return value alone, its callback never called --, and a
     *          `connect()` is refused: it returns false and its callback is never called. A callback that throws is
     *          logged.
     *          A client with static storage is destroyed after its thread's event loop (`listener::current`,
     *          which `exit()` destroys first): the callbacks then run there, where nothing can be asked of the
     *          loop any more (Huly QB-1246). The coroutines parked on the awaiter forms were destroyed with it.
     */
    ~Client();

    Client(Client const &)            = delete;
    Client &operator=(Client const &) = delete;

    /**
     * @brief Begin connecting (if not already connected/connecting).
     * @param callback Invoked with the connection outcome; may be null. Called inside this call only when the client
     *                 is already connected, no callback of this client is on the stack and no answer is owed -- on
     *                 the client's turn of the loop otherwise. Asked while a close is under way -- from a callback of
     *                 disconnect(),
     *                 of a read that has just disconnected, or of a read that lost its connection -- the attempt starts
     *                 once that close has run; a disconnect() before the attempt starts gives it up (it hears `false`).
     *                 The host is resolved here, by a blocking lookup as the HTTP/1.1 and HTTP/2 clients' connector makes:
     *                 every address of the family the URI names (IPv4 for a host name), in the resolver's order, each
     *                 dialled in turn for its share of the connect timeout, which covers the lookup too. QUIC's
     *                 handshake bound follows it (`handshake_timeout` applies only with no connect timeout); QUIC's
     *                 `idle_timeout` is left as set, and ends an attempt that hears nothing when it is the shorter.
     *                 The name given stays the one sent as SNI and checked against the certificate.
     * @return @c true when the callback will hear the outcome -- of an attempt that cannot start too (a name that does
     *         not resolve, no UDP socket), on a later turn of the loop, as on the two other clients. @c false when
     *         nothing starts: the attempt of a client with no shared owner cannot, or there is no memory to end the
     *         connection of a QUIC backend that was replaced, and the callback hears `false`, once (inside this call
     *         for the first); or the client is being destroyed, and the callback is never called.
     */
    bool connect(ConnectionCallback callback);
    /**
     * @brief Coroutine-awaiter variant of connect().
     * @return An awaiter resolving to the ConnectResult of the attempt. Awaited from a callback the client runs for a
     *         close or a failure: `false`, "HTTP/3 connection is closing", on the client's turn of the loop.
     */
    [[nodiscard]] qb::http::async::awaiter<ConnectResult> connect();
    /// Fail all outstanding requests and close the QUIC connection.
    /// Exceptions from callbacks are logged and contained. The remaining callbacks still run.
    void disconnect();

    /// @return @c true once the QUIC connection is up and HTTP/3 is ready.
    [[nodiscard]] bool
    is_connected() const noexcept {
        return _is_connected && _h3_ready;
    }
    /// @return @c true while a connection attempt is in progress.
    [[nodiscard]] bool
    is_connecting() const noexcept {
        return _is_connecting;
    }

    /**
     * @brief Queue a request, delivering the response via @p callback -- or throw what its own submission threw.
     * @param request  Request to send (made absolute against the base origin).
     * @param callback Response handler; must be non-null. A request the client refuses at once -- another origin,
     *                 the pending bound, a disconnect() under way, the server's GOAWAY, a submission the connection
     *                 cannot take -- is answered inside this call when no callback of this client is on the stack and
     *                 no answer is owed; otherwise on the client's turn of the loop, in the order the client came to
     *                 owe its answers. A callback that pushes back at every refusal is never called from inside its
     *                 own push. Bound such a retry all the same, with a delay: it spins otherwise.
     *                 With callbacks that run no loop turn of their own, no callback of a client is called inside
     *                 another one of the same client: nesting is exactly one outside the destructor -- and what a
     *                 disconnect() called from a callback ends is heard on the client's turn too.
     *                 A callback that runs the loop -- qb::io::async::run(), run_once(), run_until(), run_sync() --
     *                 receives inside that loop whatever the client owes, its own refusals included: one that pushes
     *                 a refused request back and then runs the loop recurses once per refusal. To relaunch without
     *                 nesting, push back and return.
     * @return @c false if @p callback is null; if the request would take the queued + active count past
     *         set_max_pending_requests() -- @p callback then hears a 503, inside the call or on that turn, as
     *         with the HTTP/1.1 and HTTP/2 clients; or if the push is made from inside the answer of a push the
     *         destructor refused, where @p callback is never called. @c true otherwise, an invalid request (400)
     *         or one refused after the server's GOAWAY (503) included: those are answered through @p callback --
     *         or, when the end of a replaced connection could not be scheduled twice, answered `unavailable` at once.
     */
    bool push_request(qb::http::Request request, ResponseCallback callback);
    /**
     * @brief Queue a request and return its cancellation id.
     * @param request  Request to send (made absolute against the base origin).
     * @param callback Response handler; must be non-null.
     * @return The request id, or 0 if the request was rejected/failed synchronously.
     */
    [[nodiscard]] request_id push_request_with_id(qb::http::Request request, ResponseCallback callback);
    /**
     * @brief Cancel a queued or in-flight request by id; its callback hears so as a refusal is heard (push_request()).
     * @param id     Request id from push_request_with_id().
     * @param reason Reason text used in the synthesized error response.
     * @return @c true if a matching request was found and cancelled.
     */
    bool cancel_request(request_id id, std::string const &reason = "HTTP/3 request cancelled");
    /**
     * @brief Coroutine-awaiter variant of push_request().
     * @param request Request to send.
     * @return An awaiter resolving to the response (or a synthesized error).
     */
    [[nodiscard]] qb::http::async::awaiter<qb::http::Response> push_request(qb::http::Request request);
    /**
     * @brief Queue a batch and deliver its responses in request order.
     *
     * The return value and the callback answer different questions. Never resubmit the batch because the call
     * returned `false`. Read each response at its request's index.
     *
     * @return A member refused by the pending request limit gets a 503 and makes the call return `false`. Other
     * members can still run. A validation error alone does not make the call return `false`. With a callback, the
     * call otherwise returns `true` and an empty batch produces an empty vector. The callback runs once in request
     * order, even after a limit refusal. For an empty or fully refused batch it can run inside the call or on the
     * client's turn of the loop.
     *
     * One exception applies during destruction. A push made inside the answer to a push the destructor refused
     * returns `false` without calling its callback, even for an empty batch. Without a callback, a nonempty batch
     * returns `false` and queues nothing, and an empty one returns `true`: there is nothing to send and nobody to
     * tell.
     */
    bool push_requests(std::vector<qb::http::Request> requests, BatchResponseCallback callback);
    /**
     * @brief Coroutine-awaiter variant of push_requests().
     * If the client is gone at first await, each request gets a 503 with client_errc::unavailable.
     * @param requests Requests to send.
     * @return An awaiter resolving to the vector of responses.
     */
    [[nodiscard]] qb::http::async::awaiter<std::vector<qb::http::Response>> push_requests(std::vector<qb::http::Request> requests);

    /// Set the max number of concurrent request streams to keep in flight.
    void
    set_max_concurrent_streams(std::size_t value) noexcept {
        _max_concurrent_streams = value;
    }
    /// Set the cap on queued+active requests (bounds `_pending_requests`); a push past the
    /// bound is refused with 503 -- a single push, or each batch member past it (see
    /// push_requests()) --, heard as every refusal known at once (push_request()). The setter
    /// mirrors `http2::Client` for API parity.
    void
    set_max_pending_requests(std::size_t value) noexcept {
        _max_pending_requests = value;
    }
    /// Set the maximum accepted response body size, in bytes; 0 = none.
    void
    set_max_body_size(std::size_t value) noexcept {
        _max_body_size = value;
    }
    /// Set the connection-establishment timeout (zero disables it). A connect() under way keeps the one it began with.
    void
    set_connect_timeout(qb::duration value) noexcept {
        _connect_timeout = value;
    }
    /// Set the limit for future requests. Each request keeps the value at its push, including each batch member.
    /// The limit runs from acceptance through the response, including queue, connection and retry time.
    /// A coroutine pushes at the first await. Zero or less gives that request no limit.
    void
    set_request_timeout(qb::duration value) noexcept {
        _request_timeout = value;
    }
    /// Enable/disable automatic reconnection while work is outstanding.
    void
    set_auto_reconnect(bool value) noexcept {
        _auto_reconnect = value;
    }
    /// Enable/disable TLS peer-certificate verification.
    /// Kept out of line: AppleClang 21 at -O3 misaddressed this field when
    /// inlined into a large consumer translation unit (QB-939).
    QB_NOINLINE void set_verify_peer(bool value) noexcept;

    /// @return Tuple of (total, successful, failed) request counters.
    [[nodiscard]] std::tuple<std::uint64_t, std::uint64_t, std::uint64_t>
    get_stats() const noexcept {
        return {_total_requests, _successful_requests, _failed_requests};
    }

    /// @return Number of requests currently in flight (active streams).
    [[nodiscard]] std::size_t
    get_active_request_count() const noexcept {
        return _active_requests.size();
    }

    /// @return Number of streams the HTTP/3 connection still keeps state for: the control and QPACK
    ///         streams for the life of the connection, a request stream until it closes. Zero when
    ///         not connected. It does not grow with the number of requests made.
    [[nodiscard]] std::size_t
    get_stream_state_count() const noexcept {
        return _h3 ? _h3->stream_state_count() : 0;
    }

    /// @return The configured maximum response body size, in bytes; 0 = none.
    [[nodiscard]] std::size_t
    max_body_size() const noexcept {
        return _max_body_size;
    }
    /// The HTTP/3 name retained for callers of 3.3.
    [[nodiscard]] std::size_t
    max_http3_body_size() const noexcept {
        return max_body_size();
    }
    /// @return The base origin URI this client is bound to.
    [[nodiscard]] qb::io::uri const &
    get_base_uri() const noexcept {
        return _base_uri;
    }

    // --- HTTP/3 transport hooks used by the protocol layer (h3_connection) ---

    /// Open a new unidirectional QUIC stream; @return its stream id.
    std::uint64_t open_http3_unidirectional_stream(std::uint64_t connection_id);
    /// Write @p data on @p stream_id, optionally finishing the stream (@p fin).
    void send_http3_stream_data(std::uint64_t connection_id, std::uint64_t stream_id, std::string_view data, bool fin);
    /// Grant @p bytes of additional flow-control credit on @p stream_id.
    void extend_http3_stream_credit(std::uint64_t connection_id, std::uint64_t stream_id, std::uint64_t bytes);
    /// Reset (abort sending on) @p stream_id with @p app_error_code.
    void reset_http3_stream(std::uint64_t connection_id, std::uint64_t stream_id, std::uint64_t app_error_code);
    /// Gives up the stream of a request that ended here: nothing more of it leaves, its reset asked until it does.
    void give_up_stream(std::uint64_t stream_id) noexcept;
    /// Request the peer stop sending on @p stream_id with @p app_error_code.
    void stop_http3_stream(std::uint64_t connection_id, std::uint64_t stream_id, std::uint64_t app_error_code);
    /// Close the QUIC connection with @p app_error_code and @p reason.
    void close_http3_connection(std::uint64_t connection_id, std::uint64_t app_error_code, std::string_view reason);
    /// The transport refused a send -- it threw, nothing of it taken --: it is asked again from the loop, until it takes it.
    void on_http3_transport_refused() noexcept;
    /// Notification that @p bytes on @p stream_id have been acknowledged (no-op).
    void on_http3_stream_acked(std::uint64_t stream_id, std::uint64_t bytes);
    /// Notification that @p stream_id closed; fails the request if still active.
    void on_http3_stream_closed(std::uint64_t stream_id, std::uint64_t app_error_code);
    /// Notification of graceful server shutdown; fails all pending requests.
    void on_http3_shutdown(std::uint64_t connection_id, std::uint64_t last_stream_id);
    /// Deliver a completed @p response for @p stream_id to its request callback.
    void on_http3_response(std::uint64_t stream_id, qb::http::Response response);

protected:
    /// QUIC: the backend was replaced, or is started again after its close: the connection the old one carried has ended
    /// unless the start is this client's own. `noexcept`, as the endpoint's `set_backend()`: nothing is told here.
    void dispatch(qb::io::async::quic::backend_replaced const &) noexcept override;
    /// Schedules the end of the replaced connection for the client's next turn; false when it could not be.
    bool schedule_replaced_end() noexcept;
    /// An owed end scheduled again, and an owed last release deferred, by an entry into the client: a push, connect(),
    /// disconnect(), a request's timeout, an event the loop delivers.
    void pay_owed_end() noexcept;
    /// QUIC: connection established; validate ALPN and flush pending requests.
    void dispatch(qb::io::async::quic::event::connected const &ev) override;
    /// QUIC: connection closed; fail outstanding work and maybe reconnect.
    void dispatch(qb::io::async::quic::event::connection_closed const &ev) override;
    /// QUIC: inbound stream data; forward to the HTTP/3 connection parser.
    void dispatch(qb::io::async::quic::event::stream_data const &ev) override;
    /// QUIC: stream data acknowledged; forward the ack offset to HTTP/3.
    void dispatch(qb::io::async::quic::event::stream_data_acked const &ev) override;
    /// QUIC: stream closed; route to on_http3_stream_closed().
    void dispatch(qb::io::async::quic::event::stream_closed const &ev) override;
    /// QUIC: the server raised the stream credit (MAX_STREAMS, or its initial one); submit what waited for it.
    void dispatch(qb::io::async::quic::event::stream_limit_raised const &ev) override;
    void dispatch(qb::io::async::quic::event::peer_stop_sending const &ev) override;

private:
    /// Validate scheme and capture base URI/host from @p uri.
    void initialize_from_uri(qb::io::uri const &uri);
    /// Rewrite a relative request URI to an absolute one against the base origin.
    void ensure_absolute_uri(qb::http::Request &request);
    /// Validate/normalize @p request; @return an error response if rejected.
    [[nodiscard]] std::optional<qb::http::Response> prepare_request(qb::http::Request &request);
    /// Admit one request (push_request() and push_request_with_id()); @return its id, or 0 when it
    /// was answered at once. @p refused_by_bound is set when the pending bound refused it.
    /// @p callback is the push's own parameter: moved from there, once, into what keeps it.
    [[nodiscard]] request_id admit_request(qb::http::Request request, ResponseCallback &callback, bool &refused_by_bound);
    /// Submit as many queued requests as the concurrency limit allows. @p who brought the pass here: a call of the
    /// program (a push, a cancellation), or the loop. @p own_request / @p own_batch name what that call is itself pushing,
    /// 0 for none: a submission of it that an exception cuts short has that exception for its one outcome. When the
    /// callback of a request refused in the pass throws, under a call of the program, the pass runs again for the others
    /// and the first exception goes on once that is done. @p moved_from is the callback of @p own_request as the push moved
    /// from it: a copy of its closure left there ends with the pass, inside a call.
    void process_pending_requests(from who = from::the_loop, std::uint64_t own_request = 0, std::uint64_t own_batch = 0,
                                  ResponseCallback *moved_from = nullptr);
    /// The pass itself: process_pending_requests() holds the client around it, and takes back under that hold what its
    /// caller pushed when an exception leaves the pass. With @p a_throw_is_kept, the pass that runs again: what the
    /// callback of a request refused here throws is dropped, and the pass goes on.
    /// What it takes back is @p taken: its caller ends it, last (let_go()).
    struct taken_back;
    void submit_pending(from who, std::uint64_t own_request, std::uint64_t own_batch, taken_back &taken, bool a_throw_is_kept = false);
    /// Takes back, unanswered, what a call of the program pushed and an exception is leaving that call with: the request
    /// @p request_id, or every member of the batch @p batch_id and the batch with its callback -- queued, in flight (its
    /// answer is dropped when it comes) or answered already with that answer still owed. Never throws.
    void withdraw(std::uint64_t request_id, std::uint64_t batch_id) noexcept;
    /// What a push takes back, out of the client's tables. Its callbacks are the program's, and so is the end of what they
    /// hold, which may push, connect or disconnect: they end last, by let_go() (Huly QB-1284).
    struct taken_back {
        std::unique_ptr<RequestContext>      request;
        std::unique_ptr<BatchRequestContext> batch;
        std::function<void()>                owed;
    };
    /// withdraw()'s first half: what it takes back leaves the tables for @p taken, and none of its callbacks ends.
    void take_back(taken_back &taken, std::uint64_t request_id, std::uint64_t batch_id) noexcept;
    /// Its second: ends what @p taken holds, inside a call of this client. The caller holds the client, and reads nothing it
    /// had read of it.
    void let_go(taken_back &taken) noexcept;
    /// Mark the connection up, notify callbacks, and flush pending requests -- once this side's own streams are bound.
    void handle_connection_success(std::string const &alpn);
    /// Mark the connection down, notify callbacks, and fail all requests. @p who gives those answers: the loop, or the
    /// client itself when a submission the program's own call made lost the connection.
    /// A connection that ended or never came up: what was written on it fails with @p in_flight, what was not
    /// `unavailable` (Huly QB-1284). Where no connection came up -- dial(), next_attempt(), the connect's deadline, an
    /// ALPN refused, own streams refused -- no request is in flight: @p in_flight has no reader, every request fails `unavailable`.
    void handle_connection_failure(std::string_view error, std::error_code const &in_flight, from who = from::the_loop);
    /// What a request in flight fails with when its connection ends without an error a stream told: `protocol` when
    /// this client closed it for an error of the server's, `std::errc::not_enough_memory` when it did for want of memory
    /// (`_closed_for`), `connection_closed` otherwise.
    [[nodiscard]] std::error_code ended_in_flight() const noexcept;
    /// Close an unsuccessful QUIC attempt without delivering its own close event twice; @p app_error_code goes on the wire.
    void close_failed_transport(std::string_view reason, std::uint64_t app_error_code = 0) noexcept;
    /// Fail every pending/active request and batch with @p error.
    [[nodiscard]] std::exception_ptr fail_all_requests(std::string_view error, std::error_code const &in_flight, from who = from::the_loop);
    /// The destructor's last step, after the close: what no pass could answer -- an allocation failed -- out of the
    /// client's tables, then destroyed, unheard, while the client is whole -- and the callbacks it refused meanwhile. With
    /// nothing left, empty tables swapped.
    void let_go_of_unanswered_requests() noexcept;
    void complete_disconnect(
        from who = from::the_loop); ///< The close itself, no read or submission on the stack: starts, at its end, a connect() queued meanwhile
    /// Fail the active request on @p stream_id with @p status and @p error.
    void fail_request(std::uint64_t stream_id, std::string_view error, qb::http::status status, std::error_code const &failure,
                      from who = from::the_loop);
    /// Fail the pending request with @p request_id with @p status and @p error.
    void fail_pending_request(RequestContext &waits, std::string_view error, qb::http::status status, std::error_code const &failure);
    /// Whether an answer @p who gives is given now, or kept for the client's turn (the rule above `_owed`).
    [[nodiscard]] bool given_now(from who) const noexcept;
    /// Calls @p fn, a callback of the program, now: counted while it runs. The caller holds the client; what @p fn throws
    /// goes on to it.
    template <typename Fn>
    void call_now(Fn &&fn);
    /// Moves @p callback, the program's, to its @p place in this client. A standard library may copy or end a closure inside
    /// that move, which is the program's code: it runs inside a call of this client, which the caller holds. No state read
    /// before it stands after it (Huly QB-1284).
    template <typename Callback>
    void keep(Callback &place, Callback &callback) noexcept;
    /// Keeps @p answer, a closure that ends its callback as it calls it, for the client's turn, which is asked.
    /// @p request / @p batch: whose answer it is, 0 for neither.
    /// One there is no memory to keep is heard now instead, once, inside the call that gives it: ahead of those owed before
    /// it, which are heard on the turn, in their order (Huly QB-1284).
    template <typename Answer>
    void owe(Answer answer, std::uint64_t request = 0, std::uint64_t batch = 0) noexcept;
    /// Whether the requests waiting and in flight reach set_max_pending_requests(), and the answer of one past it.
    [[nodiscard]] bool               at_the_bound() const noexcept;
    [[nodiscard]] qb::http::Response refused_at_the_bound();
    /// An answer the client gives by itself, now or kept: @p answer, the completion of a coroutine's call.
    void answer_by_itself(std::function<void()> answer);
    /// The same to @p callback, the program's, of a push refused inside itself: ended inside a call of this client either
    /// way, so that the push returns with no copy of its closure left to end under it.
    template <typename Callback, typename Answer>
    void answer_by_itself(Callback &callback, Answer answer);
    /// Log and contain exceptions from callbacks during a disconnect or loop delivery. Rethrow for other direct calls.
    void escaped(from who);
    /// The outcome of a connect(), told to @p callback, which ends with that call: now, or kept.
    void tell_connect(ConnectionCallback &callback, bool ok, std::string const &error, from who);
    /// The outcome of the connect()s that @p waited, taken out of the client: every one hears, whatever another throws or
    /// ends. @return the first exception, for the program's call to throw on; none under the loop, which contains them.
    std::exception_ptr tell_connects(qb::http::detail::callable_list<ConnectionCallback> waited, bool ok, std::string_view error, from who);
    /// The answer of @p batch, out of the registry, told to its callback, which ends with that call: now, or kept.
    void tell_batch(BatchRequestContext &batch, from who, std::uint64_t batch_id);
    /// The answer of one request -- its response, a failure, a refusal --: its timer is stopped first; a member of a
    /// batch is recorded in its batch at once (the batch's callback is the answer); a request's own callback is called
    /// now, or kept behind what is owed. Every answer of a request goes through here.
    void give(RequestContext &ctx, qb::http::Response &&response, from who = from::the_loop);
    /// One member of a batch has its answer: recorded; the batch's callback is told when it was the last.
    void batch_member_answered(std::uint64_t batch_id, std::size_t index, qb::http::Response &&response, from who);
    /// Asks the client's turn of the loop, if it is not asked; false when it cannot be (an allocation).
    bool ask_turn() noexcept;
    /// The client's turn: what was owed as it starts is heard, in order.
    void run_turn() noexcept;
    /// Whether the connect() under way has a deadline, by the timeout read as it began: a set_connect_timeout() meanwhile is
    /// for the next one, as on HTTP/2 (Huly QB-1373).
    [[nodiscard]] bool
    connect_is_bounded() const noexcept {
        return _connect_deadline != std::chrono::steady_clock::time_point{};
    }
    /// Arm the one-shot connect-timeout callback, for what is left of the connect timeout.
    void arm_connect_timeout();
    /// The deadline of a connect() asked at @p asked, by the timeout set now; zero with none.
    [[nodiscard]] std::chrono::steady_clock::time_point
    deadline_from(std::chrono::steady_clock::time_point asked) const noexcept {
        return _connect_timeout > qb::duration::zero() ? asked + _connect_timeout : std::chrono::steady_clock::time_point{};
    }
    /// connect() once the host is resolved: dials @p candidates in turn, until @p deadline (deadline_from()).
    /// @p place holds the callback of that connect(), none when it is null.
    bool dial(std::vector<qb::io::endpoint> candidates, std::unique_ptr<connect_place> place, std::chrono::steady_clock::time_point deadline,
              std::error_code const &resolution = {});
    /// Dials the next address that takes an attempt, and arms its share; false when none is left.
    [[nodiscard]] bool start_attempt();
    /// What kept this connect() from starting any attempt, for the log: no socket, or a first datagram the network refused.
    [[nodiscard]] const char *why_nothing_started() const noexcept;
    /// The address under way is given up -- its share ended, or QUIC gave it up first: closed without a word, the next
    /// one dialled; the connect() fails when none is left to start.
    void next_attempt(std::string_view why);
    /// Starts the connect() asked while a close was deferred, its teardown now complete: each callback joins the one attempt.
    void start_deferred_connect();
    /// The end of the connection a replaced backend ended (dispatch(backend_replaced)), on the client's turn: as the close's own.
    void end_replaced_connection(std::uint64_t epoch);
    /// Gives up that connect(): a disconnect() came after it, or the destructor. Its callbacks hear `false` with the close.
    void give_up_deferred_connects();
    /// connect(), until @p deadline (deadline_from()): that of a connect() held back was set as it was asked.
    [[nodiscard]] bool connect_until(ConnectionCallback &callback, std::chrono::steady_clock::time_point deadline);
    /// Whether connect() is answered where it stands, @p callback told: this client is connected (@c true), or the end of a
    /// replaced connection is owed still (@c false). No value: it has to wait, or to dial.
    [[nodiscard]] std::optional<bool> connect_answered(ConnectionCallback &callback);
    /// Whether the connection before is being torn down, so that a connect() waits for that.
    [[nodiscard]] bool old_connection_closes() const noexcept;
    /// Times @p ctx, once: it has come to rest. Its timer is armed when a request timeout is set.
    void time(RequestContext &ctx);
    /// The refusal of a request that was queued: the request ends here, its timer with it, and its callback hears
    /// @p response as an answer the client gives by itself (give()).
    void refuse_request(std::unique_ptr<RequestContext> ctx, qb::http::Response response);
    /// The timer of the request @p request_id fired: fails it if its timeout has passed, arms the timer again if not.
    void request_timed_out(std::uint64_t request_id) noexcept;
    /// Arms the timeout of every queued request that has none yet: the last of the queue.
    void time_pending() noexcept;
    /// @return @c true if any pending request, active request, or batch remains.
    [[nodiscard]] bool has_pending_or_active_work() const noexcept;
    /// Build a text/plain error response with @p status and @p message.
    /// A response the client makes itself, `Response::failure` @p failure: a required argument of every function that
    /// makes one, so that no site can leave it out (Huly QB-1284). Its text or its fields are left out when there is no memory
    /// for them, never its status nor its failure.
    [[nodiscard]] static qb::http::Response create_error_response(qb::http::status status, std::string_view message,
                                                                  std::error_code const &failure) noexcept;
};

/// Convenience lowercase alias for Client.
using client = Client;

/**
 * @brief Create a shared HTTP/3 client bound to @p base_uri.
 * @param base_uri Base origin URI; must use the @c https scheme.
 * @return A @c std::shared_ptr owning the new client.
 * @throws std::invalid_argument if the scheme is not @c https.
 */
std::shared_ptr<Client> make_client(std::string const &base_uri);
/**
 * @brief Create a shared HTTP/3 client bound to @p uri.
 * @param uri Base origin URI; must use the @c https scheme.
 * @return A @c std::shared_ptr owning the new client.
 * @throws std::invalid_argument if the scheme is not @c https.
 */
std::shared_ptr<Client> make_client(qb::io::uri const &uri);

} // namespace qb::http3
