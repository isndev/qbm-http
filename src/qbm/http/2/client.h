/**
 * @file qbm/http/2/client.h
 * @brief HTTP/2 client interface for qb-io framework
 *
 * This file provides a high-level HTTP/2 client interface built on top of
 * the qb-io asynchronous framework. It includes:
 *
 * - Modern C++ HTTP/2 client with callback-based API
 * - Connection management with automatic reconnection support
 * - Request multiplexing and stream management
 * - Batch request processing for improved efficiency
 * - Configurable timeouts for connections and requests
 * - Response and error callback handling
 * - Integration with HTTP/1.1 request/response objects
 * - Factory functions for easy client creation
 *
 * @code
 * // Example HTTP/2 client usage:
 * auto client = qb::http2::make_client("https://api.example.com");
 * client->connect([client](bool connected, const std::string &error_message) {
 *     if (connected) {
 *         qb::http::Request req(qb::io::uri("https://api.example.com/data"));
 *         client->push_request(std::move(req), [client](qb::http::Response res) {
 *             // Handle response: a client that nothing holds any more fails its requests, so this callback holds it too
 *         });
 *     }
 * });
 * @endcode
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#pragma once

// HTTP/2 is TLS-only here: qb::http2::Client derives from
// qb::io::async::tcp::client<Client, qb::io::transport::stcp>, and `stcp` -- the SSL/TLS
// transport -- only exists when qb was built with OpenSSL. Without this guard an SSL-off build
// that includes this header DIRECTLY got a raw template diagnostic in the middle of a base-clause,
//     2/client.h:144:68: error: no member named 'stcp' in namespace 'qb::io::transport'
// naming neither SSL nor HTTP/2. It never fired through the umbrella (qbm/http/http.h wraps
// ./2/http2.h in #ifdef QB_HAS_SSL) which is why the whole SSL-off consumer suite stayed green;
// the installed-header sweep is what reaches it. Eleven sibling headers already self-diagnose
// this way -- ws/ws.h, auth.h, the HTTP/3 set -- and these two were the exceptions.
#ifndef QB_HAS_SSL
#error "HTTP/2 requires OpenSSL crypto library (qb::io::transport::stcp)"
#endif

#include <chrono>
#include <cstdint>
#include <deque>
#include <exception>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <qb/io/async.h>
#include <qb/io/protocol/handshake.h>
#include <qb/io/uri.h>
#include <qb/system/container/unordered_map.h>
#include <qb/uuid.h>

#include "../coro.h"
#include "../detail/callable.h"
#include "../detail/waiting_line.h"
#include "../logger.h"
#include "../request.h"
#include "../response.h"
#include "../retry_policy.h"
#include "protocol/client.h"

namespace qb::http2 {

/**
 * @brief Response callback type for single requests
 */
using ResponseCallback = std::function<void(qb::http::Response)>;

/**
 * @brief Response callback type for batch requests
 */
using BatchResponseCallback = std::function<void(std::vector<qb::http::Response>)>;

/**
 * @brief Connection state callback
 */
using ConnectionCallback = std::function<void(bool connected, const std::string &error_message)>;

/**
 * @brief The automatic reconnection's backoff (Huly QB-103): `qb::http::RetryPolicy`, the same
 *        shape as `qb::redis::RetryPolicy` -- see `enable_auto_reconnect()` for the run it drives.
 */
using RetryPolicy = qb::http::RetryPolicy;

/**
 * @brief Result returned by the coroutine-style `connect()` awaiter.
 *
 * Boolean-convertible so that call sites read naturally:
 * @code
 * if (!co_await client->connect()) co_return;   // false on failure
 * @endcode
 */
struct ConnectResult {
    bool        ok{false};
    std::string error_message;

    explicit
    operator bool() const noexcept {
        return ok;
    }
};

/**
 * @brief Request context for tracking pending requests
 */
struct RequestContext {
    qb::http::Request                     request;
    ResponseCallback                      callback;
    std::chrono::steady_clock::time_point created_at;
    qb::duration                          timeout{}; ///< Limit at admission, measured from created_at. A nonpositive value means no limit.
    uint32_t                              stream_id = 0;
    bool                                  completed = false;
    /// The batch this request is a member of, and its place there; 0 for a request with a callback of its own. A member
    /// has no callback: its answer is recorded in its batch, whose callback is what the program hears. TAKEN_BACK, a number
    /// no batch is given: its push took it back in flight, where no reset could be written; its answer is dropped, and its
    /// callback ends unheard with it.
    static constexpr std::uint64_t TAKEN_BACK = ~std::uint64_t{0};

    std::uint64_t batch_id    = 0;
    std::size_t   batch_index = 0;
    /// Its number among the requests pushed on this client, a member of a batch included: the queue of those that wait
    /// is in the order of these numbers. What a push names when an exception leaves it and it takes its request back.
    std::uint64_t id = 0;
    /// The key in the registry and neighbours in push order. With a common timeout this is also deadline order.
    std::uint32_t   sent_as    = 0;
    RequestContext *due_before = nullptr;
    RequestContext *due_after  = nullptr;
    /// While it waits: the request that waits ahead of it and the one that waits behind it (qb::http::detail::waiting_line).
    RequestContext *waits_ahead  = nullptr;
    RequestContext *waits_behind = nullptr;
};

/**
 * @brief Batch request context for tracking multiple requests
 */
struct BatchRequestContext {
    std::vector<qb::http::Request>        requests;
    BatchResponseCallback                 callback;
    std::vector<qb::http::Response>       responses;
    std::chrono::steady_clock::time_point created_at;
    qb::unordered_map<uint32_t, size_t>   stream_to_index; // stream_id -> request index
    size_t                                completed_count = 0;
    bool                                  all_completed   = false;
    /// The numbers its queued members were given (RequestContext::id), one after the other: from @c first_member up
    /// to, not including, @c members_end. What takes a batch back finds its members by them.
    std::uint64_t first_member = 0;
    std::uint64_t members_end  = 0;
};

/**
 * @brief Test seam: what no call of the public surface reaches -- requests in flight with no connection, the steps the
 *        loop runs for them, and what those steps read. Declared only; the qbm-http test suite defines it, no production
 *        code names it.
 */
struct ClientTestPeer;

/**
 * @brief Modern HTTP/2 client with elegant async API
 *
 * This client provides a clean, modern interface for HTTP/2 communication:
 * - Automatic connection management with ALPN negotiation
 * - Internal stream ID management
 * - Support for concurrent requests
 * - Batch request processing
 * - Automatic reconnection on connection loss
 * - Built-in timeout handling
 * - Connection pooling ready design
 *
 * Usage examples:
 * ```cpp
 * // Single request
 * auto client = http2::make_client("https://example.com");
 * client->push_request(request, [](auto response) {
 *     // Handle response
 * });
 *
 * // Batch requests
 * client->push_requests(requests, [](auto responses) {
 *     // Handle all responses in order
 * });
 * ```
 */
class Client
    : public std::enable_shared_from_this<Client>
    , public qb::io::async::tcp::client<Client, qb::io::transport::stcp>
    , public qb::io::use<Client>::timeout {
public:
    using H2Protocol        = qb::protocol::http2::ClientHttp2Protocol<Client>;
    using HandshakeProtocol = qb::io::protocol::handshake<Client>;
    using BaseTcpClient     = qb::io::async::tcp::client<Client, qb::io::transport::stcp>;
    friend struct ClientTestPeer;

private:
    // Connection state
    qb::io::uri                           _base_uri;
    qb::uuid                              _client_id;
    std::string                           _host;
    uint16_t                              _port;
    bool                                  _is_connected                        = false;
    bool                                  _is_connecting                       = false;
    bool                                  _handshake_completed                 = false;
    bool                                  _received_graceful_goaway            = false;
    bool                                  _preserve_pending_on_next_disconnect = false;
    std::chrono::steady_clock::time_point _connect_started_at{};
    // The connector's epoch (Huly QB-103): `start_connection()` bumps it and the connector's
    // completion carries the value it was started with, so a completion the client has given up
    // on -- its own deadline fired first, or `disconnect()` was called while it was in flight --
    // is dropped (its socket closes with the callback's argument) instead of clobbering the state
    // of whatever came after it. `_transport_started` says the connector's socket was handed to
    // the transport and `start()`ed, i.e. that a `disconnected` event will follow a close;
    // `_transport_closing` says that close was asked and its `disconnected` has not run yet -- so
    // a `disconnected` arriving while a NEWER connector is pending is the old transport's, stale.
    std::uint64_t _connect_epoch     = 0;
    bool          _connector_pending = false;
    bool          _transport_started = false;
    bool          _transport_closing = false;
    // Which connection a close owns (Huly QB-1246): the transports this io has started, counted -- the count is the number
    // of the last one --, and the number of the last one whose `disconnected` has run. A close writes down the number of
    // the transport it ends before it calls the callbacks of what it ends, and ends that transport after them only if it
    // has not ended meanwhile: a callback that runs the loop can see it end and the next connection come up, which is not
    // this close's to end.
    std::uint64_t _transports_started = 0;
    std::uint64_t _transport_ended    = 0;
    // A connect() asked while a transport is closing starts only once that transport's
    // `disconnected` has run: libev invokes pending events LIFO, so a connector started now could
    // complete -- and `start()` the new transport -- BEFORE the old transport's deferred dispose,
    // which would then find `_reason` reset, dispose the NEW transport as "Connection lost" and stop
    // its watcher. The HTTP/1.1 client defers its reconnects for the same reason.
    bool _connect_after_close = false;

    // Protocol handlers
    H2Protocol *_h2_protocol = nullptr;

    // Request management
    /**
     * @brief Requests in flight indexed by key, stream and push time. Only hold(), release() and release_all()
     *        change the indexes.
     * @details A walk of the map reads every slot it ever grew to. The linked list visits only live requests.
     *          With a common timeout its head has the earliest deadline. With mixed timeouts the timer walks
     *          the list. GOAWAY and withdrawal always need push order, regardless of deadlines.
     *          The queue is sent from its front, so a request sent is the latest pushed of those
     *          in flight and hold() reads none to place it; one sent after a later-pushed one -- a callback under a send
     *          that sends another first -- is placed by its instant, the requests pushed after it read. A request that
     *          fails on its stream is found by that stream. The map's keys, insertions and erasures are what they were: its
     *          walk order -- the order a close answers in -- is unchanged. A timeout and a GOAWAY answer from the order.
     */
    class in_flight_requests {
    public:
        /// The client's own, never copied nor moved: it and its requests are linked to one another by address.
        in_flight_requests()                                      = default;
        in_flight_requests(in_flight_requests const &)            = delete;
        in_flight_requests &operator=(in_flight_requests const &) = delete;
        in_flight_requests(in_flight_requests &&)                 = delete;
        in_flight_requests &operator=(in_flight_requests &&)      = delete;

        using map_type       = qb::unordered_map<uint32_t, std::unique_ptr<RequestContext>>;
        using iterator       = map_type::iterator;
        using const_iterator = map_type::const_iterator;

        [[nodiscard]] iterator
        begin() noexcept {
            return _by_key.begin();
        }
        [[nodiscard]] iterator
        end() noexcept {
            return _by_key.end();
        }
        [[nodiscard]] const_iterator
        begin() const noexcept {
            return _by_key.begin();
        }
        [[nodiscard]] const_iterator
        end() const noexcept {
            return _by_key.end();
        }
        [[nodiscard]] iterator
        find(uint32_t const key) {
            return _by_key.find(key);
        }
        [[nodiscard]] std::size_t
        size() const noexcept {
            return _by_key.size();
        }
        [[nodiscard]] bool
        empty() const noexcept {
            return _by_key.empty();
        }
        /// The slots a walk of the map reads: every one it ever grew to.
        [[nodiscard]] std::size_t
        slots() const noexcept {
            return _by_key.bucket_count();
        }
        /// @p context, sent on its stream under @p key, placed in the order by its push's instant: after every request
        /// pushed no later. Nothing is held when an allocation fails, and @p context is still the caller's.
        void hold(uint32_t key, std::unique_ptr<RequestContext> &&context);
        /// The request at @p it, out of the registry and of both indexes; @return it.
        [[nodiscard]] std::unique_ptr<RequestContext> release(iterator it) noexcept;
        /// Every request, out: the map as it was, for what answers them in its order; the indexes are empty.
        [[nodiscard]] map_type release_all() noexcept;
        /// The oldest request in flight, null with none.
        [[nodiscard]] RequestContext const *
        oldest() const noexcept {
            return _oldest;
        }
        /// The request in flight that was pushed last; null with none.
        [[nodiscard]] RequestContext *
        last_pushed() noexcept {
            return _newest;
        }
        /// The request in flight on @p stream_id; end() with none. One entry is read, counted in @p reads. Were two
        /// requests ever held on streams of one number -- two connections' -- the registry is searched as it always was,
        /// its slots counted: the request under that number if it is on that stream, else the first a walk reads.
        [[nodiscard]] iterator on_stream(uint32_t stream_id, std::uint64_t &reads);
        /// The streams indexed: as many as requests in flight.
        [[nodiscard]] std::size_t
        indexed() const noexcept {
            return _on_stream.size();
        }

    private:
        /// @p context out of the order and of the streams' index.
        void forget(RequestContext &context) noexcept;

        /// What a stream's number names: the key of the request held last on it, and how many requests are held on it.
        struct on_a_stream {
            uint32_t key  = 0;
            uint32_t held = 0;
        };

        map_type                                      _by_key;
        qb::unordered_flat_map<uint32_t, on_a_stream> _on_stream; ///< never walked: looked up, added to, erased from
        RequestContext                               *_oldest = nullptr;
        RequestContext                               *_newest = nullptr;
    };

    /// Pending requests stay in push order. A timeout can remove a request anywhere in the queue.
    using waiting_requests = qb::http::detail::waiting_line<RequestContext>;

    waiting_requests                                                  _pending_requests;
    in_flight_requests                                                _active_requests;
    qb::unordered_map<uint64_t, std::unique_ptr<BatchRequestContext>> _active_batches;
    uint64_t                                                          _next_batch_id   = 1;
    uint64_t                                                          _next_request_id = 1; ///< RequestContext::id

    // A nonnegative value is common to all queued and active requests. A negative value means scan both lists: the scan
    // that finds one limit left makes it common again. Removing requests preserves a common value. Recheck every
    // insertion, including a return from send_request() where callbacks could have emptied both lists and pushed new work.
    // Detached requests never rejoin either list.
    qb::duration _common_timeout{};
    void         include_timeout(qb::duration timeout) noexcept;

    // Configuration
    qb::duration _connect_timeout = std::chrono::seconds(30);
    qb::duration _attempt_timeout{}; ///< Chosen once when an attempt starts, before any wait for a close.
    qb::duration _request_timeout        = std::chrono::seconds(60);
    bool         _verify_peer            = true; /**< Verify the server TLS certificate (h2 is TLS-only). */
    size_t       _max_concurrent_streams = 100;
    size_t       _max_pending_requests =
        1024; /**< Bound on outstanding (pending + active) requests; rejects with 503 past this (DoS guard, matches http1/http3). */
    bool _auto_reconnect = true;
    // The reconnection run (Huly QB-103): the policy, the attempts made since the last connection
    // that came up, and the one scheduled attempt, timed by the same one-shot timeout the connect
    // and request deadlines use (`arm_request_timeout` folds it in). `_reconnect_firing` marks a
    // `connect()` made BY the run, which keeps its count; `_in_failure_pass` marks a failure
    // handler failing the outstanding work, during which a request pushed from a callback queues
    // and the handler decides once, through the policy, instead of the push connecting on its own.
    // The policy's `on_retry`, the program's, is kept apart from it: replaced, it ends once no call of it is under way, and
    // the client reads the policy whole whatever that end does (Huly QB-1284).
    RetryPolicy                                                                      _reconnect_policy;
    qb::http::detail::callable_place<std::function<void(int attempt, qb::duration)>> _on_retry;
    int                                                                              _reconnect_attempts  = 0;
    bool                                                                             _reconnect_scheduled = false;
    bool                                                                             _reconnect_firing    = false;
    bool                                                                             _in_failure_pass     = false;
    bool _intentional_disconnect = false; ///< disconnect() was asked: the disconnected that follows starts no run (as http1)
    bool _destroying             = false; ///< The destructor runs: nothing is accepted, armed or connected (Huly QB-1246)
    // An explicit disconnect() of a live connection delivers GOAWAY(NO_ERROR) before the socket closes (Huly QB-1059):
    // `_graceful_close_pending` while that delivery runs, bounded by GOAWAY_FLUSH_LIMIT; the epoch ties the limit's timer to its close.
    bool                                  _graceful_close_pending = false;
    std::uint64_t                         _graceful_close_epoch   = 0;
    std::chrono::steady_clock::time_point _reconnect_started_at{};
    qb::duration                          _reconnect_delay{};

    // linger() as it was before this client ended a connection for a flood (its own GOAWAY(ENHANCE_YOUR_CALM)): that
    // one connection is closed at once -- a linger of zero -- and the setting, which is the client's for every
    // connection it makes, is put back when the close is done, in on(event::dispose) (Huly QB-1270).
    std::optional<qb::duration> _linger_before_flood;

    // Callbacks
    qb::http::detail::callable_list<ConnectionCallback> _connection_callbacks;

    // The answers this client owes, in the order it came to owe them (Huly QB-1246). An answer the client gives by itself
    // -- a refusal, a connect() on a connected client, an empty batch, a coroutine push completed at once -- is given
    // inside the call only when no callback of this client is on the stack and nothing is owed; an answer the loop brings
    // -- a response, a timeout, a failure, a close -- is given at once when nothing is owed. Otherwise it is kept here.
    // What is kept is heard in two places only: the client's turn (a task in the loop's deferred queue, one a loop turn
    // at most), and its destructor. So the order is total, and what a callback pushes is never answered inside that push.
    /// One answer kept, and whose it is: the request (RequestContext::id) or the batch it answers, 0 for neither. What a
    /// push takes back by when an exception leaves it (withdraw()).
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

    /// What four steps read, counted for the suite's door (ClientTestPeer, Huly QB-1284): arming the timeout and a
    /// firing of it, the requests whose instant they read -- with a common limit, those due and the first that is not in each list --;
    /// a request failing on its stream, the entries looked up for it; a push taken back, the requests that wait, those
    /// in flight and the answers owed it reads.
    struct step_reads {
        std::uint64_t arming                = 0;
        std::uint64_t firing                = 0;
        std::uint64_t failing               = 0;
        std::uint64_t taking_back_waiting   = 0;
        std::uint64_t taking_back_in_flight = 0;
        std::uint64_t taking_back_owed      = 0;
    };
    step_reads _step_reads;

    // Statistics
    uint64_t _total_requests{0};
    uint64_t _successful_requests{0};
    uint64_t _failed_requests{0};

public:
    /**
     * @brief Construct HTTP/2 client
     * @param base_uri Base URI for the connection (scheme, host, port)
     */
    explicit Client(const std::string &base_uri);

    /**
     * @brief Construct HTTP/2 client with URI object
     * @param uri Base URI for the connection
     */
    explicit Client(const qb::io::uri &uri);

    /// Every request in flight or queued hears once (503, "Client destroyed"), every connect() still waiting hears `false` once. From
    /// one of those callbacks a request pushed, alone or in a batch, is answered inside the push (503), and a connect() is refused: it
    /// returns false and its callback is never called. A callback that throws is logged. Nothing is armed: safe in static storage.
    /// Any callback of the client may destroy it: one that lets go of the last shared owner ends the client once the call that runs it
    /// has returned, and a client no shared owner holds is refused every connect(), request and batch, each answer the last thing its
    /// call does (Huly QB-1363).
    ~Client();
    Client(const Client &)            = delete; // non-copyable and non-movable: the base class supports neither
    Client &operator=(const Client &) = delete;
    Client(Client &&)                 = delete;
    Client &operator=(Client &&)      = delete;

    /**
     * @brief Connect to the server (callback-style).
     * @param callback Callback invoked on success or failure. Pass `nullptr`
     *                 for fire-and-forget (you will still be able to
     *                 `push_request` before connection completes; they will
     *                 be queued and flushed on handshake).
     * @return true when the callback will hear the outcome -- at once when already connected, no callback of this client
     *         on the stack and no answer owed, on the client's turn of the loop otherwise; with the attempt under way or
     *         the one this call starts when not connected. Without a shared owner the call returns false and the callback
     *         hears false once inside the call. During destruction the call returns false silently.
     *
     * @note Asked from a callback of a close, of a failure or of a lost connection, the attempt starts once the
     *       transport that ended is torn down, never under that callback; its connect timeout counts from the ask,
     *       for that wait and the attempt together. Where the teardown waits for the callback's return, a loop run
     *       there hears false at that deadline, and nothing starts afterwards (the coroutine form answers false).
     *
     * @note The default argument is intentionally removed (compared to pre-coroutine
     *       versions of this API) so that the coroutine overload `connect()` is
     *       unambiguous. Call sites that want the old fire-and-forget semantic
     *       should write `connect(nullptr)`.
     */
    bool connect(ConnectionCallback callback);

    /**
     * @brief Connect to the server (coroutine-style).
     *
     * Yields a `ConnectResult` once the HTTP/2 handshake is complete (or
     * failed) -- `false`, "HTTP/2 connection is closing", on the client's turn
     * when awaited from a callback the client runs for a close or a failure. Usage:
     *
     * @code
     * if (!co_await client->connect()) {
     *     QB_LOG_WARN("HTTP/2 connect failed");
     *     co_return;
     * }
     * @endcode
     *
     * Blocking equivalent (tests, main):
     * @code
     * auto r = qb::http::run_sync(client->connect());
     * @endcode
     *
     * @return Awaitable yielding a `ConnectResult`.
     */
    [[nodiscard]] qb::http::async::awaiter<ConnectResult> connect();

    /// How long an explicit disconnect() waits for its GOAWAY to be delivered -- behind whatever the
    /// connection still had to send -- before it ends the connection anyway: a peer that stopped
    /// reading cannot hold the close longer (Huly QB-1059).
    static constexpr qb::duration GOAWAY_FLUSH_LIMIT = std::chrono::seconds(1);

    /**
     * @brief Disconnect from server
     * @details The outstanding requests fail at once (`503`, "Connection closed"). A live connection
     *          is announced to the server first, as RFC 9113 §6.8 asks: GOAWAY(NO_ERROR) leaves after
     *          what the connection still had to send, then qb-io ends the transport -- its loop shuts
     *          the sending side down and closes the descriptor after the server (Huly QB-1060,
     *          QB-1270) -- at the latest after GOAWAY_FLUSH_LIMIT, when the server no longer reads.
     */
    /// Exceptions from callbacks are logged and contained. The remaining callbacks still run.
    void disconnect();

    /**
     * @brief Check if client is connected
     * @return true if connected and ready for requests
     */
    [[nodiscard]] bool
    is_connected() const noexcept {
        return _is_connected && _handshake_completed;
    }

    /**
     * @brief Check if client is connecting
     * @return true if connection attempt in progress
     */
    [[nodiscard]] bool
    is_connecting() const noexcept {
        return _is_connecting;
    }

    /**
     * @brief Send a single HTTP request (callback-style).
     * @param request HTTP request to send
     * @param callback Response handler; must be non-null. A request the client refuses at once -- another origin, the
     *                 pending bound, a request the connection cannot take -- is answered inside this call when no
     *                 callback of this client is on the stack and no answer is owed; otherwise on the client's turn of
     *                 the loop, in the order the client came to owe its answers. A callback that pushes back at every
     *                 refusal is never called from inside its own push. Bound such a retry all the same, with a delay: it
     *                 spins otherwise. A client with no shared owner has no turn: it answers every push inside the call
     *                 (503), under a callback of its own too, so one that pushes back there nests without end.
     *                 With callbacks that run no loop turn of their own, no callback of a client is called inside
     *                 another one of the same client: nesting is exactly one outside the destructor -- and what a
     *                 disconnect() called from a callback ends is heard on the client's turn too.
     *                 A callback that runs the loop -- qb::io::async::run(), run_once(), run_until(), run_sync() --
     *                 receives inside that loop whatever the client owes, its own refusals included: one that pushes
     *                 a refused request back and then runs the loop recurses once per refusal. To relaunch without
     *                 nesting, push back and return.
     * @return @c false if @p callback is null; if the request would take the queued + active count past
     *         set_max_pending_requests() -- @p callback then hears a 503, inside the call or on that turn; or if the
     *         push is made from inside the answer of a push the destructor refused, where @p callback is never called.
     *         @c true otherwise, a request for another origin (400) included.
     */
    bool push_request(qb::http::Request request, ResponseCallback callback);

    /**
     * @brief Send a single HTTP request (coroutine-style).
     *
     * The returned awaitable yields the `qb::http::Response` when available.
     * Connection is established lazily &mdash; you can `co_await` without
     * calling `connect()` first.
     *
     * @code
     * auto response = co_await client->push_request(std::move(req));
     * @endcode
     *
     * @return Awaitable yielding a `qb::http::Response`.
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
     * @brief Send multiple HTTP requests as a batch (coroutine-style).
     * If the client is gone at first await, each request gets a 503 with client_errc::unavailable.
     *
     * The requests are sent on separate HTTP/2 streams concurrently; the
     * returned awaitable yields when all responses are in (order preserved).
     *
     * @code
     * auto responses = co_await client->push_requests(std::move(reqs));
     * @endcode
     *
     * @return Awaitable yielding a `std::vector<qb::http::Response>`.
     */
    [[nodiscard]] qb::http::async::awaiter<std::vector<qb::http::Response>> push_requests(std::vector<qb::http::Request> requests);

    /**
     * @brief Set connection timeout
     * @param timeout Connect timeout (a `qb::duration`)
     */
    void
    set_connect_timeout(qb::duration timeout) noexcept {
        _connect_timeout = timeout;
    }

    /**
     * @brief Enable/disable TLS server certificate verification.
     * @param value `true` (default) verifies chain + hostname; `false` disables it
     *              (trusted/self-signed endpoints only). Set before connecting.
     */
    void
    set_verify_peer(bool value) noexcept {
        _verify_peer = value;
    }
    [[nodiscard]] bool
    verify_peer() const noexcept {
        return _verify_peer;
    }

    /// Set the limit for future requests. Each request keeps the value at its push, including each batch member.
    /// The limit runs from acceptance through the response, including queue, connection and retry time.
    /// A coroutine pushes at the first await. Zero or less gives that request no limit.
    void
    set_request_timeout(qb::duration value) noexcept {
        _request_timeout = value;
    }

    /**
     * @brief Set maximum concurrent streams
     * @param max_streams Maximum number of concurrent streams
     */
    void
    set_max_concurrent_streams(size_t max_streams) {
        _max_concurrent_streams = max_streams;
    }

    /**
     * @brief Set the maximum number of outstanding (pending + active) requests.
     * Past this bound `push_request()` / `push_requests()` reject with `503 Service Unavailable`
     * instead of letting the pending queue grow without limit (DoS guard).
     * @param value Maximum outstanding requests (default 1024).
     */
    void
    set_max_pending_requests(size_t value) noexcept {
        _max_pending_requests = value;
    }

    /**
     * @brief Enable/disable automatic reconnection
     * @param enable Whether to automatically reconnect on connection loss
     */
    void
    set_auto_reconnect(bool enable) {
        _auto_reconnect = enable;
    }

    /**
     * @brief Arm the automatic reconnection with its backoff (Huly QB-103); the same call as
     *        `qb::redis::connector::enable_auto_reconnect`.
     *
     * A RUN is the sequence of attempts between a connection loss and the next connection that
     * comes up, and it exists only while requests wait: the loss fails the outstanding work with a
     * 503, and what the failure callbacks push back is what the run reconnects for (a request
     * pushed while the client is down starts one the same way). Attempt 1 is immediate, attempt 2
     * waits `initial_delay`, every further one multiplies the wait by `multiplier` up to
     * `max_delay`, jittered; `max_attempts` bounds the run. Once exhausted, the waiting requests
     * fail with a 503 whose body says so and the client stays disconnected until the next
     * `connect()` -- explicit, or the auto-connect of a request pushed afterwards -- which starts a
     * fresh run. A connection that comes up ends the run and resets its count; so do an explicit
     * `connect()` and an explicit `disconnect()` -- which also starts none: the user asked out, so
     * the outstanding work fails with "Connection closed" and, as in the HTTP/1.1 client, only a
     * request pushed afterwards (from that verdict's callback included) connects again, on its own.
     * `on_retry(attempt, next_delay)` is called before each wait with the number of attempts
     * failed so far. A positive policy.connect_timeout overrides set_connect_timeout() for each retry.
     * One timeout covers the previous transport's close through HTTP/2 readiness.
     *
     * Every attempt fires from the client's own timer, after the transport that dropped has been
     * disposed, never from inside the handler that observed the failure; a request pushed from a
     * failure callback (the retry pattern) queues behind the attempt the run decides on instead
     * of connecting on its own. Until 3.2 both were otherwise: the reconnection was immediate,
     * unbounded, and started from inside the failing handler.
     */
    void
    enable_auto_reconnect(RetryPolicy policy = RetryPolicy{}) noexcept {
        if (_destroying)
            return;                                    // nothing is armed any more: the policy ends with this call
        const auto owner    = weak_from_this().lock(); // the move of the hook is the program's code, as in push_request()
        auto       on_retry = std::exchange(policy.on_retry, nullptr);
        _auto_reconnect     = true;
        _reconnect_policy   = std::move(policy);
        _on_retry.set(std::move(on_retry)); // last: the end of the one replaced may arm another policy, or end the client
    }
    /**
     * @brief Disarm the automatic reconnection; an attempt already scheduled still fires (the
     *        same rule as redis: in-flight reconnects finish). Keeps the policy.
     */
    void
    disable_auto_reconnect() noexcept {
        _auto_reconnect = false;
    }
    /** @brief True while a reconnection run has an attempt scheduled or in flight. */
    [[nodiscard]] bool
    is_reconnecting() const noexcept {
        return _reconnect_scheduled || (_is_connecting && _reconnect_attempts > 0);
    }
    /**
     * @brief Attempts made in the current reconnection run: since the last connection that came
     *        up, or the last explicit `connect()` / `disconnect()`. An attempt counts when it is
     *        scheduled, so this reads 1 while the immediate first attempt is in flight.
     */
    [[nodiscard]] int
    reconnect_attempts() const noexcept {
        return _reconnect_attempts;
    }

    /**
     * @brief Get client statistics
     * @return Tuple of (total_requests, successful_requests, failed_requests)
     */
    [[nodiscard]] std::tuple<uint64_t, uint64_t, uint64_t>
    get_stats() const noexcept {
        return {_total_requests, _successful_requests, _failed_requests};
    }

    /**
     * @brief Get number of active requests
     * @return Number of requests currently being processed
     */
    [[nodiscard]] size_t
    get_active_request_count() const noexcept {
        return _active_requests.size();
    }

    /**
     * @brief Get base URI
     * @return Base URI for this client
     */
    [[nodiscard]] const qb::io::uri &
    get_base_uri() const noexcept {
        return _base_uri;
    }

    /// Set the largest response body this client accepts, in bytes; 0 = none (Huly QB-1248). 100 MiB by default: a response past it
    /// has its stream reset and its request fails, 502, the error naming the limit; the connection and its other streams go on.
    void
    set_max_body_size(std::size_t value) noexcept {
        _max_body_size = value;
    }
    /// The largest response body this client accepts, in bytes; 0 = none.
    [[nodiscard]] std::size_t
    max_body_size() const noexcept {
        return _max_body_size;
    }

    // Event handlers for qb-io framework
    void on(qb::io::async::event::handshake &&);
    void on(qb::http::Response response, uint64_t app_request_id);
    void on(const qb::protocol::http2::Http2StreamErrorEvent &event);
    void on(const qb::protocol::http2::Http2GoAwayEvent &event);
    /// The server changed its SETTINGS_MAX_CONCURRENT_STREAMS: what waits past it is sent once under it (Huly QB-1284).
    void on(const qb::protocol::http2::Http2StreamLimitEvent &event);
    /// A stream left the protocol's map -- whatever ended it, after its response or not: what waits for one is sent (Huly
    /// QB-1284).
    void on(const qb::protocol::http2::Http2StreamLeftEvent &event);
    void on(const qb::protocol::http2::Http2PushPromiseEvent &event);
    void on(const qb::protocol::http2::Http2ConnectionErrorEvent &event);
    void on(qb::io::async::event::timeout const &);
    void on(qb::io::async::event::disconnected const &event);
    void on(qb::io::async::event::dispose const &);

private:
    std::size_t _max_body_size = qb::http::protocol_limits::MAX_BODY_SIZE; ///< set_max_body_size(); 0: none (QB-1248)
    /// Initialize the client from @p uri
    void initialize_from_uri(const qb::io::uri &uri);

    /// Start connection attempt
    void start_connection();

    /// Normalize relative request URI against the client's HTTPS base URI.
    void ensure_absolute_uri(qb::http::Request &request);

    /// Normalize and validate a request before it can be queued.
    [[nodiscard]] std::optional<qb::http::Response> prepare_request(qb::http::Request &request);

    /// Send what waits, up to the concurrency limit. @p who brought the pass here: a call of the program, or the loop.
    /// @p own_request / @p own_batch name what that call is itself pushing, 0 for none: taken back, under the pass's own
    /// hold on the client, when an exception leaves the pass -- the callback of a request refused there, under a call of
    /// the program. The pass then runs again for the others, and the first exception goes on once that is done.
    /// @p own_instant is the instant @p own_request was pushed at; a batch carries its own. @p moved_from is the callback of
    /// @p own_request as the push moved from it: a copy of its closure left there ends with the pass, inside a call.
    void process_pending_requests(from who = from::the_loop, std::uint64_t own_request = 0, std::uint64_t own_batch = 0,
                                  std::chrono::steady_clock::time_point own_instant = {}, ResponseCallback *moved_from = nullptr);
    /// The pass itself (process_pending_requests() holds the client around it). With @p a_throw_is_kept, the pass that
    /// runs again: what the callback of a request refused here throws is dropped, and the pass goes on. @p own_request /
    /// @p own_batch, as there: a request of theirs there is no memory to send is put back in the queue and the exception
    /// leaves -- the push's one outcome --; any other such request is answered here, and the pass goes on (Huly QB-1284).
    void send_pending(from who, std::uint64_t own_request, std::uint64_t own_batch, bool a_throw_is_kept = false);
    /// Sends @p context and holds it in flight. @return false when the protocol refused it, @p field_refusal naming the
    /// field when it is for one. An exception leaves @p context, its request spent, to the caller, and no stream open for it.
    [[nodiscard]] bool send_one(std::unique_ptr<RequestContext> &context, std::string &field_refusal);
    /// Gives up the stream of a request that is answered without its server: RST_STREAM(CANCEL), of which the protocol
    /// tells nothing here. @return whether it was written: with no connection there is none to write, and with no memory for it the
    /// stream stays until the server ends it, what the server answers there dropped (Huly QB-1284).
    bool give_up_stream(std::uint32_t stream_id) noexcept;

    /// Handle successful connection
    void handle_connection_success();

    /**
     * @brief Handle connection failure
     * @param error_message Error description
     */
    /// A connection that never came up: every request it was for fails, never written -- @p failure, `unavailable` at
    /// every call, a TLS handshake refused included --, @p error_message naming the cause (Huly QB-1284).
    void handle_connection_failure(std::string_view error_message, std::error_code const &failure);

    /**
     * @brief Complete a request with response
     * @param stream_id Stream ID of the request
     * @param response HTTP response
     */
    void complete_request(uint32_t stream_id, qb::http::Response response);

    /**
     * @brief Fail a request with error. @return true when the client held a request on that stream, which is answered
     * @param stream_id Stream ID of the request
     * @param error_message Error description
     */
    bool fail_request(uint32_t stream_id, std::string_view error_message, qb::http::status status, std::error_code const &failure);
    /// The request in flight at @p held, out of the registry, answered with that failure.
    void fail_held(in_flight_requests::iterator held, std::string_view error_message, qb::http::status status, std::error_code const &failure);

    /**
     * @brief Fail active streams that the peer explicitly did not process in GOAWAY.
     */
    void fail_active_requests_after_goaway(uint32_t last_stream_id, std::string_view error_message,
                                           std::vector<uint32_t> const &responses_begun);

    /**
     * @brief Finish a graceful GOAWAY drain once accepted streams are complete.
     */
    void finish_graceful_goaway_if_drained();

    /**
     * @brief Fail all active requests
     * @param error_message Error description
     */
    void fail_all_requests(std::string_view error_message, std::error_code const &in_flight);
    /// The outstanding work, out of the client: what a failure answers once the registries no longer hold it.
    struct DetachedRequests {
        in_flight_requests::map_type                                      active;
        waiting_requests                                                  pending;
        qb::unordered_map<uint64_t, std::unique_ptr<BatchRequestContext>> batches;
    };
    /// Takes every request and every batch the client holds: from here on a push is new work, which the failure of what
    /// was taken does not answer.
    [[nodiscard]] DetachedRequests detach_requests() noexcept;
    /// For the destructor: ends, unheard, what no pass could answer. Allocates nothing.
    void let_go_of_unanswered_requests() noexcept;
    /// Answers what detach_requests() took, each with @p error_message. fail_all_requests() is the two, one after the other.
    /// Every one is answered. Callback exceptions are logged at delivery.
    /// A request in flight -- written on its stream -- fails with @p in_flight, a queued one, never written, with
    /// @p never_written -- `client_errc::unavailable` at every call --; a batch's members each with theirs (Huly QB-1284).
    void fail_detached(DetachedRequests detached, std::string_view error_message, from who, std::error_code const &in_flight,
                       std::error_code const &never_written);
    /// Takes back, unanswered, what a call of the program pushed and an exception is leaving that call with: the request
    /// @p request_id, or every member of the batch @p batch_id and the batch with its callback -- queued, in flight (its
    /// answer is dropped when it comes) or answered already with that answer still owed. Never throws. @p pushed_at is
    /// the instant @p request_id was pushed at (a batch carries its own). What that push queued is last in line and
    /// last in flight: the queue is read from its last request and the requests in flight from the last pushed, each
    /// to the first that was pushed before this push's, and nothing older is read.
    void withdraw(std::uint64_t request_id, std::uint64_t batch_id, std::chrono::steady_clock::time_point pushed_at = {}) noexcept;
    /// What a push takes back, out of the client's tables. Its callbacks are the program's, and so is the end of what they
    /// hold, which may push, connect or disconnect: they end last, by let_go() (Huly QB-1284).
    struct taken_back {
        std::unique_ptr<RequestContext>      request;
        std::unique_ptr<BatchRequestContext> batch;
        std::function<void()>                owed;
    };
    /// withdraw()'s first half: what it takes back leaves the tables for @p taken, and nothing of the program runs for it.
    void take_back(taken_back &taken, std::uint64_t request_id, std::uint64_t batch_id,
                   std::chrono::steady_clock::time_point pushed_at) noexcept;
    /// Its second: ends what @p taken holds, inside a call of this client. The caller holds the client, and reads nothing it
    /// had read of it.
    void let_go(taken_back &taken) noexcept;
    /// Whether an answer @p who gives is given now, or kept for the client's turn (the rule above `_owed`).
    [[nodiscard]] bool given_now(from who) const noexcept;
    /// Calls @p fn, a callback of the program, now: counted while it runs. What @p fn throws goes on to the caller.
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
    /// The answer of one request -- its response, a failure, a refusal --: a member of a batch is recorded in its batch at
    /// once (the batch's callback is the answer); a request's own callback is called now, or kept behind what is owed.
    /// Every answer of a request goes through here.
    void give(RequestContext &ctx, qb::http::Response &&response, from who = from::the_loop);
    /// One member of a batch has its answer: recorded; the batch's callback is told when it was the last.
    void batch_member_answered(std::uint64_t batch_id, std::size_t index, qb::http::Response &&response, from who);
    /// Asks the client's turn of the loop, if it is not asked; false when it cannot be (an allocation).
    bool ask_turn() noexcept;
    /// The client's turn: what was owed as it starts is heard, in order.
    void run_turn() noexcept;
    /// A close or a failure runs the callbacks of what it ends: the coroutine connect() answers there at once -- one rule, as
    /// what it would wait for is, after most of them, heard only once those callbacks return (Huly QB-1246).
    int _closing_callbacks = 0;

    /// Expire due requests in push order within each list. Only a common timeout allows stopping at the first survivor.
    void check_request_timeouts();

    /// Arm for the earliest connection, retry or request deadline. A common timeout needs just the two heads.
    void arm_request_timeout();

    /**
     * @brief Returns true when the current connection attempt exceeded its deadline.
     */
    [[nodiscard]] bool connect_deadline_expired(std::chrono::steady_clock::time_point now) const noexcept;

    /**
     * @brief Returns true when there is outstanding client work tied to the current connection.
     */
    [[nodiscard]] bool has_pending_or_active_work() const noexcept;

    /**
     * @brief Schedule the next attempt of the reconnection run through the policy, or fail the
     *        outstanding work when the run is exhausted. Never connects synchronously: the attempt
     *        fires from `on(timeout)`, after the transport that dropped has been disposed.
     */
    void attempt_reconnection();
    /// The scheduled attempt is due: connect, unless something connected meanwhile or nothing waits.
    void               fire_scheduled_reconnection();
    [[nodiscard]] bool reconnect_due(std::chrono::steady_clock::time_point now) const noexcept;
    /**
     * @brief Tear the connection down with `error_message` as the verdict of the connect callbacks
     *        and of every outstanding request, keeping what the failure callbacks re-queue for the
     *        reconnection decision the transport's `disconnected` event makes. The body of
     *        `disconnect()`, without the run reset an explicit disconnect implies.
     */
    void close_connection(std::string_view error_message, from who, std::error_code const &in_flight);
    /**
     * @brief Fail the outstanding work as a failure pass: a request pushed from one of its
     *        callbacks queues (auto-reconnect on) instead of connecting on its own.
     */
    void run_failure_pass(std::string_view error_message, std::error_code const &in_flight);

    /**
     * @brief Create error response
     * @param status HTTP status code
     * @param message Error message
     * @return Error response object
     */
    /// A response the client makes itself, `Response::failure` @p failure: a required argument of every function that
    /// makes one, so that no site can leave it out (Huly QB-1284). Never throws (qb::http::detail::made_by_the_client()).
    static qb::http::Response create_error_response(qb::http::status status, std::string_view message, std::error_code const &failure) noexcept;
};
using client = Client;

/// The protocol counts the PONGs and SETTINGS ACKs still queued in the client's output on what its socket took,
/// `bytes_written()`: without it they would be forgiven only once the output is empty (Huly QB-1270).
static_assert(qb::protocol::http2::counts_bytes_written<Client>, "the HTTP/2 client counts the bytes its socket took");

/**
 * @brief Create a shared HTTP/2 client
 * @param base_uri Base URI for the connection
 * @return Shared pointer to HTTP/2 client
 */
std::shared_ptr<Client> make_client(const std::string &base_uri);

/**
 * @brief Create a shared HTTP/2 client with URI object
 * @param uri Base URI for the connection
 * @return Shared pointer to HTTP/2 client
 */
std::shared_ptr<Client> make_client(const qb::io::uri &uri);

} // namespace qb::http2
