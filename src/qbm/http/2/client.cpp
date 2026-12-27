/**
 * @file qbm/http/2/client.cpp
 * @brief HTTP/2 client implementation for qb-io framework
 *
 * This file implements the HTTP/2 client functionality built on top of
 * the qb-io asynchronous framework. It includes:
 *
 * - High-level HTTP/2 client interface implementation
 * - Connection management with automatic reconnection
 * - Request queuing and multiplexing support
 * - Batch request processing capabilities
 * - Response callback handling and error management
 * - Timeout handling for connections and requests
 * - Integration with the HTTP/2 protocol layer
 * - Support for both single and batch request patterns
 *
 * The client provides an easy-to-use interface while leveraging the full
 * power of HTTP/2 multiplexing and the asynchronous I/O framework.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include "client.h"
#include <algorithm>
#include <charconv> // std::from_chars (faster than std::stoi, no exceptions); std::to_chars: an error code in hexadecimal
#include <limits>
#include <random>
#include <sstream>
#include <string_view>
#include <new>
#include <utility>

#include "../detail/client_callback.h"
#include "../origin.h"

namespace qb::http2 {

using qb::http::detail::call_and_end; // a callback heard once, ended inside its call (Huly QB-1284)
using qb::http::detail::digits;
using qb::http::detail::notify; // a user callback's call: contained while the client is being destroyed (Huly QB-1246)
using qb::http::detail::reason_text;

namespace {
/// In place of an answer kept for the client's turn that is taken back: its turn comes, and nothing is heard.
void
unheard() noexcept {}

/// Counts a close or a failure while it runs the callbacks of what it ends, however it is left.
struct closing_scope {
    int &depth;
    explicit closing_scope(int &value) noexcept
        : depth(value) {
        ++depth;
    }
    closing_scope(closing_scope const &)            = delete;
    closing_scope &operator=(closing_scope const &) = delete;
    ~closing_scope() noexcept {
        --depth;
    }
};

/// The end of a transport, for the scope of the callbacks its handler calls: a connect() asked there waits for the scope's
/// end, as one asked while a transport closes does.
struct teardown_scope {
    bool &closing;
    explicit teardown_scope(bool &value) noexcept
        : closing(value) {
        closing = true;
    }
    teardown_scope(teardown_scope const &)            = delete;
    teardown_scope &operator=(teardown_scope const &) = delete;
    ~teardown_scope() noexcept {
        closing = false;
    }
};

/// A failure pass, for the scope of its callbacks: opened when the client reconnects by itself and none is open already,
/// closed where it was opened -- also when a callback throws. A request pushed inside one queues for the attempt the run
/// decides on.
struct failure_pass_scope {
    bool      &flag;
    const bool opened;
    failure_pass_scope(bool &value, bool const wanted) noexcept
        : flag(value)
        , opened(wanted && !value) {
        if (opened) {
            flag = true;
        }
    }
    failure_pass_scope(failure_pass_scope const &)            = delete;
    failure_pass_scope &operator=(failure_pass_scope const &) = delete;
    ~failure_pass_scope() noexcept {
        if (opened) {
            flag = false;
        }
    }
};

/// The name RFC 9113 §7 gives an HTTP/2 error code: what a peer's RST_STREAM or GOAWAY said, named in the text of the
/// request it fails, its value beside it (Huly QB-1284).
[[nodiscard]] std::string_view
name_of(qb::protocol::http2::ErrorCode const code) noexcept {
    using qb::protocol::http2::ErrorCode;
    const char *name = "unknown";
    switch (code) {
        case ErrorCode::NO_ERROR:
            name = "NO_ERROR";
            break;
        case ErrorCode::PROTOCOL_ERROR:
            name = "PROTOCOL_ERROR";
            break;
        case ErrorCode::INTERNAL_ERROR:
            name = "INTERNAL_ERROR";
            break;
        case ErrorCode::FLOW_CONTROL_ERROR:
            name = "FLOW_CONTROL_ERROR";
            break;
        case ErrorCode::SETTINGS_TIMEOUT:
            name = "SETTINGS_TIMEOUT";
            break;
        case ErrorCode::STREAM_CLOSED:
            name = "STREAM_CLOSED";
            break;
        case ErrorCode::FRAME_SIZE_ERROR:
            name = "FRAME_SIZE_ERROR";
            break;
        case ErrorCode::REFUSED_STREAM:
            name = "REFUSED_STREAM";
            break;
        case ErrorCode::CANCEL:
            name = "CANCEL";
            break;
        case ErrorCode::COMPRESSION_ERROR:
            name = "COMPRESSION_ERROR";
            break;
        case ErrorCode::CONNECT_ERROR:
            name = "CONNECT_ERROR";
            break;
        case ErrorCode::ENHANCE_YOUR_CALM:
            name = "ENHANCE_YOUR_CALM";
            break;
        case ErrorCode::INADEQUATE_SECURITY:
            name = "INADEQUATE_SECURITY";
            break;
        case ErrorCode::HTTP_1_1_REQUIRED:
            name = "HTTP_1_1_REQUIRED";
            break;
    }
    return name;
}

/// The same error, its value in digits.
[[nodiscard]] digits
value_of(qb::protocol::http2::ErrorCode const code) noexcept {
    return digits(static_cast<std::uint32_t>(code), 16);
}

/// The failure of an attempt to connect that there was no memory to start.
constexpr std::string_view NO_MEMORY_TO_CONNECT = "There was no memory to start a connection";

/// What a request fails with when its connection ended for want of memory: the request may have been processed.
[[nodiscard]] std::error_code
no_memory() noexcept {
    return std::make_error_code(std::errc::not_enough_memory);
}
} // namespace

Client::Client(const std::string &base_uri)
    : BaseTcpClient()
    , _client_id(qb::generate_random_uuid()) {
    initialize_from_uri(qb::io::uri(base_uri));
    LOG_HTTP_INFO_PA(_client_id, "HTTP/2 Client created for URI: " << base_uri);
}

Client::Client(const qb::io::uri &uri)
    : BaseTcpClient()
    , _client_id(qb::generate_random_uuid()) {
    initialize_from_uri(uri);
    LOG_HTTP_INFO_PA(_client_id, "HTTP/2 Client created for URI: " << uri.source());
}

Client::~Client() {
    LOG_HTTP_DEBUG_PA(_client_id, "HTTP/2 Client destructor called");
    qb::http::detail::assert_not_destroyed_by_its_callback(static_cast<std::size_t>(_callback_depth)); // what the header promises
    // The destruction contract of the three HTTP clients (Huly QB-1246): every request in flight or queued hears once, every
    // connect() still waiting hears `false` once, and from `_destroying` on nothing is accepted, armed or connected -- a request
    // pushed from one of those callbacks is answered inside its push, a connect() refused by its return value alone. In static
    // storage the client is destroyed after its thread's event loop, where a timer started writes into the freed loop.
    _destroying = true;
    // What is still owed its turn is heard here, once, in order and before this end: each entry at the same level, so a
    // push its callback makes is answered inside that push, as from any callback the destructor runs.
    while (!_owed.empty()) {
        auto answer = std::move(_owed.front().answer);
        _owed.pop_front();
        ++_owed_heard;
        qb::http::detail::contained("HTTP/2", [&] { call_now([&] { call_and_end(answer); }); });
    }
    try {
        fail_all_requests(
            "Client destroyed",
            qb::http::client_errc::connection_closed); // what a callback throws, or fails to allocate, is contained where it is called
        if (_is_connected || _is_connecting) {
            disconnect();
        }
    } catch (...) {
        // An allocation these passes make for themselves failed: nothing leaves a destructor.
    }
    let_go_of_unanswered_requests(); // what no pass could answer: out of the tables, the client still whole
    LOG_HTTP_INFO_PA(_client_id, "HTTP/2 Client destroyed");
}

void
Client::let_go_of_unanswered_requests() noexcept {
    // An allocation failed: each request, each batch, each connect() still held ends unheard, out of its table, and so does
    // every callback refused meanwhile. The end of what one holds may still push or connect (Huly QB-1284). Nothing here
    // asks for memory.
    in_flight_requests::map_type active = _active_requests.release_all();
    for (auto &[stream_id, owned] : active) {
        (void) stream_id;
        const auto request = std::move(owned);
    }
    while (!_pending_requests.empty()) {
        const auto request = _pending_requests.take_first();
    }
    qb::unordered_map<uint64_t, std::unique_ptr<BatchRequestContext>> batches;
    batches.swap(_active_batches);
    for (auto &[id, owned] : batches) {
        (void) id;
        const auto batch = std::move(owned);
    }
    _connection_callbacks.take_all().clear();
    _on_retry.set(nullptr); // the hook of the reconnection policy, the program's too
    _destroy_answers.end_refused();
}

/// One callback of this client on the stack, however it is left.
struct Client::CallbackScope {
    Client &client;
    explicit CallbackScope(Client &owner) noexcept
        : client(owner) {
        ++client._callback_depth;
    }
    CallbackScope(CallbackScope const &)            = delete;
    CallbackScope &operator=(CallbackScope const &) = delete;
    ~CallbackScope() noexcept {
        --client._callback_depth;
    }
};

/// A callback the program gave to a push, moved from: a standard library may leave a copy of the closure there, and the end
/// of the last copy is the program's code. It ends inside a call, while the client is held, where what it pushes is kept for
/// the client's turn: ended as the push returned, a closure that pushes a refused request back was one more level each.
struct Client::EndsInsideACall {
    Client           &client;
    ResponseCallback *moved_from;
    ~EndsInsideACall() {
        if (moved_from && *moved_from) {
            const CallbackScope called{client};
            *moved_from = nullptr;
        }
    }
};

template <typename Fn>
void
Client::call_now(Fn &&fn) {
    const CallbackScope called{*this};
    std::forward<Fn>(fn)();
}

// The requests this client holds, waiting and in flight, against set_max_pending_requests().
bool
Client::at_the_bound() const noexcept {
    return _pending_requests.size() + _active_requests.size() >= _max_pending_requests;
}

qb::http::Response
Client::refused_at_the_bound() {
    return create_error_response(qb::http::status::SERVICE_UNAVAILABLE, "HTTP/2 client pending request limit reached",
                                 qb::http::client_errc::unavailable);
}

template <typename Callback>
void
Client::keep(Callback &place, Callback &callback) noexcept {
    const CallbackScope called{*this};
    place = std::move(callback);
}

bool
Client::given_now(from who) const noexcept {
    if (_owed.empty() && (who == from::the_loop || _callback_depth == 0)) [[likely]] {
        return true;
    }
    if (!weak_from_this().expired()) {
        return false; // kept for the client's turn
    }
    // No shared owner -- a client being destroyed, or a plain object --: no turn will come. While the destructor still has
    // answers to hear, any other takes its place behind them, as in ordinary operation, and the destructor hears it in
    // its turn: one the loop brings -- a callback it runs ran the loop --, and one the client gives by itself -- a
    // callback it runs called disconnect(). Given at once, it went ahead of what was owed before it (Huly QB-1246). With
    // nothing owed it is given inside the call: a plain object owes nothing, ever, and a push the destructor answers has
    // a rule of its own (push_request()).
    return _owed.empty();
}

template <typename Answer>
void
Client::owe(Answer answer, std::uint64_t request, std::uint64_t batch) noexcept {
    // Its own memory first, asked before it is moved there: a std::function takes a closure by value and asks after, so a
    // failure ended the closure unheard.
    std::shared_ptr<Answer> kept;
    try {
        kept = std::make_shared<Answer>(std::move(answer));
        _owed.push_back(Owed{[kept] { (*kept)(); }, request, batch});
    } catch (...) {
        // no room to keep it (an allocation): heard now, never lost
        qb::http::detail::contained("HTTP/2", [&] { call_now([&] { kept ? (*kept)() : answer(); }); });
        return;
    }
    if (!ask_turn()) {
        _owed.pop_back(); // no turn could be asked either, and nothing else is due to ask one: heard now, as above
        qb::http::detail::contained("HTTP/2", [&] { call_now([&] { (*kept)(); }); });
    }
}

bool
Client::ask_turn() noexcept {
    if (_turn_asked) {
        return true;
    }
    try {
        qb::io::async::defer([weak_self = weak_from_this()] {
            if (auto self = weak_self.lock()) { // held to the end of the turn: an answer may drop the last reference
                self->run_turn();
            }
        });
        _turn_asked = true; // once it is asked: had defer() thrown, nothing would ask again
    } catch (...) {
        // no turn could be asked (an allocation): what was kept for it is heard by who asked
    }
    return _turn_asked;
}

void
Client::run_turn() noexcept {
    _turn_asked = false;
    // Those owed as this turn starts, oldest first: what their callbacks push is kept for the next turn (a callback of
    // this client is on the stack while one runs). Counted, not taken out: a turn the loop runs under one of them -- a
    // loop turn its callback runs -- hears the rest, and this one then finds its count reached. The caller holds the
    // client: an answer may drop the last reference.
    for (const auto end = _owed_heard + _owed.size(); _owed_heard < end && !_owed.empty();) {
        auto answer = std::move(_owed.front().answer);
        _owed.pop_front();
        ++_owed_heard;
        // No caller is left to hear what it throws. It ends inside the call, where what its closure's end pushes is kept.
        qb::http::detail::contained("HTTP/2", [&] { call_now([&] { call_and_end(answer); }); });
    }
    // What was kept meanwhile has asked its own turn: nothing stays owed that no turn was asked for (owe()).
}

void
Client::answer_by_itself(std::function<void()> answer) {
    // The answer below may drop the last reference to this client: it lives to the end of this call (Huly QB-1246).
    auto owner = weak_from_this().lock();
    if (given_now(from::the_client)) {
        call_now([&] { call_and_end(answer); }); // and ended inside the call; what the callback throws reaches the caller
        return;
    }
    // A callback of this client is on the stack, or an answer is owed before this one. Answered inside the call, a
    // callback that pushes its request back at every refusal was called from inside its own push, and an answer given
    // here overtook the ones owed: it is heard on the client's turn.
    owe(std::move(answer));
}

template <typename Callback, typename Answer>
void
Client::answer_by_itself(Callback &callback, Answer answer) {
    auto owner = weak_from_this().lock(); // as above
    call_now([&, now = given_now(from::the_client)] {
        if (now) {
            call_and_end(callback, std::move(answer));
        } else {
            owe([callback = std::exchange(callback, nullptr), answer = std::move(answer)]() mutable {
                call_and_end(callback, std::move(answer));
            });
        }
    });
}

void
Client::escaped(from who) {
    if (who == from::the_client) {
        throw; // under a call of the program: what its callback throws reaches that call
    }
    // The loop or disconnect() delivered this callback. It is logged and goes no further, as qb-io's loop does at its own boundaries, and what
    // the call was part of goes on: the rest of a close, the reconnection, the next request sent. It went on to
    // whatever frame was above: taken by qb-io's read dispatch, or swallowed by the protocol with the request behind
    // left unsent, or, under a handler that is noexcept -- the handshake's event, the timer's pass, a GOAWAY or a
    // RST_STREAM frame --, the end of the process (Huly QB-1246).
    qb::http::detail::escaped("HTTP/2");
}

void
Client::tell_connect(ConnectionCallback &callback, bool ok, std::string const &error, from who) {
    if (!callback) {
        return;
    }
    // Kept inside a call as well: a copy of the closure that a move leaves behind ends here, and its end is the program's.
    try {
        call_now([&, now = given_now(who)] {
            if (now) {
                call_and_end(callback, ok, error);
            } else {
                owe([ok, error = reason_text(error), callback = std::exchange(callback, nullptr)]() mutable {
                    call_and_end(callback, ok, error);
                });
            }
        });
    } catch (...) {
        escaped(who);
    }
}

std::exception_ptr
Client::tell_connects(qb::http::detail::callable_list<ConnectionCallback> waited, bool ok, std::string_view error, from who) {
    std::exception_ptr thrown;
    const std::string  told = reason_text(error);
    while (const auto one = waited.take_first()) {
        try {
            notify(_destroying, "HTTP/2", [&] { tell_connect(one->callable, ok, told, who); });
        } catch (...) {
            if (!thrown) {
                thrown = std::current_exception();
            }
        }
    }
    return thrown;
}

void
Client::tell_batch(BatchRequestContext &batch, from who, std::uint64_t batch_id) {
    try {
        call_now([&, now = given_now(who)] {
            if (now) {
                call_and_end(batch.callback, std::move(batch.responses));
            } else {
                owe([callback  = std::exchange(batch.callback, nullptr),
                     responses = std::move(batch.responses)]() mutable { call_and_end(callback, std::move(responses)); },
                    0, batch_id);
            }
        });
    } catch (...) {
        escaped(who);
    }
}

void
Client::give(RequestContext &ctx, qb::http::Response &&response, from who) {
    if (ctx.batch_id != 0) {
        // A member of a batch has no callback of its own: its answer is recorded in the batch here, with its own text,
        // and the batch's callback is the answer the program hears. No batch holds a request taken back (TAKEN_BACK).
        batch_member_answered(ctx.batch_id, ctx.batch_index, std::move(response), who);
        if (ctx.callback) [[unlikely]] {
            call_now([&] { ctx.callback = nullptr; }); // taken back: it ends unheard, out of the registry
        }
        return;
    }
    if (given_now(who)) [[likely]] {
        try {
            call_now([&] { std::exchange(ctx.callback, nullptr)(std::move(response)); }); // its closure ends inside the call
        } catch (...) {
            escaped(who); // the loop's: contained; the program's own call: thrown on to it
        }
        return;
    }
    // Behind what is owed: the request ends here, its callback and its answer wait for the client's turn. Kept inside a
    // call: a copy of the closure that a move leaves behind ends here, and its end is the program's code.
    call_now([&] {
        owe([callback = std::exchange(ctx.callback, nullptr),
             response = std::move(response)]() mutable { call_and_end(callback, std::move(response)); },
            ctx.id);
    });
}

void
Client::batch_member_answered(std::uint64_t batch_id, std::size_t index, qb::http::Response &&response, from who) {
    auto it = _active_batches.find(batch_id);
    if (it == _active_batches.end()) {
        return; // taken out by a failure pass, which answers the batch whole
    }
    auto &batch            = *it->second;
    batch.responses[index] = std::move(response);
    LOG_HTTP_DEBUG_PA(_client_id, "Batch " << batch_id << " progress: " << batch.completed_count + 1 << "/" << batch.responses.size());
    if (++batch.completed_count == batch.responses.size() && !batch.all_completed) {
        // The entry is retired before the program hears: its callback can disconnect (which takes the registry out) or
        // push another batch (which can rehash it).
        batch.all_completed = true;
        auto finished       = std::move(it->second);
        _active_batches.erase(it);
        tell_batch(*finished, who, batch_id);
    }
}

void
Client::initialize_from_uri(const qb::io::uri &uri) {
    _base_uri = uri;
    _host     = std::string(uri.host());
    if (!qb::http::origin::scheme_eq(uri.scheme(), "https")) { // TLS+ALPN only: plaintext h2c is not supported
        throw std::invalid_argument("HTTP/2 client only supports https scheme");
    }
    // The port by std::from_chars: no exceptions
    if (!uri.port().empty()) {
        std::string port_str   = std::string(uri.port());
        int         port_value = 0;
        auto [ptr, ec]         = std::from_chars(port_str.data(), port_str.data() + port_str.size(), port_value);
        if (ec == std::errc{} && port_value > 0 && port_value <= 65535) {
            _port = static_cast<uint16_t>(port_value);
        } else {
            _port = 443;
        }
    } else {
        _port = 443;
    }
}

bool
Client::connect(ConnectionCallback callback) {
    if (_destroying) {
        // Refused, by the return value alone: the callback of a connect() a client being destroyed refuses is never called (QB-1246)
        _destroy_answers.refuse(callback);
        return false;
    }
    const auto owner = weak_from_this().lock(); // a callback, heard or moved, may drop the last reference: alive to the end of the call
    if (!owner) {
        // There is no owner to hold across this callback. It may delete the client.
        if (callback)
            qb::http::detail::contained("HTTP/2", [&] { call_and_end(callback, false, reason_text("HTTP/2 client no longer available")); });
        return false;
    }
    if (_is_connected) {
        LOG_HTTP_DEBUG_PA(_client_id, "Already connected");
        tell_connect(callback, true, "", from::the_client); // an answer the client gives by itself: now, or on its turn
        return true;
    }
    // The callback comes to its place first, and the state is read again after: a standard library may end a copy of its closure
    // inside that move, the program's code, which may connect this client or give up the attempt under way (Huly QB-1284).
    auto place = callback ? _connection_callbacks.vacant() : nullptr;
    if (place) {
        keep(place->callable, callback);
        if (_is_connected) {
            tell_connect(place->callable, true, "", from::the_client);
            return true;
        }
    }
    const auto *const waits = place ? _connection_callbacks.push_back(std::move(place)) : nullptr;
    if (_is_connecting) {
        LOG_HTTP_DEBUG_PA(_client_id, "Connection already in progress");
        return true;
    }
    _is_connecting          = true;
    _handshake_completed    = false;
    _intentional_disconnect = false;
    // An explicit connect() is a fresh intent: whatever reconnection run was going, it is over.
    const bool retry = std::exchange(_reconnect_firing, false);
    _attempt_timeout = retry && _reconnect_policy.connect_timeout > qb::duration::zero() ? _reconnect_policy.connect_timeout : _connect_timeout;
    if (!retry) {
        _reconnect_attempts  = 0;
        _reconnect_scheduled = false;
    }
    LOG_HTTP_INFO_PA(_client_id, "Starting connection to " << _host << ":" << _port);
    // The connect timeout counts from here, the moment connect() is asked, and covers what follows whole: the wait for
    // the transport that still closes, when there is one, and the attempt. One stamp: start_connection() stamped again,
    // so an attempt that had waited was given the whole timeout once more (Huly QB-1246).
    _connect_started_at = std::chrono::steady_clock::now();
    if (_transport_closing) {
        // The previous transport's dispose is still pending: start once its `disconnected` has run (see _connect_after_close). The
        // state already says "connecting", so pushes queue.
        _connect_after_close = true;
        // And armed now. It was armed only by whatever armed the timer next -- a push made after it --, so a callback
        // that ran the loop until its connect() was answered waited for ever, or heard `false` at a deadline nobody had
        // set (Huly QB-1246).
        arm_request_timeout();
        return true;
    }
    try {
        start_connection();
    } catch (...) {
        // Nothing connects: the next call dials, and this one's callback ends unheard (Huly QB-1284).
        _is_connecting     = false;
        _connector_pending = false;
        call_now([&] { static_cast<void>(_connection_callbacks.take(waits)); });
        throw;
    }
    return true;
}

void
Client::disconnect() {
    // A callback this close calls may drop the last reference: the client lives to the end of the close (Huly QB-1246).
    auto owner = weak_from_this().lock();
    LOG_HTTP_INFO_PA(_client_id, "Disconnecting client");

    // An explicit disconnect ends the reconnection run and starts none (the rule the HTTP/1.1
    // client's `_intentional_disconnect` applies), and gives up on a connector in flight: its
    // completion, if it ever comes, is dropped by the epoch check.
    _reconnect_attempts     = 0;
    _reconnect_scheduled    = false;
    _intentional_disconnect = true;
    _connect_after_close    = false; // a connect() waiting for the previous close is given up too
    if (_connector_pending) {
        _connector_pending = false;
        ++_connect_epoch;
    }
    // What this close ends is answered by the client itself, as a cancellation is: the program asked for it. Inside the
    // call only with no callback of this client on the stack and nothing owed; on the client's turn otherwise (Huly
    // QB-1246). A close the connection brings -- a GOAWAY, an error, its end -- is the loop's.
    close_connection("Connection closed", from::disconnect, qb::http::client_errc::connection_closed);
}

void
Client::close_connection(std::string_view error_message, from who, std::error_code const &in_flight) {
    const bool was_connecting = _is_connecting;
    // An explicit disconnect() of a live connection announces the close (RFC 9113 §6.8): the
    // protocol queues GOAWAY(NO_ERROR) and stops, and the io delivers it -- after what it still
    // held -- before it closes. It used to close at once, with no GOAWAY (Huly QB-1059). Not with no
    // owner: the io goes with the object, nothing could deliver it. That is the destructor, and a client
    // built without make_client(), which has none at any time: the test reads the owner, not `_destroying`.
    const bool announce =
        _intentional_disconnect && _is_connected && _h2_protocol && !weak_from_this().expired() && _h2_protocol->send_shutdown_goaway();
    const bool ends_transport = _transport_started;  // a connector in flight has none to end: its epoch gave it up (Huly QB-1246)
    const auto owned          = _transports_started; // the transport this close ends, should it still be there after the callbacks
    _transport_closing        = _transport_closing || _transport_started; // the disconnected the close raises is this transport's
    _transport_started        = false;
    _is_connected             = false;
    _is_connecting            = false;
    _handshake_completed      = false;
    _received_graceful_goaway = false;
    _h2_protocol              = nullptr;
    const closing_scope closing{_closing_callbacks}; // a transport or not: the coroutine connect() refuses every close, one rule (Huly QB-1246)
    // Set before the callbacks, with the epoch of the limit: a loop pass one of them runs can deliver the GOAWAY and end the
    // transport, and the `disconnected` that raises clears both flags; a limit an earlier close armed no longer matches. Set
    // after the callbacks, they outlived it: the limit cut the next connection, and the queue's flag kept the requests of the
    // next transport from hearing its end. With no transport to end, neither the flag nor the io's close: qb-io raises a
    // `disconnected` for an io not yet disposed alone -- a first connection's, which failed a request pushed in the same
    // turn and the connect() waiting on the next attempt --, and the flag, left set by a later one, kept a request from
    // the end of its own connection (Huly QB-1246).
    const auto graceful_epoch            = announce ? ++_graceful_close_epoch : _graceful_close_epoch;
    _graceful_close_pending              = _graceful_close_pending || announce;
    _preserve_pending_on_next_disconnect = _preserve_pending_on_next_disconnect || ends_transport;

    // The outstanding work is taken out of the client before any callback is called, those of connect() included, as a
    // failed connect does (handle_connection_failure()): a request pushed from the callback of a connect() this close
    // refuses is new work, which the pass over the requests, after those callbacks, failed with this close's message
    // (Huly QB-1246). Failed now, with the message that says why. What the callbacks re-queue is kept for the
    // `disconnected` event the transport close below raises, which decides on the reconnection -- so the work is failed
    // once, and the next attempt starts only after the transport that dropped has been disposed. After an EXPLICIT
    // disconnect no run follows, so a push made from one of these callbacks connects on its own, as it would on the
    // HTTP/1.1 client: it is not a failure pass then.
    // Callback exceptions are contained at delivery. Finish closing the transport even if our own work throws.
    std::exception_ptr thrown;
    const auto         keep = [&thrown] {
        if (!thrown) {
            thrown = std::current_exception();
        }
    };
    {
        auto                     ended = detach_requests();
        const failure_pass_scope pass{_in_failure_pass, _auto_reconnect && !_intentional_disconnect};
        // A connect() still waiting for its verdict gets this one: the completion it waited for is
        // dropped (an explicit disconnect) or will never come (the transport is being closed).
        if (was_connecting) {
            thrown = tell_connects(_connection_callbacks.take_all(), false, error_message, who);
        }
        try {
            fail_detached(std::move(ended), error_message, who, in_flight, qb::http::client_errc::unavailable);
        } catch (...) {
            keep();
        }
    }

    if (announce) {
        // The io ends the connection once the GOAWAY is out (dispose() shuts the sending side
        // down, Huly QB-1060). A server that stopped reading never lets it out: the limit ends it
        // anyway, so the close is bounded -- unless a pass a callback ran has already delivered the
        // GOAWAY and ended the transport: a limit armed then cut the next connection (Huly QB-1246).
        if (_graceful_close_pending) {
            try {
                qb::io::async::callback(
                    [weak_self = weak_from_this(), epoch = graceful_epoch] {
                        auto self = weak_self.lock();
                        if (self && self->_graceful_close_pending && self->_graceful_close_epoch == epoch) {
                            LOG_HTTP_WARN_PA(self->_client_id, "GOAWAY not delivered within the flush limit: closing the connection anyway");
                            self->BaseTcpClient::disconnect();
                        }
                    },
                    GOAWAY_FLUSH_LIMIT);
            } catch (...) {
                BaseTcpClient::disconnect(); // no memory for the limit: closed now, as at its end, never left unbounded (Huly QB-1284)
            }
        }
        if (thrown) {
            std::rethrow_exception(thrown);
        }
        return;
    }

    // The transport this close owns, if it has not ended while the callbacks above ran: one of them can run the loop until
    // it has, and until the connect() it asked is up -- ended here, that next connection was closed by the close of the one
    // before it (Huly QB-1246).
    if (ends_transport && _transport_ended != owned) {
        BaseTcpClient::disconnect(); // the `disconnected` it raises decides on the reconnection
    }
    if (thrown) {
        std::rethrow_exception(thrown);
    }
}

void
Client::run_failure_pass(std::string_view error_message, std::error_code const &in_flight) {
    const failure_pass_scope pass{_in_failure_pass, _auto_reconnect};
    fail_all_requests(error_message, in_flight);
}

void
Client::ensure_absolute_uri(qb::http::Request &request) {
    if (!request.uri().host().empty()) {
        return;
    }
    std::string absolute_uri_str = std::string(_base_uri.scheme()) + "://" + std::string(_base_uri.host());
    if (!_base_uri.port().empty()) {
        absolute_uri_str += ":" + std::string(_base_uri.port());
    }
    if (!request.uri().path().empty()) {
        absolute_uri_str += std::string(request.uri().path());
    } else {
        absolute_uri_str += "/";
    }
    if (!request.uri().encoded_queries().empty()) {
        absolute_uri_str += "?" + std::string(request.uri().encoded_queries());
    }
    request.uri() = qb::io::uri(absolute_uri_str);
}

std::optional<qb::http::Response>
Client::prepare_request(qb::http::Request &request) {
    // A target the HTTP/1.1 serializer refuses is refused here, where it is pushed, by the same check: a query with SP, a
    // control byte or DEL, and a URI that failed to parse. Queued, the first reached the field encoder, which refuses a
    // control byte in `:path`: the protocol sent its own GOAWAY from under the send, and every request on the connection
    // failed for the fault of one. The second, made absolute below, named another resource, and was sent (Huly QB-1246).
    if (const char *why = qb::http::detail::unsendable_target(request.uri())) {
        return create_error_response(qb::http::status::BAD_REQUEST, reason_text("HTTP/2 request URI cannot be sent: ", why),
                                     qb::http::client_errc::refused);
    }
    ensure_absolute_uri(request);
    // Kept, and read by nothing today (Huly QB-1284, measured): ensure_absolute_uri() writes the base's port, 443 at least,
    // and qb::io::uri reads "https://:443/f" -- the form a base with no host gives -- with the host ":443"; the
    // same-origin check below refuses it, 400 `refused` as this would.
    if (request.uri().host().empty()) {
        return create_error_response(qb::http::status::BAD_REQUEST, "HTTP/2 request URI is missing a host", qb::http::client_errc::refused);
    }
    if (!qb::http::origin::scheme_eq(request.uri().scheme(), "https")) {
        return create_error_response(qb::http::status::BAD_REQUEST, "HTTP/2 request URI must use https", qb::http::client_errc::refused);
    }
    if (!qb::http::origin::same(request.uri(), _base_uri)) {
        return create_error_response(qb::http::status::BAD_REQUEST, "HTTP/2 persistent client only accepts same-origin requests",
                                     qb::http::client_errc::refused);
    }
    return std::nullopt;
}

bool
Client::push_request(qb::http::Request request, ResponseCallback callback) {
    if (!callback) {
        LOG_HTTP_ERROR_PA(_client_id, "Request callback cannot be null");
        return false;
    }

    _total_requests++;
    if (_destroying) { // pushed from a callback the destructor runs: answered here, never queued, nothing armed (Huly QB-1246)
        ++_failed_requests;
        if (_destroy_answers.answering()) {
            // Pushed from inside the answer of such a push: refused by the return value alone, as connect() is there, its
            // callback destroyed unheard. No later turn exists to hear it on, and answered here a callback that always pushes
            // again was called from inside its own push without end. Put aside, it ends with the outermost answer.
            _destroy_answers.refuse(callback);
            return false;
        }
        const qb::http::detail::destruction_answers::answer answering{_destroy_answers};
        notify(_destroying, "HTTP/2", [&] {
            call_now([&] {
                call_and_end(callback, create_error_response(qb::http::status::SERVICE_UNAVAILABLE, "Client destroyed",
                                                             qb::http::client_errc::unavailable));
            });
        });
        return true;
    }

    // Moved, a callable of the program may run the program's code (keep()). It may let go of the last owner of this client,
    // which lives to the end of the call: its request is then answered by the client's end (Huly QB-1284).
    const auto owner = weak_from_this().lock();
    if (!owner) {
        // connect() refuses a client nobody shares: queued, the request waited for a connection nothing starts, to its timeout
        // or the client's end. Answered as connect() answers there: its callback may delete the client.
        ++_failed_requests;
        qb::http::detail::contained("HTTP/2", [&] {
            call_and_end(callback, create_error_response(qb::http::status::SERVICE_UNAVAILABLE, "HTTP/2 client no longer available",
                                                         qb::http::client_errc::unavailable));
        });
        return true;
    }
    if (auto error = prepare_request(request)) {
        ++_failed_requests;
        answer_by_itself(callback, std::move(*error));
        return true;
    }

    // Bound the outstanding (pending + active) request set so a disconnected or saturated
    // client cannot grow the pending queue without limit (DoS guard; matches http1/http3).
    if (at_the_bound()) {
        ++_failed_requests;
        answer_by_itself(callback, refused_at_the_bound());
        return false;
    }

    auto context = std::unique_ptr<RequestContext>(
        new RequestContext{.request = std::move(request), .callback = {}, .created_at = {}, .timeout = _request_timeout, .id = 0});
    keep(context->callback, callback);
    if (at_the_bound()) { // a request it pushed took the last place
        ++_failed_requests;
        answer_by_itself(context->callback, refused_at_the_bound());
        return false;
    }
    // Read after the move: a request it pushed is before this one in the queue, which is in the order of these two.
    const auto pushed    = _next_request_id++;
    const auto pushed_at = std::chrono::steady_clock::now(); // what takes this push back reads the requests in flight back to it
    context->id          = pushed;
    context->created_at  = pushed_at;
    LOG_HTTP_DEBUG_PA(_client_id, "Queuing request: " << context->request.method() << " " << context->request.uri().path());

    // Queue the request
    include_timeout(context->timeout);
    _pending_requests.push_back(std::move(context));
    arm_request_timeout();

    // One outcome for this call: its answer through the callback, or the exception that leaves it -- the rule of an
    // initiating function that throws, as on HTTP/3. The pass below sends what waited before this request too, and the
    // callback of one it refuses may throw: the exception left this call, and the request stayed queued, sent and
    // answered by the next pass -- thrown at AND answered (Huly QB-1246). The pass takes the request back itself.
    if (is_connected()) {
        process_pending_requests(from::the_client, pushed, 0, pushed_at, &callback);
        return true;
    }
    if (!_is_connecting && !_reconnect_scheduled && !_in_failure_pass) {
        // Auto-connect if not already connecting. Behind a scheduled reconnection, or from a
        // failure callback, the request queues for the attempt the run decides on (QB-103).
        try {
            connect(nullptr);
        } catch (...) {
            withdraw(pushed, 0, pushed_at); // no callback of this client runs under a connect() that starts an attempt: it is alive
            throw;
        }
    }
    return true;
}

bool
Client::push_requests(std::vector<qb::http::Request> requests, BatchResponseCallback callback) {
    // An answer given inside this call may drop the last reference: the client lives to the end of the call (Huly QB-1246).
    auto owner = weak_from_this().lock();
    if (requests.empty()) {
        LOG_HTTP_WARN_PA(_client_id, "Empty request batch");
        if (callback && _destroying) {
            // As a request pushed from a callback the destructor runs: answered inside the push, and refused by the return
            // value alone from inside that answer -- an empty batch pushed back from its own callback had no end there.
            if (_destroy_answers.answering()) {
                _destroy_answers.refuse(callback);
                return false;
            }
            const qb::http::detail::destruction_answers::answer answering{_destroy_answers};
            notify(_destroying, "HTTP/2", [&] { call_now([&] { call_and_end(callback, std::vector<qb::http::Response>{}); }); });
        } else if (callback && !owner) { // as push_request() there
            qb::http::detail::contained("HTTP/2", [&] { call_and_end(callback, std::vector<qb::http::Response>{}); });
        } else if (callback) { // an answer the client gives by itself: now, or on its turn
            answer_by_itself(callback, std::vector<qb::http::Response>{});
        }
        return true;
    }

    if (!callback) {
        LOG_HTTP_ERROR_PA(_client_id, "Batch callback cannot be null");
        return false;
    }

    _total_requests += requests.size();
    if (_destroying) { // as push_request(): every member answered here, the batch's callback called once (Huly QB-1246)
        _failed_requests += requests.size();
        if (_destroy_answers.answering()) {
            _destroy_answers.refuse(callback); // as push_request() there: refused by the return value alone, its callback unheard
            return false;
        }
        const qb::http::detail::destruction_answers::answer answering{_destroy_answers};
        notify(_destroying, "HTTP/2", [&] {
            auto refused = qb::http::detail::answer_each(requests.size(), [] {
                return create_error_response(qb::http::status::SERVICE_UNAVAILABLE, "Client destroyed", qb::http::client_errc::unavailable);
            });
            call_now([&] { call_and_end(callback, std::move(refused)); });
        });
        return true;
    }
    if (!owner) { // as push_request() there: every member answered here
        _failed_requests += requests.size();
        qb::http::detail::contained("HTTP/2", [&] {
            call_and_end(callback, qb::http::detail::answer_each(requests.size(), [] {
                             return create_error_response(qb::http::status::SERVICE_UNAVAILABLE, "HTTP/2 client no longer available",
                                                          qb::http::client_errc::unavailable);
                         }));
        });
        return true;
    }

    // Create batch context
    auto        created       = std::make_unique<BatchRequestContext>();
    auto *const batch_context = created.get();
    batch_context->requests   = std::move(requests);
    keep(batch_context->callback, callback);
    batch_context->created_at = std::chrono::steady_clock::now();
    const auto timeout        = _request_timeout;
    batch_context->responses.resize(batch_context->requests.size());
    // A slot not answered yet holds status 0, which no response carries (a received :status is
    // 100..999 and every synthesized one is a real code): a failure pass answers exactly those
    // with its 503 and keeps the received ones, an empty 200 included. A default Response is a
    // 200 -- the unanswered members used to reach the callback as successes (Huly QB-495).
    for (auto &slot : batch_context->responses) {
        slot.status() = 0;
    }
    batch_context->first_member = batch_context->members_end = _next_request_id; // the numbers its queued members are given: none yet

    uint64_t batch_id     = _next_batch_id++;
    bool     admitted_all = true;

    LOG_HTTP_DEBUG_PA(_client_id,
                      "Queuing batch request with " << batch_context->requests.size() << " requests (batch ID: " << batch_id << ")");

    // Registered before its first member waits: what this call throws from here on takes back the batch whole, and none of
    // its members is left in the queue for a later pass to send (withdraw(), Huly QB-1284).
    _active_batches[batch_id] = std::move(created);

    try {
        // Queue individual requests with batch tracking
        for (size_t i = 0; i < batch_context->requests.size(); ++i) {
            auto &req = batch_context->requests[i];

            if (auto error = prepare_request(req)) {
                ++_failed_requests;
                batch_context->responses[i] = std::move(*error);
                ++batch_context->completed_count;
                continue;
            }
            // Each member is admitted as push_request() admits one, against the outstanding
            // (pending + active) bound: a member past it is answered 503 at its index before its
            // context exists. The whole batch used to be refused, its admissible members included;
            // HTTP/1 and HTTP/3 (Huly QB-499) admit member by member (Huly QB-1063).
            if (at_the_bound()) {
                ++_failed_requests;
                batch_context->responses[i] = refused_at_the_bound();
                ++batch_context->completed_count;
                admitted_all = false;
                continue;
            }

            auto context         = std::make_unique<RequestContext>();
            context->request     = std::move(req);
            context->created_at  = batch_context->created_at;
            context->timeout     = timeout;
            context->batch_id    = batch_id; // a member: its answer is recorded in the batch (give())
            context->batch_index = i;

            // Its members' numbers follow one another: nothing else is pushed meanwhile.
            context->id                = _next_request_id++;
            batch_context->members_end = _next_request_id;

            include_timeout(context->timeout);
            _pending_requests.push_back(std::move(context));
        }
        arm_request_timeout(); // once for the batch: its members have one instant and one limit
    } catch (...) {
        withdraw(0, batch_id);
        throw;
    }

    if (batch_context->completed_count == batch_context->requests.size()) {
        // Every member was answered where it was admitted: an answer the client gives by itself, now or on its turn.
        const auto registered = _active_batches.find(batch_id);
        const auto refused    = std::move(registered->second); // out of the registry before the program hears
        _active_batches.erase(registered);
        refused->all_completed = true;
        tell_batch(*refused, from::the_client, batch_id);
        if (callback) {
            call_now([&] { callback = nullptr; }); // a copy the move above left ends inside a call too, as push_request()'s
        }
        return admitted_all;
    }

    // One outcome for this call, as for a single request: an exception that leaves it takes the whole batch back, and
    // its callback is never called. The pass takes it back, as it does a single request.
    if (is_connected()) {
        process_pending_requests(from::the_client, 0, batch_id);
    } else if (!_is_connecting && !_reconnect_scheduled && !_in_failure_pass) {
        // Auto-connect if not already connecting (same rule as push_request, QB-103).
        try {
            connect(nullptr);
        } catch (...) {
            withdraw(0, batch_id);
            throw;
        }
    }

    return admitted_all;
}

void
Client::withdraw(std::uint64_t request_id, std::uint64_t batch_id, std::chrono::steady_clock::time_point pushed_at) noexcept {
    const auto owner = weak_from_this().lock(); // the end of what is taken back may drop the last reference
    taken_back taken;
    take_back(taken, request_id, batch_id, pushed_at);
    let_go(taken);
}

void
Client::let_go(taken_back &taken) noexcept {
    // The end of what those callbacks hold is the program's code: it may push, connect or disconnect. It runs here, once
    // nothing of the client is being read and what is taken back is in none of its tables, inside a call, so that what
    // it pushes is answered on the client's turn. It ran while the queue, the registry or the answers owed were read, on
    // tables it had just changed (Huly QB-1284).
    if (!taken.request && !taken.batch && !taken.owed) {
        return;
    }
    call_now([&] {
        taken.request.reset();
        taken.batch.reset();
        taken.owed = nullptr;
    });
}

void
Client::take_back(taken_back &taken, std::uint64_t request_id, std::uint64_t batch_id,
                  std::chrono::steady_clock::time_point pushed_at) noexcept {
    if (request_id == 0 && batch_id == 0) {
        return; // the pass ran for no push: nothing is taken back
    }
    // What this push queued, by its numbers: the request's own, or those the batch names for its queued members -- a
    // batch that is gone has no member left, queued or in flight (each was answered, or left with it).
    std::uint64_t lowest     = request_id;
    std::uint64_t numbers    = request_id != 0 ? request_id + 1 : 0; // one past the last
    bool          batch_told = batch_id != 0;                        // a batch no longer registered was answered: that answer may be owed
    bool          found      = false; // the request, waiting or in flight: it is in one place, and was not answered
    if (batch_id != 0) {
        if (const auto batch = _active_batches.find(batch_id); batch != _active_batches.end() && batch->second) {
            lowest     = batch->second->first_member;
            numbers    = batch->second->members_end;
            pushed_at  = batch->second->created_at;
            batch_told = false;
        }
    }
    const auto of_this_push = [lowest, numbers](RequestContext const &context) noexcept {
        return context.id >= lowest && context.id < numbers;
    };
    // Out of the queue: an exception leaves a push before the pass has reached what that push queued, last in line --
    // behind it waits only what its own callbacks pushed after it. The queue is in the order of the requests' numbers:
    // it is read from its last request to the first that was pushed before this push's, and nothing that waited before
    // is read (Huly QB-1284). A member the pass has sent stays in flight; its answer finds no batch, and is dropped
    // (batch_member_answered()).
    for (auto *queued = lowest != numbers ? _pending_requests.last() : nullptr; queued != nullptr;) {
        auto &waits = *queued;
        queued      = waits.waits_ahead;
        ++_step_reads.taking_back_waiting;
        if (waits.id < lowest) {
            break;
        }
        if (of_this_push(waits)) {
            ++_failed_requests;
            auto context = _pending_requests.take(waits);
            if (request_id != 0) {
                taken.request = std::move(context);
                found         = true;
                break; // a number names one request
            }
        }
    }
    if (batch_id != 0) {
        if (const auto batch = _active_batches.find(batch_id); batch != _active_batches.end()) {
            taken.batch = std::move(batch->second); // with its callback, unheard
            _active_batches.erase(batch);
        }
    }
    // It may have left the queue before the exception: a pass took it -- one a callback ran by pushing, before that
    // callback threw, or the pass of the push itself, before the callback of a request queued behind it threw. Refused
    // or failed there, its answer was kept for the client's turn, and is never heard (below). Sent, it is given up on
    // the wire as well: RST_STREAM(CANCEL) on its stream (ClientHttp2Protocol::cancel_request()), which frees that
    // stream for what waits and tells the server that nobody does; the request then leaves the registry, its answer
    // given to nobody. Where no reset can be written it stays, marked: an answer that comes is dropped (TAKEN_BACK).
    // The reset tells the protocol's handler nothing: told, on(Http2StreamErrorEvent) would run a pass under the call
    // of the program this serves, which runs its own. Left in flight, it was answered after its push had thrown, and
    // held its stream until the server answered (Huly QB-1246).
    // The requests in flight are kept in the order of their pushes (in_flight_requests): read from the last pushed to
    // the first that was pushed before this push, and the registry is not walked (Huly QB-1284).
    std::vector<std::uint32_t> sent; // their streams, taken first: each reset changes the registry
    for (auto *held = lowest != numbers && !found ? _active_requests.last_pushed() : nullptr; held != nullptr; held = held->due_before) {
        ++_step_reads.taking_back_in_flight;
        if (held->created_at < pushed_at) {
            break;
        }
        if (of_this_push(*held)) {
            if (held->batch_id == 0) {
                held->batch_id = RequestContext::TAKEN_BACK;
            }
            try {
                sent.push_back(held->stream_id);
            } catch (...) {
                // no room to name it (an allocation): it stays in flight, and its answer is dropped
            }
            if (request_id != 0) {
                found = true;
                break; // a number names one request
            }
        }
    }
    bool reset = false;
    for (const auto stream_id : sent) {
        if (!_h2_protocol || !is_connected()) {
            break; // the connection ended under a reset before this one: its close ends the streams
        }
        if (!give_up_stream(stream_id)) {
            continue;
        }
        const auto held = _active_requests.on_stream(stream_id, _step_reads.failing); // as fail_request() finds it
        if (held == _active_requests.end()) {
            continue;
        }
        LOG_HTTP_WARN_PA(_client_id, "Request taken back by its push (stream: " << stream_id << "): RST_STREAM sent");
        auto context = _active_requests.release(held);
        ++_failed_requests;
        reset = true;
        if (context->batch_id == RequestContext::TAKEN_BACK) {
            taken.request = std::move(context);
        }
    }
    // An answer is owed only to what was answered: a request found waiting or in flight was not, and a batch still
    // registered was not told. The answers owed are read for a request found nowhere, or a batch that was told.
    if (batch_told || (request_id != 0 && !found)) {
        for (auto &kept : _owed) {
            ++_step_reads.taking_back_owed;
            if ((request_id != 0 && kept.request == request_id) || (batch_id != 0 && kept.batch == batch_id)) {
                taken.owed = std::exchange(kept.answer, &unheard); // its place is kept: a turn counts what it hears
            }
        }
    }
    if (reset) {
        finish_graceful_goaway_if_drained();
        arm_request_timeout();
    }
}

bool
Client::give_up_stream(std::uint32_t const stream_id) noexcept {
    if (!_h2_protocol || !is_connected()) {
        return false;
    }
    try {
        const auto pass = this->protocol_pass(); // a member function of the protocol, outside the read loop (send_pending())
        return _h2_protocol->cancel_request(stream_id, false);
    } catch (std::exception const &) {
        LOG_HTTP_WARN_PA(_client_id, "No memory to reset stream " << stream_id << ": left to the server to end");
        return false;
    }
}

void
Client::start_connection() {
    // The deadline of this attempt is the one of the connect() that asked for it, stamped there (connect()).
    _connector_pending = true;
    _transport_started = false;
    const auto epoch   = ++_connect_epoch;
    arm_request_timeout();

    // This object is the io of every connection it makes (the HTTP/1.1 client builds a new
    // connection object each time): what the previous transport left unflushed in `out()` -- a
    // request pushed and disconnected in the same tick, the tail of a frame -- or unparsed in
    // `in()` would otherwise be the first bytes of the next connection, ahead of the h2 preface,
    // and a protocol error at the server's end (measured: the server closed the second connection
    // with reason -1). Likewise the handshake and h2 protocol instances of the previous
    // connections: qb-io's reset_for_reconnect() clears both (Huly QB-202). Safe here: a connect()
    // while a transport closes waits for its disconnected, so this never runs inside a protocol's
    // handler nor with a watcher still armed.
    this->reset_for_reconnect();

    // Switch to handshake protocol first
    this->template switch_protocol<HandshakeProtocol>(*this);
    // Value-semantic client context: TLS 1.2+, secure-by-default verification, ALPN "h2" carried on the
    // context (inherited by the minted SSL — no per-connection re-set needed after the connector moves it).
    qb::io::transport::stcp::transport_io_type socket{qb::io::ssl::Context::client().alpn({"h2"})};
    auto                                       weak_self = weak_from_this();
    auto                                       remaining = _attempt_timeout;
    if (remaining > qb::duration::zero()) {
        const auto elapsed = std::chrono::duration_cast<qb::duration>(std::chrono::steady_clock::now() - _connect_started_at);
        if (elapsed >= remaining) {
            handle_connection_failure("Connection timeout", qb::http::client_errc::unavailable);
            return;
        }
        remaining -= elapsed;
    }
    qb::io::async::tcp::connect<qb::io::transport::stcp::transport_io_type>(
        std::move(socket), _base_uri,
        [weak_self, epoch](qb::io::transport::stcp::transport_io_type &&transport_socket, std::error_code const &code) {
            auto self = weak_self.lock();
            if (!self) {
                return;
            }
            if (self->_connect_epoch != epoch) {
                // The client gave up on this attempt (its own deadline, or disconnect()) and may
                // have moved on: the socket closes with `transport_socket`, nothing else changes.
                LOG_HTTP_DEBUG_PA(self->_client_id, "Dropping the completion of a connection attempt the client gave up on");
                return;
            }
            self->_connector_pending = false;
            if (!transport_socket.is_open() || !transport_socket.ssl_handle()) { // one out of time reads as this client's own timer tells it
                auto const failed = qb::http::detail::failed_connect_of(transport_socket, code);
                bool const late   = failed.error == std::errc::timed_out && self->connect_deadline_expired(std::chrono::steady_clock::now());
                auto const why    = failed.error ? qb::http::detail::logged_error_text(failed.error, failed.message) : std::string();
                self->handle_connection_failure(late ? std::string_view("Connection timeout")
                                                     : reason_text("TCP/SSL connection failed", failed.error ? ": " : "", why),
                                                qb::http::client_errc::unavailable);
                return;
            }
            LOG_HTTP_DEBUG_PA(self->_client_id, "TCP/SSL connection established, starting handshake");
            self->transport()        = std::move(transport_socket);
            self->_transport_started = true;
            ++self->_transports_started; // the transport a close will own, by this number
            self->start();               // Start handshake protocol
        },
        remaining, _verify_peer);
}

void
Client::process_pending_requests(from who, std::uint64_t own_request, std::uint64_t own_batch,
                                 std::chrono::steady_clock::time_point own_instant, ResponseCallback *moved_from) {
    auto                  owner = weak_from_this().lock();
    const EndsInsideACall left{*this, moved_from};
    try {
        send_pending(who, own_request, own_batch);
    } catch (...) {
        // What the call that ran this pass pushed is taken back here, where the hold above is live: an exception is
        // leaving that call, and is its one outcome. The push did it after the pass, on a client that a callback under
        // the pass -- one that drops the last reference, then throws -- had destroyed as the pass let go of it (Huly
        // QB-1246).
        taken_back taken;
        take_back(taken, own_request, own_batch, own_instant);
        // The others the pass carried go on: it runs again, to its end, whatever one more callback throws, and the
        // first exception goes on to the call once that is done -- the form of disconnect(). Thrown on at once, it
        // left the request behind the one whose callback threw unsent until the next push (Huly QB-1246).
        try {
            send_pending(who, 0, 0, true);
        } catch (...) {
            // what the client itself failed at (an allocation): the first exception is still the outcome
        }
        let_go(taken); // last: the end of what its callback holds may push, connect or disconnect
        throw;
    }
}

bool
Client::send_one(std::unique_ptr<RequestContext> &context, std::string &field_refusal) {
    // The number the request is sent under: a counter of its own, as every request of the process is
    static std::atomic<uint32_t> next_request_id{1};
    const uint32_t               app_request_id = next_request_id.fetch_add(1, std::memory_order_relaxed);

    auto *const protocol = _h2_protocol;
    if (!protocol->send_request(std::move(context->request), app_request_id, &field_refusal)) {
        return false;
    }
    context->stream_id = protocol->last_initiated_stream_id();
    try {
        // Held under app_request_id, placed by its push's instant, found by its stream too (in_flight_requests)
        include_timeout(context->timeout);
        _active_requests.hold(app_request_id, std::move(context));
    } catch (...) {
        give_up_stream(context->stream_id); // sent, and no memory to know whose the answer is
        throw;
    }
    LOG_HTTP_DEBUG_PA(_client_id, "Request sent successfully (app_id: " << app_request_id << ")");
    return true;
}

void
Client::send_pending(from who, std::uint64_t own_request, std::uint64_t own_batch, bool a_throw_is_kept) {
    if (!is_connected() || !_h2_protocol || _received_graceful_goaway) {
        return;
    }
    // A member function of the protocol runs below, outside the io's read loop when a push or a timer brings us here,
    // and code of the program can be reached from under it (the protocol's own GOAWAY ends the connection and fails
    // what it carried): a pass keeps the protocols alive until this returns, whatever such a callback ends or connects
    // (qb-io's protocol_pass(), Huly QB-1278).
    const auto pass = this->protocol_pass();

    // Process pending requests up to concurrent limit
    // A failed send calls user code below. It can disconnect and queue fresh work,
    // so every iteration must recheck the connection whose protocol we use.
    std::string field_refusal; // set by the protocol when it refuses a request for a field (send_request(), Huly QB-1191)
    // Bounded by the client's own limit, which counts the REQUESTS in flight (_active_requests), and by the server's,
    // SETTINGS_MAX_CONCURRENT_STREAMS (RFC 9113 §5.1.2), which counts the STREAMS (the protocol's map): an answered upload
    // still uploading holds a stream and no request. A request past either waits in this queue -- its deadline, the
    // pending bound and the `unavailable` of a GOAWAY or a close apply to it unchanged -- until a request ends, a stream
    // leaves whatever ended it (on(Http2StreamLeftEvent)) or the server raises its limit (on(Http2StreamLimitEvent)).
    // Past the server's, the protocol refused it and it was answered 503 `unavailable` (Huly QB-1284).
    while (is_connected() && _h2_protocol && !_received_graceful_goaway) {
        if (_h2_protocol->refused_memory()) [[unlikely]] {
            // A header block lost part of its memory, and the protocol has ended the connection: the server's table of
            // fields and this client's have parted. Nothing below reads it to say so, so the client closes it. Under a
            // push, the push throws first: its requests are taken back, and the pass that runs again comes here.
            if (own_request != 0 || own_batch != 0) {
                throw std::bad_alloc();
            }
            close_connection("HTTP/2 connection ended: there was no memory to write on it", who, no_memory());
            return;
        }
        if (_pending_requests.empty() || _active_requests.size() >= _max_concurrent_streams || _h2_protocol->at_peer_stream_limit()) {
            break;
        }
        if (_h2_protocol->stream_ids_exhausted()) [[unlikely]] {
            // This connection has opened its last stream (2^31-1, RFC 9113 §5.1.1): drain it like a
            // graceful GOAWAY -- the active requests finish on it, the pending ones wait for the
            // next connection, which the drain's close opens through the reconnection logic (Huly
            // QB-525).
            _received_graceful_goaway = true;
            finish_graceful_goaway_if_drained();
            return;
        }
        auto       context       = _pending_requests.take_first();
        const auto opened_before = _h2_protocol->last_initiated_stream_id();
        bool       sent          = false;
        bool       no_room       = false; // refused its memory, rather than by the protocol
        try {
            sent = send_one(context, field_refusal);
        } catch (...) {
            if ((own_request != 0 && context->id == own_request) || (own_batch != 0 && context->batch_id == own_batch)) {
                include_timeout(context->timeout);
                _pending_requests.push_front(std::move(context)); // where process_pending_requests() takes it back
                throw;
            }
            no_room = true;
        }
        if (!sent) [[unlikely]] {
            LOG_HTTP_ERROR_PA(_client_id, "Failed to send request");

            // A refusal: the client's own answer when a push brought us here, the loop's otherwise. A field HTTP/1.1
            // cannot write is the request's own fault: 400, naming it, as the two other clients answer -- nothing was
            // encoded or sent for it, and the connection serves on. Any other refusal is the connection's: 503 (Huly
            // QB-1191: such a field was dropped, and the request sent without it). The 503 is what the protocol refuses past
            // the loop's bounds -- a header list past the server's SETTINGS_MAX_HEADER_LIST_SIZE, its connection no
            // longer ok or active, a GOAWAY it read --: never written, `unavailable` (Huly QB-1284). So is a request there is
            // no memory to send, when nothing of it left; one whose stream was opened, then reset, may have been processed.
            _failed_requests++;
            const bool opened = no_room && _h2_protocol && _h2_protocol->last_initiated_stream_id() != opened_before;
            auto       refusal =
                no_room ? create_error_response(qb::http::status::SERVICE_UNAVAILABLE, "HTTP/2 request not sent: there was no memory for it",
                                                opened ? no_memory() : make_error_code(qb::http::client_errc::unavailable))
                : field_refusal.empty()
                    ? create_error_response(qb::http::status::SERVICE_UNAVAILABLE, "Failed to send HTTP/2 request",
                                            qb::http::client_errc::unavailable)
                    : create_error_response(qb::http::status::BAD_REQUEST, reason_text("HTTP/2 ", std::exchange(field_refusal, std::string{})),
                                            qb::http::client_errc::refused);
            try {
                give(*context, std::move(refusal), who);
            } catch (...) {
                // The callback of this refusal threw, under a call of the program -- under the loop give() contains it.
                // The first one leaves the pass: process_pending_requests() takes back what that call pushed, then runs
                // the pass again for the others, where what one more callback throws is dropped.
                if (!a_throw_is_kept) {
                    throw;
                }
            }
        }
    }
    arm_request_timeout();
}

void
Client::handle_connection_success() {
    // A ready event may precede the timer on the same turn.
    if (connect_deadline_expired(std::chrono::steady_clock::now())) {
        const auto owner = weak_from_this().lock();
        handle_connection_failure("Connection timeout", qb::http::client_errc::unavailable);
        return;
    }
    LOG_HTTP_INFO_PA(_client_id, "HTTP/2 connection established successfully");

    _is_connected                        = true;
    _is_connecting                       = false;
    _handshake_completed                 = true;
    _received_graceful_goaway            = false;
    _preserve_pending_on_next_disconnect = false;
    _reconnect_attempts                  = 0; // a connection that came up ends the run
    _reconnect_scheduled                 = false;
    this->setTimeout(qb::duration::zero());

    // Every connect() that waited hears, and what waited for the connection is sent, whatever one of those callbacks
    // throws: the loop brings them, so tell_connect() contains it (Huly QB-1246).
    tell_connects(_connection_callbacks.take_all(), true, "", from::the_loop);

    // Process any pending requests
    process_pending_requests();
}

void
Client::handle_connection_failure(std::string_view error_message, std::error_code const &failure) {
    LOG_HTTP_ERROR_PA(_client_id, "Connection failed: " << error_message);

    // The connector, if still in flight (the client's own deadline fired first), is given up on:
    // its late completion is dropped by the epoch check instead of running this twice.
    if (_connector_pending) {
        _connector_pending = false;
        ++_connect_epoch;
    }

    // A transport that was started -- the TCP+TLS leg came up and the failure is the handshake's
    // (no h2 over ALPN, no protocol) -- is closed here rather than left open with its watcher
    // registered: the `disconnected` it raises then finds the state already settled and the
    // pending work preserved, and the decision below is idempotent under it.
    // A connect() that waited for the previous transport's end is this attempt: it has failed, and nothing is left to
    // start when that end comes. Left set, the connect() was answered `false` at its deadline, and the client then
    // connected by itself once the callback had returned -- an attempt nobody was waiting for (Huly QB-1246).
    _connect_after_close       = false;
    const bool close_transport = _transport_started;
    const auto owned           = _transports_started; // as close_connection(): the transport this failure ends
    _transport_started         = false;
    _transport_closing         = _transport_closing || close_transport; // set BEFORE the callbacks: a connect() made from one defers
    const closing_scope closing{_closing_callbacks};                    // a transport or not: see the coroutine connect()

    _is_connected             = false;
    _is_connecting            = false;
    _handshake_completed      = false;
    _received_graceful_goaway = false;
    _h2_protocol              = nullptr;
    // The queue's flag too, for the transport closed below: a loop pass a callback runs can read its end, whose
    // `disconnected` clears both flags. Set after the callbacks, they outlived it: the next connect() waited for an end
    // that never came, and the queue of the next transport did not hear its own (Huly QB-1246). Never cleared here: an
    // attempt that had no transport -- a connect() that waited for the previous one's end, and timed out -- fails while
    // that transport still closes, and what is pushed from here on is the next attempt's, not that transport's.
    _preserve_pending_on_next_disconnect = _preserve_pending_on_next_disconnect || close_transport;

    // The work of the attempt that failed is taken out of the client before any callback is called, those of connect()
    // included, and all of them are called inside one failure pass: a request one of them pushes is the next attempt's --
    // it queues for the run when the client reconnects by itself, and connects on its own otherwise. Taken out after the
    // connect() callbacks, a request one of them had just pushed was failed by the pass that followed, with the error of
    // an attempt it never rode, while the attempt its push had started went on for nobody (Huly QB-1246).
    // The loop brings every callback of this failure: what one throws is contained where it is called (give(),
    // tell_connect()), so the failure runs to its end -- the rest answered, the reconnection asked, the transport closed.
    {
        auto                     failed = detach_requests();
        const failure_pass_scope pass{_in_failure_pass, _auto_reconnect};
        tell_connects(_connection_callbacks.take_all(), false, error_message, from::the_loop);
        // No request is in flight on a connection that failed to come up: every one this fails was never written -- the
        // first @p failure, a request in flight's, has no reader here (Huly QB-1284).
        fail_detached(std::move(failed), reason_text("Connection failed: ", error_message), from::the_loop, failure, failure);
    }

    // Reconnect only if failure callbacks queued fresh work.
    if (_auto_reconnect && has_pending_or_active_work()) {
        attempt_reconnection();
    }

    if (close_transport && _transport_ended != owned) { // not the next connection's, come up while a callback ran the loop
        BaseTcpClient::disconnect();
    }
}

void
Client::complete_request(uint32_t stream_id, qb::http::Response response) {
    // Find request by stream_id (which should match app_request_id)
    auto it = _active_requests.find(stream_id);
    if (it == _active_requests.end()) {
        LOG_HTTP_WARN_PA(_client_id, "Received response for unknown stream " << stream_id);
        return;
    }

    auto context = _active_requests.release(it);

    LOG_HTTP_DEBUG_PA(_client_id, "Request completed successfully (stream: " << stream_id << ")");

    _successful_requests++;
    give(*context, std::move(response));

    if (_received_graceful_goaway) {
        finish_graceful_goaway_if_drained();
    } else {
        process_pending_requests();
    }
    arm_request_timeout();
}

bool
Client::fail_request(uint32_t stream_id, std::string_view error_message, qb::http::status status, std::error_code const &failure) {
    // Found by its stream, one entry read: the registry's key is the number the request was sent under, which is its
    // stream's by chance alone, and the registry was walked for every other request (Huly QB-1284).
    const auto it = _active_requests.on_stream(stream_id, _step_reads.failing);
    if (it == _active_requests.end()) {
        LOG_HTTP_WARN_PA(_client_id, "Tried to fail unknown stream " << stream_id);
        return false;
    }
    fail_held(it, error_message, status, failure);
    return true;
}

void
Client::fail_held(in_flight_requests::iterator held, std::string_view error_message, qb::http::status status, std::error_code const &failure) {
    const auto context = _active_requests.release(held);

    LOG_HTTP_WARN_PA(_client_id, "Request failed (stream: " << context->stream_id << "): " << error_message);

    _failed_requests++;

    give(*context, create_error_response(status, error_message, failure));

    finish_graceful_goaway_if_drained();
    arm_request_timeout();
}

void
Client::fail_active_requests_after_goaway(uint32_t last_stream_id, std::string_view error_message,
                                          std::vector<uint32_t> const &responses_begun) {
    waiting_requests requests_to_fail; // in the order they were pushed: the registry's order is read, not its map
    for (const auto *in_flight = _active_requests.oldest(); in_flight;) {
        const auto &context = *in_flight;
        in_flight           = context.due_after;
        if (context.stream_id > last_stream_id) {
            requests_to_fail.push_back(_active_requests.release(_active_requests.find(context.sent_as)));
        }
    }

    // Every one of them hears, whatever a callback throws: the loop brings these failures, and give() contains what one
    // throws. Thrown on, it left the requests behind it destroyed unheard, and ended the process: the frame's handler
    // is noexcept (Huly QB-1246).
    while (!requests_to_fail.empty()) {
        const auto context = requests_to_fail.take_first();
        ++_failed_requests;
        // Above the GOAWAY's last stream identifier: the server processed none of them, they may be sent again (RFC 9113
        // §6.8) -- `not_processed`, told from a request that may have been processed. One on whose stream a response had
        // begun has a server that contradicts itself: the client claims nothing -- `connection_closed`, the text saying a
        // response had begun (Huly QB-1284).
        const bool begun = std::find(responses_begun.begin(), responses_begun.end(), context->stream_id) != responses_begun.end();
        give(*context, begun
                           ? create_error_response(qb::http::status::SERVICE_UNAVAILABLE,
                                                   reason_text(error_message, " -- a response had begun on the request's stream"),
                                                   qb::http::client_errc::connection_closed)
                           : create_error_response(qb::http::status::SERVICE_UNAVAILABLE, error_message, qb::http::client_errc::not_processed));
    }
    arm_request_timeout();
}

void
Client::finish_graceful_goaway_if_drained() {
    if (!_received_graceful_goaway || !_active_requests.empty()) {
        return;
    }

    LOG_HTTP_INFO_PA(_client_id, "Graceful GOAWAY drain complete");

    const bool stream_ids_exhausted = _h2_protocol && _h2_protocol->stream_ids_exhausted();
    _received_graceful_goaway       = false;
    _is_connected                   = false;
    _is_connecting                  = false;
    _handshake_completed            = false;
    _h2_protocol                    = nullptr;
    _transport_closing        = _transport_closing || _transport_started; // the close below is deferred: a connect() meanwhile waits for it
    _transport_started        = false;
    const auto          owned = _transports_started; // as close_connection(): the transport this drain ends
    const closing_scope closing{_closing_callbacks};
    // Before the failure callbacks below, as close_connection() sets it: a loop pass one of them runs can read the end of
    // the transport, whose `disconnected` clears it; set after them, it kept the next transport's queue from hearing its
    // end (Huly QB-1246).
    _preserve_pending_on_next_disconnect = true;

    if (!_pending_requests.empty() && _auto_reconnect) {
        BaseTcpClient::disconnect();
        return;
    }

    // Drained: no request is in flight (the guard above), so the in-flight value below has no reader -- every request this
    // fails was never written, `unavailable` (Huly QB-1284).
    if (!_pending_requests.empty()) { // the loop's failures: what a callback of one throws is contained where it is called
        fail_all_requests(stream_ids_exhausted ? "HTTP/2 connection used its last stream identifier and automatic reconnection is disabled"
                                               : "Server sent GOAWAY and automatic reconnection is disabled",
                          qb::http::client_errc::connection_closed);
    }

    if (_transport_ended != owned) { // not the next connection's, come up while a callback above ran the loop
        BaseTcpClient::disconnect();
    }
}

void
Client::fail_all_requests(std::string_view error_message, std::error_code const &in_flight) {
    fail_detached(detach_requests(), error_message, from::the_loop, in_flight, qb::http::client_errc::unavailable);
}

Client::DetachedRequests
Client::detach_requests() noexcept {
    // Reentrancy-safe draining: user callbacks may enqueue new requests/batches.
    // We move current work out before invoking any callback so newly queued work
    // is not lost or invalidated by this failure pass.
    DetachedRequests detached{_active_requests.release_all(), std::move(_pending_requests), {}};
    detached.batches.swap(_active_batches);
    return detached;
}

void
Client::fail_detached(DetachedRequests detached, std::string_view error_message, from who, std::error_code const &in_flight,
                      std::error_code const &never_written) {
    if (!detached.active.empty() || !detached.pending.empty() || !detached.batches.empty()) { // said once, and only when there is some
        LOG_HTTP_WARN_PA(_client_id, "Failing all requests: " << error_message);
    }
    auto &active_requests_to_fail  = detached.active;
    auto &pending_requests_to_fail = detached.pending;
    auto &active_batches_to_fail   = detached.batches;
    // Both loop delivery and disconnect() contain each callback exception at give() or tell_batch().
    // Thrown on at once, it left the requests behind it destroyed unheard (Huly QB-1246). A member of a batch is
    // answered with its batch, below: it has no callback of its own. Each answer is made inside the call of its
    // callback, so what it fails to allocate is contained with it.
    std::exception_ptr thrown;
    const auto         answer = [&](auto &&call) {
        try {
            notify(_destroying, "HTTP/2", call);
        } catch (...) {
            if (!thrown) {
                thrown = std::current_exception();
            }
        }
    };
    // Written on its stream, a request fails with @p in_flight; queued, never written, @p never_written -- `unavailable` at
    // every call, a failed connect's included -- a batch's members too, each with its own: the one in flight is answered
    // here, the rest below (Huly QB-1284).
    for (auto &[stream_id, context] : active_requests_to_fail) {
        (void) stream_id;
        _failed_requests++;
        if (context->batch_id == 0 || context->batch_id == RequestContext::TAKEN_BACK) { // the latter is told nothing: give()
            answer([&] { give(*context, create_error_response(qb::http::status::SERVICE_UNAVAILABLE, error_message, in_flight), who); });
        } else if (const auto batch = active_batches_to_fail.find(context->batch_id);
                   batch != active_batches_to_fail.end() && batch->second && context->batch_index < batch->second->responses.size()
                   && batch->second->responses[context->batch_index].status().code() == 0) {
            batch->second->responses[context->batch_index] =
                create_error_response(qb::http::status::SERVICE_UNAVAILABLE, error_message, in_flight);
        }
    }

    // Fail pending requests
    while (!pending_requests_to_fail.empty()) {
        auto context = pending_requests_to_fail.take_first();

        _failed_requests++;
        if (context->batch_id == 0) {
            answer([&] { give(*context, create_error_response(qb::http::status::SERVICE_UNAVAILABLE, error_message, never_written), who); });
        }
    }

    // Fail incomplete batches
    for (auto &[batch_id, batch_context] : active_batches_to_fail) {
        if (!batch_context->all_completed) {
            answer([&] {
                // Answer the members still unanswered (status 0, see push_requests): the ones a response or a refusal
                // answered before this pass keep their own.
                for (size_t i = 0; i < batch_context->responses.size(); ++i) {
                    if (batch_context->responses[i].status().code() == 0) {
                        batch_context->responses[i] =
                            create_error_response(qb::http::status::SERVICE_UNAVAILABLE, error_message, never_written);
                    }
                }
                tell_batch(*batch_context, who, batch_id);
            });
        }
    }
    arm_request_timeout();
    if (thrown) {
        std::rethrow_exception(thrown);
    }
}

void
Client::include_timeout(qb::duration timeout) noexcept {
    const auto limit = std::max(timeout, qb::duration::zero());
    if (_common_timeout != limit)
        _common_timeout = has_pending_or_active_work() ? qb::duration{-1} : limit;
}

void
Client::check_request_timeouts() {
    if (_common_timeout == qb::duration::zero()) {
        arm_request_timeout();
        return;
    }
    const auto now = std::chrono::steady_clock::now();
    const auto due = [now](RequestContext const &context) {
        return context.timeout > qb::duration::zero() && now - context.created_at >= context.timeout;
    };

    // Set aside every expired request before any callback can send it. Only a common timeout makes them a prefix.
    waiting_requests timed_out_pending;
    for (auto *queued = _pending_requests.first(); queued;) {
        ++_step_reads.firing;
        auto *const next = queued->waits_behind;
        if (due(*queued))
            timed_out_pending.push_back(_pending_requests.take(*queued));
        else if (_common_timeout > qb::duration::zero())
            break;
        queued = next;
    }

    // Visit requests in push order. Never keep a link across a reset or a callback. Either can change the lists,
    // start a new transport or run another sweep. A new push cannot be due at this sweep's fixed instant.
    bool       timed_out_in_flight = false;
    const auto sent_on             = _transports_started;
    while (_transports_started == sent_on) {
        auto const *in_flight = _active_requests.oldest();
        while (in_flight) {
            ++_step_reads.firing;
            if (due(*in_flight))
                break;
            in_flight = _common_timeout < qb::duration::zero() ? in_flight->due_after : nullptr;
        }
        if (!in_flight)
            break;
        timed_out_in_flight = true;
        // Given up on the wire, as the HTTP/3 client does at a request's timeout, before it is answered: RST_STREAM(CANCEL),
        // which tells the server that nobody waits and frees the stream against its limit; the request is answered
        // below, so the protocol tells nothing of the reset. Left open, the stream still counted on both sides of the
        // protocol: once as many requests had timed out as the server allows streams (50 for a qb server), every later
        // request on that connection was refused where it was sent, 503 (Huly QB-1246). With no memory for the reset, the
        // request is answered all the same (give_up_stream()).
        const auto sent_as = in_flight->sent_as;
        give_up_stream(in_flight->stream_id);
        // By the number it was sent under, which no other request of this client has: a stream's number is one connection's.
        if (const auto held = _active_requests.find(sent_as); held != _active_requests.end()) {
            fail_held(held, "Request timeout", qb::http::status::REQUEST_TIMEOUT, qb::http::client_errc::timeout);
        }
    }

    while (!timed_out_pending.empty()) {
        const auto context = timed_out_pending.take_first();
        LOG_HTTP_WARN_PA(_client_id, "Pending request timed out");
        _failed_requests++;

        give(*context,
             create_error_response(qb::http::status::REQUEST_TIMEOUT, "Request timeout while pending", qb::http::client_errc::timeout));
    }

    if (timed_out_in_flight) {
        // What waited for the streams those timeouts freed is sent now, as after a response: nothing else ran a pass,
        // and a request queued behind one that timed out waited for the next push, or timed out in its turn (Huly
        // QB-1246).
        process_pending_requests();
    }
    arm_request_timeout();
}

bool
Client::has_pending_or_active_work() const noexcept {
    return !_pending_requests.empty() || !_active_requests.empty();
}

void
Client::arm_request_timeout() {
    if (_destroying) {
        return; // nothing is armed for a client being destroyed: after its thread's loop a timer writes into it (Huly QB-1246)
    }
    const auto   now          = std::chrono::steady_clock::now();
    bool         has_deadline = false;
    qb::duration delay        = qb::duration::max();

    const auto update_delay = [&](std::chrono::steady_clock::time_point started_at, qb::duration timeout) {
        if (timeout <= qb::duration::zero()) {
            return;
        }
        const auto         elapsed   = std::chrono::duration_cast<qb::duration>(now - started_at);
        const qb::duration remaining = timeout - elapsed;
        delay                        = std::min(delay, std::max(qb::duration(std::chrono::microseconds(1)), remaining));
        has_deadline                 = true;
    };

    if (_is_connecting && !_handshake_completed) {
        update_delay(_connect_started_at, _attempt_timeout);
    }
    if (_reconnect_scheduled) {
        // A zero delay (the immediate first attempt) still goes through the timer: `update_delay`
        // floors the wait at 1 us, which is the next pass of the loop.
        update_delay(_reconnect_started_at, std::max(_reconnect_delay, qb::duration(std::chrono::microseconds(1))));
    }

    if (_common_timeout != qb::duration::zero()) {
        const bool                  mixed = _common_timeout < qb::duration::zero();
        std::optional<qb::duration> common;
        bool                        one_limit = true;
        const auto                  read      = [&](RequestContext const &ctx) {
            ++_step_reads.arming;
            update_delay(ctx.created_at, ctx.timeout);
            const auto limit = std::max(ctx.timeout, qb::duration::zero());
            one_limit        = one_limit && common.value_or(limit) == limit;
            common           = limit;
        };
        for (auto const *ctx = _active_requests.oldest(); ctx; ctx = mixed ? ctx->due_after : nullptr) {
            read(*ctx);
        }
        for (auto const *ctx = _pending_requests.first(); ctx; ctx = mixed ? ctx->waits_behind : nullptr) {
            read(*ctx);
        }
        if (mixed && common && one_limit) {
            // The last request of another limit has ended: every request was read, and one limit is common to all again. A client
            // never empty kept reading them all at each push (Huly QB-1372).
            _common_timeout = *common;
        }
    }

    if (!has_deadline) {
        this->setTimeout(qb::duration::zero());
        return;
    }

    this->setTimeout(delay);
}

bool
Client::connect_deadline_expired(std::chrono::steady_clock::time_point now) const noexcept {
    return _is_connecting && !_handshake_completed && _attempt_timeout > qb::duration::zero() && now - _connect_started_at >= _attempt_timeout;
}

void
Client::attempt_reconnection() {
    if (_is_connecting || _is_connected || _reconnect_scheduled) {
        return;
    }
    // The run is bounded: past `max_attempts` the pending work is failed with a message that
    // says why, and nothing is scheduled until the next connect() -- explicit, or the auto-connect
    // of a request pushed afterwards, which starts a fresh run (Huly QB-103).
    if (_reconnect_policy.max_attempts >= 0 && _reconnect_attempts >= _reconnect_policy.max_attempts) {
        LOG_HTTP_WARN_PA(_client_id, "Reconnection attempts exhausted (" << _reconnect_attempts << " of " << _reconnect_policy.max_attempts
                                                                         << "); giving up until the next connect()");
        // Not connected: no request is in flight, the in-flight value has no reader -- what this fails was never
        // written, `unavailable` (Huly QB-1284).
        fail_all_requests(reason_text("Reconnection attempts exhausted (", digits(_reconnect_attempts), ")"),
                          qb::http::client_errc::connection_closed);
        return;
    }

    // The same generator shape as qb::redis::connect_with_retry: the client is bound to one loop
    // thread, and a per-thread generator costs no client any state.
    static thread_local std::mt19937 rng{std::random_device{}()};

    const int          failed = _reconnect_attempts++;
    const qb::duration delay  = _reconnect_policy.next_delay(failed, &rng);
    LOG_HTTP_INFO_PA(_client_id, "Reconnection attempt " << _reconnect_attempts << " scheduled in "
                                                         << std::chrono::duration_cast<std::chrono::milliseconds>(delay).count() << " ms");
    // Even the immediate attempt fires from the timer, on the next pass: never from inside the
    // handler that observed the failure, so the transport that dropped is disposed first.
    _reconnect_scheduled  = true;
    _reconnect_started_at = std::chrono::steady_clock::now();
    _reconnect_delay      = delay;
    arm_request_timeout();
    if (failed > 0) {
        // A callback of the program, brought by the loop as the others are: what it throws is logged and goes no further, and
        // what it pushes is answered on the client's turn. The caller holds the client, whose last reference it may drop.
        call_now([&] {
            _on_retry.use([&](auto &on_retry) { qb::http::detail::contained("HTTP/2", [&] { on_retry(failed, delay); }, "retry hook"); });
        });
    }
}

bool
Client::reconnect_due(std::chrono::steady_clock::time_point now) const noexcept {
    return _reconnect_scheduled && now - _reconnect_started_at >= _reconnect_delay;
}

void
Client::fire_scheduled_reconnection() {
    _reconnect_scheduled = false;
    if (_is_connecting || _is_connected) {
        return;
    }
    if (!has_pending_or_active_work()) {
        // Every request that waited for this attempt has since been answered (a timeout, a
        // disconnect): nothing to reconnect for. The next push starts a fresh run.
        LOG_HTTP_INFO_PA(_client_id, "Reconnection attempt " << _reconnect_attempts << " skipped: nothing pending");
        return;
    }
    LOG_HTTP_INFO_PA(_client_id, "Reconnection attempt " << _reconnect_attempts << " starting");
    // Under the loop, no call of the program is there to throw to: an attempt there is no memory to start is one that failed.
    bool asked        = false;
    _reconnect_firing = true;
    try {
        connect(nullptr);
        asked = true;
    } catch (std::exception const &) {
        LOG_HTTP_WARN_PA(_client_id, NO_MEMORY_TO_CONNECT);
    }
    _reconnect_firing = false; // before a callback of the failure below, whose connect() is the program's own
    if (!asked) {
        handle_connection_failure(NO_MEMORY_TO_CONNECT, qb::http::client_errc::unavailable);
    }
}

qb::http::Response
Client::create_error_response(qb::http::status status, std::string_view message, std::error_code const &failure) noexcept {
    return qb::http::detail::made_by_the_client(status, message, failure);
}

// Event handlers for qb-io framework

void
Client::on(qb::io::async::event::handshake &&) {
    LOG_HTTP_DEBUG_PA(_client_id, "SSL handshake completed");

    // What this ends with, when not in HTTP/2: said below, once nothing of the attempt is under way.
    std::string refusal;
    try {
        const auto alpn_selected = this->transport().get_alpn_selected_protocol();
        LOG_HTTP_INFO_PA(_client_id, "ALPN negotiated: " << (alpn_selected.empty() ? "none" : alpn_selected));
        if (alpn_selected == "h2") {
            // Pass nullptr for the single request: this client's go through send_pending(). The protocol writes the
            // connection preface and its SETTINGS as it is made.
            _h2_protocol = this->template switch_protocol<H2Protocol>(*this, nullptr);
            // Null is read by nothing (Huly QB-1284): switch_protocol() returns it only for a protocol not ok() when made, and
            // this one's constructor refuses nothing (no single request is given).
            refusal = reason_text("Failed to initialize HTTP/2 protocol");
        } else {
            refusal = reason_text("ALPN did not negotiate HTTP/2 (h2). Got: '", alpn_selected, "'");
        }
    } catch (std::exception const &) {
        // The connection came up and there is no memory for its protocol: an attempt that failed, as any other. Thrown on,
        // it ended the transport, and the connect() that waits heard a connection lost (Huly QB-1284).
        _h2_protocol = nullptr;
        refusal      = reason_text("There was no memory to start HTTP/2 on the connection");
    }
    if (!_h2_protocol) {
        handle_connection_failure(refusal, qb::http::client_errc::unavailable);
        return;
    }
    LOG_HTTP_DEBUG_PA(_client_id, "HTTP/2 protocol switched successfully");
    // This client never hands trailers over with send_request_trailers(): a request that
    // announces trailer fields it does not set ends once its body is out, rather than
    // waiting for its request timeout (Huly QB-1061).
    _h2_protocol->set_explicit_request_trailers(false);
    handle_connection_success();
}

void
Client::on(qb::http::Response response, uint64_t app_request_id) {
    LOG_HTTP_DEBUG_PA(_client_id, "Received HTTP response (app_id: " << app_request_id << ")");
    complete_request(static_cast<uint32_t>(app_request_id), std::move(response));
}

void
Client::on(const qb::protocol::http2::Http2StreamErrorEvent &event) {
    LOG_HTTP_WARN_PA(_client_id, "HTTP/2 stream error on stream " << event.stream_id << ": " << event.message);
    // What waited for the stream that error freed is sent now, as after a response. The loop brings this: the server's
    // RST_STREAM, or a reset the protocol writes for what the server sent -- a body past the client's limit, a
    // content-length it contradicts, a malformed head. The client's own resets tell nothing here -- withdraw() and the
    // timer's pass retire their request themselves --, and a request the protocol resets while it is sent is not in
    // flight yet.
    // There was no pass: a request queued behind waited for the next push or response, and under a stream limit of 1,
    // once every request in flight ended so, it heard its own 408 at its deadline without having been sent (Huly QB-1246).
    // Who ended the stream says what the request fails with (Huly QB-1284): the client's own reset -- a body past its
    // limit, a response it refused, a request it gave up --, or the server's: REFUSED_STREAM says it processed none of
    // the request (RFC 9113 §8.7) -- believed only where nothing of a response arrived on the stream: after a response
    // head, interim or final, the server contradicts itself, and the request fails `stream_reset` as for any other
    // code, which says it may have been processed --, any other code that it may have. The client's own CANCEL is told
    // here by none of its resets today (withdraw() and the timer's pass reset without telling the handler): that arm
    // reads nothing yet.
    namespace h2 = qb::protocol::http2;
    // The client's reset of its own REQUEST -- a trailer section it could not send: past the server's limit in force when
    // it left, or unencodable -- is `refused`, the text naming the trailers: the server sent nothing wrong. It read
    // `protocol`, "the response refused by the client" (Huly QB-1284).
    const auto failure = event.sent ? event.body_limit                            ? make_error_code(qb::http::client_errc::body_limit)
                                      : event.own_request                         ? make_error_code(qb::http::client_errc::refused)
                                      : event.error_code == h2::ErrorCode::CANCEL ? make_error_code(qb::http::client_errc::cancelled)
                                                                                  : make_error_code(qb::http::client_errc::protocol)
                         : event.error_code == h2::ErrorCode::REFUSED_STREAM && !event.response_begun
                             ? make_error_code(qb::http::client_errc::not_processed)
                             : make_error_code(qb::http::client_errc::stream_reset);
    if (fail_request(event.stream_id,
                     reason_text("Stream error: ", event.message, " (", name_of(event.error_code), " (0x", value_of(event.error_code), "))"),
                     qb::http::status::BAD_GATEWAY, failure)
        && !_received_graceful_goaway) {
        process_pending_requests();
    }
}

void
Client::on(const qb::protocol::http2::Http2GoAwayEvent &event) {
    // The protocol dispatches the GOAWAY it sends as well as the server's, and says which (`sent`,
    // ClientHttp2Protocol::write_goaway_and_close()): a request the client's own GOAWAY fails names its reason once. It was
    // taken for the server's -- « Server sent GOAWAY: GOAWAY sent by client: ... » -- then told by a prefix of the debug
    // data, which a server's debug data could carry too (Huly QB-1270).
    const std::string error_msg = event.sent ? reason_text("GOAWAY sent by client: ", event.debug_data)
                                  : event.error_code == qb::protocol::http2::ErrorCode::NO_ERROR
                                      ? reason_text("Server sent GOAWAY: ", event.debug_data)
                                      : reason_text("Server sent GOAWAY: ", event.debug_data, " (", name_of(event.error_code), " (0x",
                                                    value_of(event.error_code), "))"); // the server's error, named for what it ends (QB-1284)
    // A server's NO_ERROR GOAWAY once this connection drains -- one it lowers each time -- is logged by the protocol at each
    // power of two of their count, not here each time (Huly QB-1270).
    if (event.sent || event.error_code != qb::protocol::http2::ErrorCode::NO_ERROR || !_received_graceful_goaway) {
        LOG_HTTP_WARN_PA(_client_id, error_msg);
    }
    if (event.error_code == qb::protocol::http2::ErrorCode::NO_ERROR) {
        _received_graceful_goaway = true;
        fail_active_requests_after_goaway(event.last_stream_id, error_msg, event.responses_begun);
        finish_graceful_goaway_if_drained(); // reached whatever a callback of a request this GOAWAY fails throws: give()
        return;
    }
    // A GOAWAY carrying an error. The server's: what it did not process -- above its last stream identifier -- fails
    // `not_processed` first; what it may have processed ends with the connection, `connection_closed`, the GOAWAY's
    // error named in the text. The client's own, for an error of the server's it found: `protocol` (Huly QB-1284).
    if (!event.sent) {
        fail_active_requests_after_goaway(event.last_stream_id, error_msg, event.responses_begun);
    }

    // A connection this client ends for a flood -- its own GOAWAY(ENHANCE_YOUR_CALM): the queued-reply count, the frames
    // that make no progress -- is closed at once: qb-io would otherwise hand the descriptor to the loop, which reads the
    // server it has just refused to read for linger(), up to its byte budget. A linger of zero is qb-io's "close at once";
    // it is read by the dispose() this close leads to, after on(event::disconnected), so on(event::dispose) puts the
    // client's own setting back (Huly QB-1270).
    if (event.sent && event.error_code == qb::protocol::http2::ErrorCode::ENHANCE_YOUR_CALM && !_linger_before_flood) {
        _linger_before_flood = this->linger();
        this->set_linger(qb::duration::zero());
    }
    close_connection(error_msg, from::the_loop,
                     event.sent ? make_error_code(qb::http::client_errc::protocol) : make_error_code(qb::http::client_errc::connection_closed));
}

void
Client::on(const qb::protocol::http2::Http2StreamLimitEvent &event) {
    // A limit raised -- from 0 included -- sends what waited past it; one lowered under the streams open resets none and
    // opens nothing until they fall under it: the pass's own bound (RFC 9113 §5.1.2, Huly QB-1284).
    LOG_HTTP_DEBUG_PA(_client_id, "Server stream limit now " << event.max_concurrent_streams);
    if (!_pending_requests.empty() && !_received_graceful_goaway) {
        process_pending_requests();
    }
}

void
Client::on(const qb::protocol::http2::Http2StreamLeftEvent &) {
    // A stream whose response was delivered and that ended later -- the server's RST_STREAM(NO_ERROR) after an early
    // answer (RFC 9113 §8.1), an upload finishing, a trailer block leaving, the client's own reset -- freed its slot with
    // nothing told: what waited for it sat to its deadline (Huly QB-1284).
    if (!_pending_requests.empty() && !_received_graceful_goaway) {
        process_pending_requests();
    }
}

void
Client::on(const qb::protocol::http2::Http2PushPromiseEvent &event) {
    LOG_HTTP_INFO_PA(_client_id, "Received PUSH_PROMISE for stream " << event.promised_stream_id);

    // Auto-reject server push by default
    if (_h2_protocol) {
        _h2_protocol->application_reject_push(event.promised_stream_id);
    }
}

/// No protocol of this module raises Http2ConnectionErrorEvent (`git grep`: its struct and two handlers alone): kept for
/// the protocol's contract, its `protocol` has no reader today (Huly QB-1284).
void
Client::on(const qb::protocol::http2::Http2ConnectionErrorEvent &event) {
    LOG_HTTP_ERROR_PA(_client_id, "HTTP/2 connection error: " << event.message);

    // One failure pass, now, with this message; the `disconnected` the close raises keeps what the
    // callbacks re-queued and decides on the reconnection -- after this transport is disposed,
    // never from inside the protocol handler that raised the error. The client refused what the server sent: `protocol`.
    close_connection(reason_text("Connection error: ", event.message), from::the_loop, qb::http::client_errc::protocol);
}

void
Client::on(qb::io::async::event::timeout const &) {
    // A callback this pass calls -- a request's timeout, a connect() that timed out -- may drop the last reference: the
    // client lives to the end of the pass. The loop's timer holds nothing for it (Huly QB-1246).
    auto       owner = weak_from_this().lock();
    const auto now   = std::chrono::steady_clock::now();

    check_request_timeouts();

    if (connect_deadline_expired(now)) {
        LOG_HTTP_WARN_PA(_client_id, "Connection timeout");
        handle_connection_failure("Connection timeout", qb::http::client_errc::unavailable);
        return;
    }

    if (reconnect_due(now)) {
        fire_scheduled_reconnection();
        return; // start_connection() re-armed the timer, or nothing is scheduled any more
    }

    arm_request_timeout();
}

void
Client::on(qb::io::async::event::disconnected const &event) {
    LOG_HTTP_INFO_PA(_client_id,
                     "Disconnected (reason: " << event.reason << ")"
                                              << (event.error_code
                                                      ? reason_text(": ", qb::http::detail::logged_error_text(event.error_code, event.message))
                                                      : std::string()));
    _graceful_close_pending = false; // the transport is closing: the GOAWAY limit has nothing left to bound
    // The transport that ends is the last one started: the next starts only once this handler has run (_connect_after_close).
    _transport_ended = _transports_started;
    const closing_scope closing{_closing_callbacks}; // dispose() ends this io once this handler returns (Huly QB-1246)

    // A frame there was no memory to read, a header block there was none to write: the protocol ended the connection for it.
    const bool        refused_memory = _h2_protocol && _h2_protocol->refused_memory();
    const std::string lost =
        event.reason != 0 ? reason_text("Connection lost (reason: ", digits(event.reason), ")") : reason_text("Connection lost");
    const std::string error_msg = refused_memory ? reason_text(lost, ": there was no memory to read or write on it")
                                  : event.error_code // a reset, a refused write, the loop's kill, a TLS failure: with qb-io's message
                                      ? reason_text(lost, ": ", qb::http::detail::logged_error_text(event.error_code, event.message))
                                      : lost;

    // What rode the transport fails with the error qb-io told for its end, `connection_closed` with none (Huly QB-1284).
    const std::error_code in_flight = refused_memory     ? no_memory()
                                      : event.error_code ? event.error_code
                                                         : make_error_code(qb::http::client_errc::connection_closed);
    const bool            stale     = _connector_pending && _transport_closing;
    _transport_closing              = false;
    if (stale) {
        // The transport that dropped is the PREVIOUS one: a newer attempt is already in flight
        // (a connect() made from a callback while the old transport was closing) and the pending
        // work is waiting for it. Only what rode the old transport is dead.
        LOG_HTTP_DEBUG_PA(_client_id, "Disconnect of a superseded transport; a connection attempt is in flight");
        _transport_started                   = false;
        _preserve_pending_on_next_disconnect = false;
        if (!_active_requests.empty()) {
            fail_all_requests(error_msg, in_flight);
        }
        return;
    }

    // (the connecting state of a connect() waiting for this close is not this transport's)
    const bool waiting        = _is_connecting && !_connect_after_close && !_connection_callbacks.empty();
    _is_connected             = false;
    _is_connecting            = false;
    _handshake_completed      = false;
    _received_graceful_goaway = false;
    _transport_started        = false;
    _h2_protocol              = nullptr;
    {
        // This handler runs under the io's dispose(), which stops the watcher as soon as it returns: no transport starts
        // before that. A connect() one of the callbacks below asks therefore waits for the end of this scope, as one
        // asked while the transport closes does. It started its connector at once: a callback that then ran the loop
        // saw the attempt complete and the next transport start under the teardown of this one, which stopped it on
        // the way out -- a connection that came up and never read again (Huly QB-1246).
        const teardown_scope tearing_down{_transport_closing};
        if (waiting) {
            // Heard with the state settled, as close_connection() does: a connect() a callback asks is an attempt of
            // its own. It joined the one that had just ended, and nothing started for it (Huly QB-1246).
            tell_connects(_connection_callbacks.take_all(), false, error_msg, from::the_loop);
        }

        if (_preserve_pending_on_next_disconnect) {
            _preserve_pending_on_next_disconnect = false;
            if (!_active_requests.empty()) {
                run_failure_pass(error_msg, in_flight);
            }
        } else {
            run_failure_pass(error_msg, in_flight);
        }
    }

    // What follows the end of this transport is decided whatever a callback above threw: the loop brings them, and what
    // one throws is contained where it is called. It left this handler before the connect() held back was started and
    // before the reconnection was asked, so a request a failure callback had pushed back waited for a connection that
    // nothing would open (Huly QB-1246).
    if (_connect_after_close) {
        // A connect() (explicit, or a push's own) was asked while this transport was closing, or by a callback
        // above: it starts now that the close has run, on a clean io state, with the run untouched.
        _connect_after_close    = false;
        _intentional_disconnect = false;
        _is_connecting          = true;
        try {
            start_connection();
        } catch (std::exception const &) {
            handle_connection_failure(NO_MEMORY_TO_CONNECT, qb::http::client_errc::unavailable); // as a scheduled attempt's
        }
        return;
    }
    if (_intentional_disconnect) {
        // The user asked out: no run. What a callback pushed back is waiting for the next
        // connect() -- explicit, or a push's own -- exactly as on the HTTP/1.1 client.
        _intentional_disconnect = false;
        return;
    }
    if (_auto_reconnect && has_pending_or_active_work()) {
        attempt_reconnection();
    }
}

void
Client::on(qb::io::async::event::dispose const &) {
    // Raised right after `disconnected`, by the same dispose(): everything it used to redo here
    // (a second failure pass over the work the disconnected callbacks had just re-queued, a state
    // reset that clobbered a reconnection already started) is that handler's, once.
    LOG_HTTP_DEBUG_PA(_client_id, "Client disposal event");
    // The transport is not touched here: dispose() has already ended it (Huly QB-1060, QB-1270) -- closed
    // when the server ended the connection; when this client did, its descriptor given to the loop, which
    // shuts the sending side down -- the server reads everything queued, the GOAWAY last, then EOF (Huly
    // QB-1021, QB-1059) -- reads and drops what the server still sends, and closes after it, within
    // linger(). Closing it here reset a server whose bytes this client had left unread; keeping it
    // half-closed, as 3.3 did, left a server that kept writing blocked until the next connect().
    if (_linger_before_flood) {
        // The connection ended for a flood was closed at once: the client's own linger is back -- unless the application
        // set a non-zero one since (from the callback of a request that close failed); a zero reads as this close's own.
        if (this->linger() == qb::duration::zero())
            this->set_linger(*_linger_before_flood);
        _linger_before_flood.reset();
    }
}

// Factory functions

std::shared_ptr<Client>
make_client(const std::string &base_uri) {
    return std::make_shared<Client>(base_uri);
}

std::shared_ptr<Client>
make_client(const qb::io::uri &uri) {
    return std::make_shared<Client>(uri);
}

// ---------------------------------------------------------------------------
// Coroutine overloads
//
// Each overload wraps the callback-based counterpart inside an
// `async::awaiter<T>`. They don't re-implement any protocol logic &mdash;
// they just bridge the existing callback machinery to a coroutine-friendly
// return value, exactly like `qbm/redis::redis_awaiter` and
// `qbm/pgsql::pg_reply_awaiter` do.
// ---------------------------------------------------------------------------

qb::http::async::awaiter<ConnectResult>
Client::connect() {
    auto weak_self = weak_from_this();
    return qb::http::async::make_awaiter<ConnectResult>([weak_self](std::function<void(ConnectResult &&)> complete) mutable {
        auto self = weak_self.lock();
        if (!self) {
            complete(ConnectResult{false, "HTTP/2 client no longer available"});
            return;
        }
        if (self->_closing_callbacks > 0) {
            // Awaited from a callback of a close or of a failure, it answers at once: the io is ended after the callback
            // returns, and a connector's failure known at once comes through the loop's deferred queue, which runs no nested
            // drain. A coroutine blocked there -- run_sync() pumps the loop until it completes -- waited for that end or that
            // failure, for the connect timeout or for ever, or got an attempt that connected in the pump and that the close,
            // resumed, ended (Huly QB-1246).
            // An answer the client gives by itself, as a refusal: kept for the client's turn, a callback being on the stack,
            // behind whatever is owed. The loop run_sync() runs hears it.
            self->answer_by_itself([complete]() mutable { complete(ConnectResult{false, reason_text("HTTP/2 connection is closing")}); });
            return;
        }
        // The callback answers every outcome. The one refusal, which never calls it -- by a client being destroyed --,
        // cannot come from here: such a client is not locked above.
        static_cast<void>(self->connect(
            [complete = std::move(complete)](bool ok, const std::string &err) mutable { complete(ConnectResult{ok, reason_text(err)}); }));
    });
}

qb::http::async::awaiter<qb::http::Response>
Client::push_request(qb::http::Request request) {
    auto weak_self = weak_from_this();
    return qb::http::async::make_awaiter<qb::http::Response>(
        [weak_self, req = std::move(request)](std::function<void(qb::http::Response &&)> complete) mutable {
            auto self = weak_self.lock();
            if (!self) {
                complete(create_error_response(qb::http::status::SERVICE_UNAVAILABLE, "HTTP/2 client no longer available",
                                               qb::http::client_errc::unavailable));
                return;
            }
            if (self->_closing_callbacks > 0) {
                // Awaited from a callback of a close or of a failure, it is answered at once, as the coroutine connect() is
                // there: the callback form queues the request behind an attempt that starts only once that callback has
                // returned, and a coroutine blocked on it -- run_sync() -- waited for the request's timeout, or for ever
                // with none. An answer the client gives by itself, as a refusal: kept for the client's turn (Huly QB-1246).
                ++self->_total_requests;
                ++self->_failed_requests;
                self->answer_by_itself([complete, response = self->create_error_response(
                                                      qb::http::status::SERVICE_UNAVAILABLE, "HTTP/2 connection is closing",
                                                      qb::http::client_errc::unavailable)]() mutable { complete(std::move(response)); });
                return;
            }
            self->push_request(std::move(req),
                               [complete = std::move(complete)](qb::http::Response response) mutable { complete(std::move(response)); });
        });
}

qb::http::async::awaiter<std::vector<qb::http::Response>>
Client::push_requests(std::vector<qb::http::Request> requests) {
    auto weak_self = weak_from_this();
    return qb::http::async::make_awaiter<std::vector<qb::http::Response>>(
        [weak_self, reqs = std::move(requests)](std::function<void(std::vector<qb::http::Response> &&)> complete) mutable {
            auto self = weak_self.lock();
            if (!self) {
                complete(qb::http::detail::answer_each(reqs.size(), [] {
                    return create_error_response(qb::http::status::SERVICE_UNAVAILABLE, "HTTP/2 client no longer available",
                                                 qb::http::client_errc::unavailable);
                }));
                return;
            }
            if (self->_closing_callbacks > 0 && !reqs.empty()) { // as the single request, above
                self->_total_requests += reqs.size();
                self->_failed_requests += reqs.size();
                auto closing = qb::http::detail::answer_each(reqs.size(), [] {
                    return create_error_response(qb::http::status::SERVICE_UNAVAILABLE, "HTTP/2 connection is closing",
                                                 qb::http::client_errc::unavailable);
                });
                self->answer_by_itself([complete, closing = std::move(closing)]() mutable { complete(std::move(closing)); });
                return;
            }
            self->push_requests(std::move(reqs), [complete = std::move(complete)](std::vector<qb::http::Response> responses) mutable {
                complete(std::move(responses));
            });
        });
}

void
Client::in_flight_requests::hold(uint32_t const key, std::unique_ptr<RequestContext> &&context) {
    auto &held = _by_key[key]; // as the registry always took one in: a request already under that key is replaced
    if (held) {
        forget(*held);
    }
    try {
        auto &there = _on_stream[context->stream_id];
        there.key   = key;
        ++there.held;
    } catch (...) {
        _by_key.erase(key); // nothing is held under that key, and both indexes say so
        throw;
    }
    // Placed by its instant, from the newest end: after every request pushed no later. The queue is sent from its front,
    // so none is read -- unless a callback under a send sent a later-pushed request first.
    RequestContext *before = _newest;
    while (before && before->created_at > context->created_at) {
        before = before->due_before;
    }
    RequestContext *const after            = before ? before->due_after : _oldest;
    context->sent_as                       = key;
    context->due_before                    = before;
    context->due_after                     = after;
    (before ? before->due_after : _oldest) = context.get();
    (after ? after->due_before : _newest)  = context.get();
    held                                   = std::move(context);
}

std::unique_ptr<RequestContext>
Client::in_flight_requests::release(iterator const it) noexcept {
    auto context = std::move(it->second);
    if (context) {
        forget(*context);
    }
    _by_key.erase(it); // its result unread: made an iterator, it reads the slots up to the next entry
    return context;
}

Client::in_flight_requests::map_type
Client::in_flight_requests::release_all() noexcept {
    // The order is walked, not the map: what is read here is the requests in flight, whatever the map grew to.
    for (auto *context = _oldest; context;) {
        auto *const after   = std::exchange(context->due_after, nullptr);
        context->due_before = nullptr;
        _on_stream.erase(context->stream_id);
        context = after;
    }
    _oldest = _newest = nullptr;
    map_type all;
    all.swap(_by_key);
    return all;
}

Client::in_flight_requests::iterator
Client::in_flight_requests::on_stream(uint32_t const stream_id, std::uint64_t &reads) {
    const auto there = _on_stream.find(stream_id);
    if (there == _on_stream.end()) {
        ++reads;
        return _by_key.end();
    }
    if (there->second.held == 1) {
        ++reads;
        if (const auto it = _by_key.find(there->second.key); it != _by_key.end() && it->second && it->second->stream_id == stream_id) {
            return it;
        }
    }
    // Two requests on streams of that number, or one left of two whose key the index does not name: found as a request
    // on a stream always was, and named for the next time when it is the one left.
    reads += _by_key.bucket_count();
    auto it = _by_key.find(stream_id);
    if (it == _by_key.end() || !it->second || it->second->stream_id != stream_id) {
        it = std::find_if(_by_key.begin(), _by_key.end(),
                          [stream_id](const auto &entry) { return entry.second && entry.second->stream_id == stream_id; });
    }
    if (it != _by_key.end() && there->second.held == 1) {
        there->second.key = it->first;
    }
    return it;
}

void
Client::in_flight_requests::forget(RequestContext &context) noexcept {
    (context.due_before ? context.due_before->due_after : _oldest) = context.due_after;
    (context.due_after ? context.due_after->due_before : _newest)  = context.due_before;
    context.due_before = context.due_after = nullptr;
    if (const auto there = _on_stream.find(context.stream_id); there != _on_stream.end() && --there->second.held == 0) {
        _on_stream.erase(there);
    }
}

} // namespace qb::http2
