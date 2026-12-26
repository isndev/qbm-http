/**
 * @file qbm/http/3/client.cpp
 * @brief HTTP/3 client implementation.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include "client.h"

#include <algorithm>
#include <charconv> // std::to_chars: an HTTP/3 error code in hexadecimal
#include <iterator> // std::size
#include <exception>
#include <type_traits>
#include <utility>

#include <nghttp3/nghttp3.h>

#include <qb/io/tcp/socket.h> // resolve_endpoints(), connect_attempt_budget(): the rules of the TCP connector

#include "../detail/client_callback.h"
#include "../origin.h"

namespace qb::http3 {

using qb::http::detail::call_and_end; // a callback heard once, ended inside its call (Huly QB-1284)
using qb::http::detail::notify;       // a user callback's call: contained while the client is being destroyed (Huly QB-1246)
using qb::http::detail::reason_text;  // a text for people: what there is no memory for is left out

// The engine opens this client's own endpoint call_scope around its connection's drain: never the no-op of an owner that is no
// endpoint (Huly QB-1283).
static_assert(std::is_same_v<qb::protocol::http3::detail::owner_call_scope<Client>::type, qb::io::async::quic::endpoint::call_scope>,
              "the HTTP/3 client's connection drains under its endpoint's call_scope");

namespace {

/// Counts a failure while it runs the callbacks of what it ends, however it is left: what such a callback awaits of
/// connect() is answered at once (Huly QB-1246).
struct FailureScope {
    int &depth;
    explicit FailureScope(int &value) noexcept
        : depth(value) {
        ++depth;
    }
    FailureScope(FailureScope const &)            = delete;
    FailureScope &operator=(FailureScope const &) = delete;
    ~FailureScope() noexcept {
        --depth;
    }
};

/// In place of an answer kept for the client's turn that is taken back: its turn comes, and nothing is heard.
void
unheard() noexcept {}

/// What a request fails with when there was no memory to go on with it once it was sent: it may have been processed.
[[nodiscard]] std::error_code
no_memory() noexcept {
    return std::make_error_code(std::errc::not_enough_memory);
}

/// Why a connection ends, for `_deferred_close`, where no text at all means a disconnect() of the program's: cut short
/// with no memory, it still says something -- a text every standard library holds in the string itself.
template <typename... Parts>
[[nodiscard]] std::string
close_reason(Parts const &...parts) noexcept {
    auto text = reason_text(parts...);
    if (text.empty()) {
        text = "closed";
    }
    return text;
}

/// An HTTP/3 error code for people: its RFC 9114 §8.1 name and its value -- what a server's reset said, named in the text
/// of the request it fails (Huly QB-1284).
[[nodiscard]] std::string
h3_error_code_text(std::uint64_t const code) noexcept {
    static constexpr const char *names[] = {
        "H3_NO_ERROR",
        "H3_GENERAL_PROTOCOL_ERROR",
        "H3_INTERNAL_ERROR",
        "H3_STREAM_CREATION_ERROR",
        "H3_CLOSED_CRITICAL_STREAM",
        "H3_FRAME_UNEXPECTED",
        "H3_FRAME_ERROR",
        "H3_EXCESSIVE_LOAD",
        "H3_ID_ERROR",
        "H3_SETTINGS_ERROR",
        "H3_MISSING_SETTINGS",
        "H3_REQUEST_REJECTED",
        "H3_REQUEST_CANCELLED",
        "H3_REQUEST_INCOMPLETE",
        "H3_MESSAGE_ERROR",
        "H3_CONNECT_ERROR",
        "H3_VERSION_FALLBACK"
    };
    return reason_text(code >= 0x100 && code - 0x100 < std::size(names) ? names[code - 0x100] : "unknown", " (0x",
                       qb::http::detail::digits(code, 16), ")");
}
} // namespace

Client::Client(std::string const &base_uri)
    : _client_id(qb::generate_random_uuid()) {
    initialize_from_uri(qb::io::uri(base_uri));
}

Client::Client(qb::io::uri const &uri)
    : _client_id(qb::generate_random_uuid()) {
    initialize_from_uri(uri);
}

Client::~Client() {
    // The destruction contract of the three HTTP clients (Huly QB-1246): every request in flight or queued hears once, every
    // connect() still waiting hears `false` once, and from `_destroying` on nothing is accepted, armed or connected -- a request
    // pushed from one of those callbacks is answered inside its push, a connect() refused by its return value alone. A client
    // with static storage is destroyed after its thread's event loop, where a timer or a connection asked stops the process.
    _destroying = true;
    // What is still owed its turn is heard here, once, in order and before this end: each entry at the same level, so a
    // push its callback makes is answered inside that push, as from any callback the destructor runs.
    while (!_owed.empty()) {
        auto answer = std::move(_owed.front().answer);
        _owed.pop_front();
        ++_owed_heard;
        qb::http::detail::contained("HTTP/3", [&] { call_now([&] { call_and_end(answer); }); });
    }
    try {
        (void) fail_all_requests("HTTP/3 client destroyed",
                                 qb::http::client_errc::connection_closed); // what a callback throws is logged where it is thrown: notify()
    } catch (...) {
        // An allocation the pass makes for itself failed: nothing leaves a destructor. The close below still runs, and its
        // own pass answers what this one left.
    }
    // No close is half done here: its mark is set only with a read or a submission of this client on the stack --
    // disconnect() and a lost connection defer to them --, the outermost of them completes or clears it on every way
    // out, an exception included, and each holds this client until then. disconnect() below is the full close.
    qb::http::detail::contained("HTTP/3", [&] { disconnect(); }, "destructor's close"); // every connect() still waiting hears it
    let_go_of_unanswered_requests(); // what no pass could answer: out of the tables, the client still whole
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
        qb::http::detail::contained("HTTP/3", [&] { call_now([&] { kept ? (*kept)() : answer(); }); });
        return;
    }
    if (!ask_turn()) {
        _owed.pop_back(); // no turn could be asked either, and nothing else is due to ask one: heard now, as above
        qb::http::detail::contained("HTTP/3", [&] { call_now([&] { (*kept)(); }); });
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
        qb::http::detail::contained("HTTP/3", [&] { call_now([&] { call_and_end(answer); }); });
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
        throw; // an answer the client gives by itself, inside a call of the program: what its callback throws reaches that call
    }
    // The loop or disconnect() delivered this callback. It is logged and goes no further, as qb-io's loop does at its own boundaries, and what
    // the call was part of goes on. Under a response it went on into the engine's callback, which reports a failure:
    // the connection ended, and the requests behind failed with it (Huly QB-1246).
    qb::http::detail::escaped("HTTP/3");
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
            notify(_destroying, "HTTP/3", [&] { tell_connect(one->callable, ok, told, who); });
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
    ctx.timer.reset(); // first: an answered request leaves nothing armed (Huly QB-1246)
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
            ctx.request_id);
    });
}

void
Client::batch_member_answered(std::uint64_t batch_id, std::size_t index, qb::http::Response &&response, from who) {
    auto it = _active_batches.find(batch_id);
    if (it == _active_batches.end()) {
        return;
    }
    auto &batch            = *it->second;
    batch.responses[index] = std::move(response);
    batch.completed[index] = true;
    if (++batch.completed_count == batch.responses.size()) {
        // The entry is retired before the program hears: its callback, called or ended, can push another batch or disconnect.
        const auto finished = std::move(it->second);
        _active_batches.erase(it);
        tell_batch(*finished, who, batch_id);
    }
}

void
Client::initialize_from_uri(qb::io::uri const &uri) {
    if (!qb::http::origin::scheme_eq(uri.scheme(), "https")) {
        throw std::invalid_argument("HTTP/3 client only supports https scheme");
    }
    _base_uri = uri;
    _host     = std::string(uri.host());
}

void
Client::set_verify_peer(bool value) noexcept {
    _verify_peer = value;
}

bool
Client::connect(ConnectionCallback callback) {
    return connect_from(callback, std::chrono::steady_clock::time_point{});
}

bool
Client::connect_from(ConnectionCallback &callback, std::chrono::steady_clock::time_point asked) {
    if (_destroying) {
        // Refused, by the return value alone: the callback of a connect() a client being destroyed refuses is never called (QB-1246)
        _destroy_answers.refuse(callback);
        return false;
    }
    pay_owed_end();
    const auto owner = weak_from_this().lock();
    if (const auto answered = connect_answered(callback)) {
        return *answered;
    }
    // The callback comes to its place first, and the state is read again after: a standard library may end a copy of its closure
    // inside that move, the program's code, which may connect this client or give up the attempt under way (Huly QB-1284).
    auto place = callback ? _connection_callbacks.vacant() : nullptr;
    if (place) {
        keep(place->callable, callback);
        if (const auto answered = connect_answered(place->callable)) {
            return *answered;
        }
    }
    if (old_connection_closes()) {
        // The old connection is still on nghttp3's stack, or its explicit close is notifying: a new handshake waits for that
        // teardown. The connect is queued and started once it has completed (start_deferred_connect()), so its callback hears the
        // attempt's own outcome -- it used to hear `false` here, inside the call, and a callback that dialled again on `false`
        // recursed without end (Huly QB-1246; the HTTP/2 client's `_connect_after_close` does the same). Two places complete
        // such a teardown: disconnect(), for an explicit close, and dispatch(stream_data) once its read has returned, for a
        // connection lost during that read. A close deferred by a submission alone queues nothing: no read is on the stack.
        if (place) {
            _deferred_connects.push_back(std::move(place));
        }
        if (!_connect_after_close) {
            // One timeout from here, the moment connect() is asked: the wait for that teardown, then the attempt. The
            // attempt was stamped where it started, and had the whole timeout once more (Huly QB-1246).
            _connect_asked_at = std::chrono::steady_clock::now();
        }
        _connect_after_close = true;
        return true;
    }
    if (_is_connecting) {
        if (place) {
            _connection_callbacks.push_back(std::move(place));
        }
        return true;
    }
    // The host is resolved here, as the TCP connector of the two other clients resolves it (a blocking lookup, every address
    // of the family the URI names, in the resolver's order): the QUIC endpoint dials an address, as every QUIC stack's core
    // does, and until 3.4 this client handed it the name -- a host name never connected (Huly QB-1246). One connect timeout
    // covers the lookup and every address, stamped before the lookup -- or where the connect() this attempt was held
    // back for was asked (start_deferred_connect()).
    const auto                    began = asked == std::chrono::steady_clock::time_point{} ? std::chrono::steady_clock::now() : asked;
    std::vector<qb::io::endpoint> candidates;
    std::error_code               resolution; // the resolver's answer for a name that resolved to no address (Huly QB-1284)
    try {
        candidates = qb::io::tcp::resolve_endpoints(_base_uri.af(), _host, _base_uri.u_port(), resolution);
    } catch (...) {
        // the lookup could not allocate its answer: no address
    }
    return dial(std::move(candidates), std::move(place), began, resolution);
}

std::optional<bool>
Client::connect_answered(ConnectionCallback &callback) {
    if (_end_owed) {
        // The end of a replaced connection could not be scheduled twice: nothing starts, and the callback is told so (Huly QB-1284).
        tell_connect(callback, false, "HTTP/3 connection ended: its QUIC backend was replaced", from::the_client);
        return false;
    }
    if (_is_connected && !old_connection_closes()) {
        tell_connect(callback, true, {}, from::the_client); // an answer the client gives by itself: now, or on its turn
        return true;
    }
    return std::nullopt;
}

bool
Client::old_connection_closes() const noexcept {
    return (_deferred_close && (_read_depth > 0 || _deferred_close->empty())) || _ended_by_replacement;
}

std::error_code
Client::ended_in_flight() const noexcept {
    return _closed_for ? _closed_for : make_error_code(qb::http::client_errc::connection_closed);
}

bool
Client::dial(std::vector<qb::io::endpoint> candidates, std::unique_ptr<connect_place> place, std::chrono::steady_clock::time_point began,
             std::error_code const &resolution) {
    auto              owner = weak_from_this().lock();
    const auto *const waits = place ? _connection_callbacks.push_back(std::move(place)) : nullptr;
    const auto        epoch = ++_connect_epoch;
    _is_connecting          = true;
    _h3_ready               = false;
    _closed_for             = {}; // a new connection: what this one ends is judged anew (QB-1284)
    _remote_shutdown        = false;
    _connect_deadline       = _connect_timeout > qb::duration::zero() ? began + _connect_timeout : std::chrono::steady_clock::time_point{};
    _connect_next           = 0;
    _refused_at_start       = 0;
    _connect_candidates     = std::move(candidates);
    // What throws from here on leaves nothing that connects: the next call dials, and this one's callback ends unheard (Huly
    // QB-1284).
    struct attempt_scope {
        Client         &client;
        decltype(waits) own;
        bool            under_way = false;
        ~attempt_scope() {
            if (!under_way) [[unlikely]] {
                client._is_connecting = false;
                client.close_failed_transport("HTTP/3 attempt could not start");
                client.call_now([&] { static_cast<void>(client._connection_callbacks.take(own)); });
            }
        }
    } attempt{*this, waits};
    const char *failure = nullptr;
    std::string resolver_said; // the resolver's own sentence, when it gave one: the failure names it (Huly QB-1284)
    if (_connect_candidates.empty()) {
        failure = "Unable to start QUIC connection";
        if (resolution) {
            resolver_said = std::string(failure) + ": " + resolution.message();
        }
        LOG_HTTP_WARN_PA(_client_id, "HTTP/3 connection to " << _host << " cannot start: the host resolves to no address"
                                                             << (resolution ? " (" + resolution.message() + ")" : std::string()));
    } else if (_connect_timeout > qb::duration::zero() && std::chrono::steady_clock::now() >= _connect_deadline) {
        failure = "HTTP/3 connection timeout"; // the lookup outlasted it: nothing is dialled
    } else if (!start_attempt()) {
        failure = "Unable to start QUIC connection";
        LOG_HTTP_WARN_PA(_client_id, "HTTP/3 connection to " << _host << " cannot start: " << why_nothing_started());
    }
    if (failure == nullptr) {
        arm_connect_timeout();
        attempt.under_way = true;
        return true;
    }
    const std::string said = resolver_said.empty() ? std::string(failure) : resolver_said;
    if (!owner) {
        // No shared owner to hear for on a later turn (a plain object, not make_client()'s): its callback hears the
        // failure inside the call, once, with what was already waiting, as in 3.3.0 (Huly QB-1284).
        attempt.under_way = true;
        close_failed_transport(said);
        handle_connection_failure(said, qb::http::client_errc::unavailable); // nothing was in flight: no connection came up
        return false;
    }
    // An attempt that cannot start is a connection that failed, heard as one: through the callback, on a later turn of the
    // loop, as on the HTTP/1.1 and HTTP/2 clients, whose connector delivers it so. It answered this call by its return value
    // alone, and ran the failure of what was waiting from inside the call -- where a request whose callback pushes it back
    // dialled again, without end (Huly QB-1246).
    qb::io::async::defer([weak_self = weak_from_this(), epoch, error = said] {
        auto self = weak_self.lock();
        if (!self || self->_connect_epoch != epoch || !self->_is_connecting) {
            return; // a disconnect(), or a connection, since
        }
        // No caller is left to hear what a callback of this failure throws: logged, as every failure the loop delivers.
        qb::http::detail::contained(
            "HTTP/3",
            [&] {
                self->close_failed_transport(error);
                self->handle_connection_failure(error, qb::http::client_errc::unavailable);
            },
            "failure of an attempt that could not start");
    });
    attempt.under_way = true; // its failure is
    return true;
}

bool
Client::start_attempt() {
    while (_connect_next < _connect_candidates.size()) {
        const auto &remote = _connect_candidates[_connect_next++];
        // The endpoint is given the address; the name stays the caller's, for SNI and for the certificate.
        qb::io::quic::tls_config tls;
        tls.server_name = _host;
        tls.verify_peer = _verify_peer;
        const auto dialed =
            "https://" + (remote.af() == AF_INET6 ? "[" + remote.ip() + "]" : remote.ip()) + ":" + std::to_string(remote.port());
        // The endpoint sends the first datagram inside its connect(), and delivers the close inside it too when the network
        // refuses that datagram -- no route to an address of that family, a host that is unreachable --, then returns true.
        // That close is this attempt's: under the flag it is only recorded (dispatch(connection_closed)), and the address
        // counts as one that could not start. Heard as a failure there, the connect()'s callback was called inside
        // connect(), a relaunch dialled again from inside its own call, and the next address was never tried (Huly QB-1246).
        // The time this attempt has: its share of what is left of the connect timeout, by the TCP connector's rule
        // (connect_attempt_budget()) -- all of it for the last address, or the only one. Zero with no connect timeout, or
        // with nothing left of it.
        const std::size_t left      = _connect_candidates.size() - _connect_next + 1; // this address and those after it
        qb::duration      remaining = qb::duration::zero(), share = qb::duration::zero();
        if (_connect_timeout > qb::duration::zero()) {
            remaining = std::chrono::duration_cast<qb::duration>(_connect_deadline - std::chrono::steady_clock::now());
            share     = qb::io::tcp::connect_attempt_budget(remaining, left);
        }
        _attempt_ended_at_start = false;
        bool started            = false;
        {
            // QUIC's own bound on a handshake follows the connect timeout, as curl's ngtcp2 backend takes its from the
            // connect timeout when one is set: it is this attempt's time, and a second more, so that the timers of this
            // client decide -- one moment, one reason. Left at the endpoint's setting -- ten seconds by default --, it ended
            // a lone address at ten seconds of a thirty-second connect timeout, where the two other clients wait thirty.
            // With no connect timeout the endpoint's setting stands. The program's settings are put back once the attempt
            // has taken its own (the endpoint configures its backend inside connect()).
            struct AttemptSettings {
                Client                      &client;
                const qb::io::quic::settings configured;
                AttemptSettings(Client &owner, qb::duration time)
                    : client(owner)
                    , configured(owner.settings()) {
                    if (time > qb::duration::zero()) {
                        auto bound              = configured;
                        bound.handshake_timeout = time + std::chrono::seconds(1);
                        client.set_settings(bound);
                    }
                }
                ~AttemptSettings() noexcept {
                    client.set_settings(configured);
                }
            } const attempt_settings{*this, share};
            struct Starting {
                bool &flag;
                explicit Starting(bool &value) noexcept
                    : flag(value) {
                    flag = true;
                }
                ~Starting() noexcept {
                    flag = false;
                }
            } const starting{_starting_attempt};
            started = qb::io::async::quic::endpoint::connect(qb::io::uri(dialed), std::move(tls), {"h3"});
        }
        if (started && !_attempt_ended_at_start) {
            ++_connect_attempt;
            // The share's own timer, by the connector's test: a share that is all of what is left arms nothing, the
            // connect timeout ends it -- the last address, a lone one. With no connect timeout no address is given up for
            // its time: QUIC has no refusal to hear, only its own handshake timeout (dispatch(connection_closed)).
            if (left > 1 && !_destroying && share < remaining) { // nor for nothing left: a delay of zero would run next_attempt() here, inline
                qb::io::async::callback(
                    [weak_self = weak_from_this(), epoch = _connect_epoch, attempt = _connect_attempt] {
                        auto self = weak_self.lock();
                        if (self && self->_connect_epoch == epoch && self->_connect_attempt == attempt && self->_is_connecting) {
                            self->next_attempt("did not answer in its share of the connect timeout");
                        }
                    },
                    share);
            }
            return true;
        }
        // Two ways not to start: the endpoint opened and bound no socket, or it did and the network refused the first
        // datagram -- the close it delivered inside its connect(). The log tells them apart, here and in dial().
        _refused_at_start += started ? 1u : 0u;
        LOG_HTTP_INFO_PA(_client_id, "HTTP/3 address "
                                         << _connect_next << " of " << _connect_candidates.size() << " for " << _host << " could not start: "
                                         << (started ? "the network refused its first datagram" : "no UDP socket opened and bound"));
        close_failed_transport("HTTP/3 attempt could not start"); // what the endpoint opened before it gave up
    }
    return false;
}

const char *
Client::why_nothing_started() const noexcept {
    if (_refused_at_start == 0) {
        return "no UDP socket opened and bound";
    }
    return _refused_at_start == _connect_candidates.size()
               ? "the network refused the first datagram to every address"
               : "the network refused the first datagram to some addresses, and no UDP socket opened and bound for the others";
}

void
Client::next_attempt(std::string_view why) {
    LOG_HTTP_INFO_PA(_client_id, "HTTP/3 address " << _connect_next << " of " << _connect_candidates.size() << " for " << _host << " " << why
                                                   << ": the next is dialled");
    close_failed_transport("HTTP/3 address did not answer"); // no failure: the connect() goes on
    if (!start_attempt()) {
        close_failed_transport("Unable to start QUIC connection");
        handle_connection_failure("Unable to start QUIC connection", qb::http::client_errc::unavailable);
    }
}

void
Client::disconnect() {
    pay_owed_end();
    if (_deferred_close && _deferred_close->empty()) {
        give_up_deferred_connects(); // a connect() asked since then is given up: the last word is this disconnect()
        return;                      // an explicit close is already notifying its old requests
    }
    if (_read_depth > 0 || _submit_depth > 0) {
        // A pending callback may call disconnect from nghttp3_conn_read_stream2.
        // Keep _h3 alive until that native reader returns. An empty deferred
        // reason marks explicit intent and takes precedence over a transport
        // close, so the outer dispatch will not start an automatic reconnect.
        ++_connect_epoch;
        _is_connected    = false;
        _is_connecting   = false;
        _h3_ready        = false;
        _remote_shutdown = true;
        _deferred_close.emplace();
        give_up_deferred_connects(); // a connect() queued before this disconnect() hears `false` when the close runs
        return;
    }
    give_up_deferred_connects(); // and one queued while a lost connection was torn down hears `false` from this close
    // What this close ends is answered by the client itself, as a cancellation is: the program asked for it. Inside the
    // call only with no callback of this client on the stack and nothing owed; on the client's turn otherwise (Huly
    // QB-1246). A close completed at the end of a read is the loop's.
    complete_disconnect(from::disconnect);
}

void
Client::complete_disconnect(from who) {
    // The close itself: disconnect() with no read on the stack, and the end of a disconnect() that was deferred to the end of
    // a read or of a submission. A connect() queued when it starts is NOT given up here: after a deferred disconnect() it was
    // asked after it (disconnect() gave up the ones before), and it starts once this close has run. disconnect() gives up
    // every one first -- its caller's last word -- so a disconnect() from a failure callback of a lost connection never
    // starts the connect() asked of that connection (Huly QB-1246).
    // Mark the old connection unavailable before invoking failure callbacks.
    // They may call connect(), push_request(), or disconnect() again.
    auto owner = weak_from_this().lock();
    ++_connect_epoch;
    _is_connected    = false;
    _is_connecting   = false;
    _h3_ready        = false;
    _remote_shutdown = true;
    _deferred_close.emplace();
    // The mark goes with this close however it ends: left behind by an allocation the pass makes for itself -- the one thing
    // that can leave it before its end --, it would keep every later disconnect() out, the destructor's included.
    struct close_mark {
        Client &client;
        bool    held = true;
        ~close_mark() {
            if (held) {
                client._deferred_close.reset();
                client._remote_shutdown = false;
            }
        }
    } mark{*this};
    std::exception_ptr callback_error;
    const auto         capture = [&](auto &&call) {
        try {
            call();
        } catch (...) {
            if (!callback_error) {
                callback_error = std::current_exception();
            }
        }
    };
    const auto fail_connects = [&] {
        while (!_connection_callbacks.empty()) {
            if (auto error = tell_connects(_connection_callbacks.take_all(), false, "HTTP/3 client disconnect", who);
                error && !callback_error) {
                callback_error = error;
            }
        }
    };
    fail_connects();
    if (auto error = fail_all_requests("HTTP/3 client disconnect", qb::http::client_errc::connection_closed, who); error && !callback_error) {
        callback_error = error;
    }
    fail_connects(); // a connect() one of those callbacks asked, then gave up by a disconnect() of its own
    _h3.reset();
    capture([&] { qb::io::async::quic::endpoint::close(0, "HTTP/3 client disconnect"); });
    _deferred_close.reset();
    _remote_shutdown = false;
    mark.held        = false;
    capture([&] { start_deferred_connect(); }); // a connect() one of those callbacks asked: the close has completed
    if (callback_error) {
        std::rethrow_exception(callback_error);
    }
}

void
Client::give_up_deferred_connects() {
    _connection_callbacks.splice_back(std::move(_deferred_connects)); // where the close, or the attempt, that answers them finds them
    _connect_after_close = false;
}

void
Client::dispatch(qb::io::async::quic::backend_replaced const &) noexcept {
    // The client's own start -- connect() on a closed endpoint starts a backend again -- and the close of an attempt it
    // gave up replace nothing it holds; nor does a replacement with nothing held, or one already ending.
    if (_starting_attempt || _closing_failed_attempt || _ended_by_replacement || (!_h3 && !_is_connected && !_is_connecting)) {
        return;
    }
    // A backend replaced under the connection -- `set_backend()` on a live endpoint: the old one's connection ends with no
    // close told -- or under the attempt: what it carried is told once, on the client's turn, never from inside
    // `set_backend()`, by the close's own path (end_replaced_connection()). A client no shared owner holds has no weak
    // reference to give that turn: nothing is marked. An allocation that fails while the turn is scheduled leaves the end
    // OWED (`_end_owed`; recording it allocates nothing), paid by the first of: a call of the program's on the client (a
    // push, connect(), disconnect()), a request's timeout, an event the loop delivers to it, its destruction -- each
    // schedules it again (pay_owed_end()) --; with none of them, a request in flight waits.
    if (weak_from_this().expired()) {
        return;
    }
    _owed_epoch = _connect_epoch;
    _end_owed   = !schedule_replaced_end();
    // From here, and until that turn: not connected -- a request pushed is queued, a connect() held as during a teardown
    // (connect_from()) --, and the old engine reached by no path: each tests `_h3` first.
    _ended_by_replacement = true;
    if (_h3)
        _h3->mark_closing(); // nor by a turn it asked of the loop
    _replaced_h3  = std::move(_h3);
    _is_connected = false;
    _h3_ready     = false;
}

bool
Client::schedule_replaced_end() noexcept {
    try {
        auto weak = weak_from_this();
        if (weak.expired()) {
            return false;
        }
        qb::io::async::defer([weak = std::move(weak), epoch = _owed_epoch] {
            if (auto self = weak.lock()) {
                qb::http::detail::contained(
                    "HTTP/3", [&] { self->end_replaced_connection(epoch); }, "end of a connection whose backend was replaced");
            }
        });
        return true;
    } catch (...) {
        LOG_HTTP_WARN_PA(_client_id, "HTTP/3 backend replaced: its connection's end could not be scheduled; owed to the next entry");
        return false;
    }
}

void
Client::pay_owed_end() noexcept {
    if (_release_owed) { // the last release a dispatch could not defer: deferred now, the client's own hold dropped
        try {
            qb::io::async::defer([hold = _release_owed] {});
            _release_owed.reset();
        } catch (...) {
            // still owed: the next entry tries again
        }
    }
    if (_end_owed && schedule_replaced_end()) {
        _end_owed = false;
    }
}

void
Client::end_replaced_connection(std::uint64_t const epoch) {
    const auto ended = std::move(_replaced_h3); // the old engine goes on this turn, whatever follows
    if (!std::exchange(_ended_by_replacement, false)) {
        return;
    }
    if (_connect_epoch != epoch) {
        // Told already, by a path of the window: disconnect() -- which gave up the connects it held --, the connect timeout,
        // the destructor's. A connect held since then starts now.
        if (!_deferred_close) {
            start_deferred_connect();
        }
        return;
    }
    static constexpr std::string_view reason = "HTTP/3 connection ended: its QUIC backend was replaced";
    close_failed_transport(reason);
    try {
        handle_connection_failure(reason, ended_in_flight());
    } catch (...) {
        start_deferred_connect();
        throw;
    }
    if (_auto_reconnect && has_pending_or_active_work()) {
        connect(nullptr);
    }
    start_deferred_connect(); // a connect() asked while the end was owed
}

void
Client::start_deferred_connect() {
    if (_connect_after_close) {
        give_up_deferred_connects(); // not given up: their callbacks wait for the attempt started here, and hear its outcome
        // (an attempt that cannot start fails them with everything else that waits). Its timeout counts from the ask.
        ConnectionCallback none;
        (void) connect_from(none, _connect_asked_at);
    }
}

void
Client::ensure_absolute_uri(qb::http::Request &request) {
    if (!request.uri().host().empty()) {
        return;
    }
    // The base authority as every protocol writes it: an IPv6 literal between brackets (Huly QB-572,
    // QB-1064).
    std::string absolute = "https://" + qb::http::origin::authority(_base_uri);
    absolute += request.uri().path().empty() ? "/" : std::string(request.uri().path());
    if (!request.uri().encoded_queries().empty()) {
        absolute.push_back('?');
        absolute += request.uri().encoded_queries();
    }
    request.uri() = qb::io::uri(absolute);
}

std::optional<qb::http::Response>
Client::prepare_request(qb::http::Request &request) {
    // A target the HTTP/1.1 serializer refuses is refused here, where it is pushed, by the same check: a query with SP, a
    // control byte or DEL, and a URI that failed to parse. The engine wrote the first into `:path` as it was -- a field no
    // client may send --: a qb server closed the connection for it, and every request on it failed for the fault of one.
    // The second, made absolute below, named another resource, and was sent (Huly QB-1246).
    if (const char *why = qb::http::detail::unsendable_target(request.uri())) {
        return create_error_response(qb::http::status::BAD_REQUEST, reason_text("HTTP/3 request URI cannot be sent: ", why),
                                     qb::http::client_errc::refused);
    }
    ensure_absolute_uri(request);
    if (request.uri().host().empty()) {
        return create_error_response(qb::http::status::BAD_REQUEST, "HTTP/3 request URI is missing a host", qb::http::client_errc::refused);
    }
    if (!qb::http::origin::scheme_eq(request.uri().scheme(), "https")) {
        return create_error_response(qb::http::status::BAD_REQUEST, "HTTP/3 request URI must use https", qb::http::client_errc::refused);
    }
    if (!qb::http::origin::same(request.uri(), _base_uri)) {
        return create_error_response(qb::http::status::BAD_REQUEST, "HTTP/3 persistent client only accepts same-origin requests",
                                     qb::http::client_errc::refused);
    }
    return std::nullopt;
}

bool
Client::push_request(qb::http::Request request, ResponseCallback callback) {
    if (!callback) {
        return false;
    }
    // false when the pending bound refused the request, its callback already holding the 503, as
    // the HTTP/1.1 and HTTP/2 clients answer; an invalid request, or one refused after GOAWAY, is
    // answered through its callback and returns true, as there (Huly QB-499).
    bool refused_by_bound = false;
    (void) admit_request(std::move(request), callback, refused_by_bound);
    return !refused_by_bound;
}

request_id
Client::push_request_with_id(qb::http::Request request, ResponseCallback callback) {
    bool refused_by_bound = false;
    return admit_request(std::move(request), callback, refused_by_bound);
}

request_id
Client::admit_request(qb::http::Request request, ResponseCallback &callback, bool &refused_by_bound) {
    if (!callback) {
        return 0;
    }
    ++_total_requests;
    if (_destroying) { // pushed from a callback the destructor runs: answered here, never queued, nothing armed (Huly QB-1246)
        ++_failed_requests;
        if (_destroy_answers.answering()) {
            // Pushed from inside the answer of such a push: refused by the return value alone, as connect() is there, its
            // callback destroyed unheard. No later turn exists to hear it on, and answered here a callback that always pushes
            // again was called from inside its own push without end. Put aside, it ends with the outermost answer.
            _destroy_answers.refuse(callback);
            refused_by_bound = true;
            return 0;
        }
        const qb::http::detail::destruction_answers::answer answering{_destroy_answers};
        notify(_destroying, "HTTP/3", [&] {
            call_now([&] {
                call_and_end(callback, create_error_response(qb::http::status::SERVICE_UNAVAILABLE, "HTTP/3 client disconnect",
                                                             qb::http::client_errc::unavailable));
            });
        });
        return 0;
    }
    pay_owed_end(); // first, before anything of the request: an owed end of a replaced connection
    if (auto error = prepare_request(request)) {
        ++_failed_requests;
        answer_by_itself(callback, std::move(*error));
        return 0;
    }
    if (_remote_shutdown || _end_owed) { // owed: never queued behind an end that could not be scheduled twice
        ++_failed_requests;
        const auto *reason = _end_owed                                     ? "HTTP/3 connection ended: its QUIC backend was replaced"
                             : _deferred_close && _deferred_close->empty() ? "HTTP/3 client disconnect"
                                                                           : "HTTP/3 server is shutting down";
        answer_by_itself(callback, create_error_response(qb::http::status::SERVICE_UNAVAILABLE, reason, qb::http::client_errc::unavailable));
        return 0;
    }
    if (_pending_requests.size() + _active_requests.size() >= _max_pending_requests) {
        ++_failed_requests;
        refused_by_bound = true;
        answer_by_itself(callback, create_error_response(qb::http::status::SERVICE_UNAVAILABLE, "HTTP/3 client pending request limit reached",
                                                         qb::http::client_errc::unavailable));
        return 0;
    }
    // Moved, a callable of the program may run the program's code (keep()). It may let go of the last owner of this client,
    // which lives to the end of the call: its request is then answered by the client's end. It may push: that request is
    // before this one in the queue, so this one's number and instant are read after it (Huly QB-1284).
    const auto owner   = weak_from_this().lock();
    auto       context = std::unique_ptr<RequestContext>(new RequestContext{
        .request = std::move(request), .callback = {}, .created_at = {}, .timeout = _request_timeout, .request_id = 0, .timer = {}
    });
    keep(context->callback, callback);
    const auto request_id = _next_request_id++;
    context->request_id   = request_id;
    context->created_at   = std::chrono::steady_clock::now();
    _pending_requests.push_back(std::move(context));
    // Its timeout is armed once it has come to rest -- left in the queue, or in flight --, not here: a request refused
    // where it is submitted would have a timer armed only for its answer to stop it, one for each push of a callback that
    // pushes back at every refusal (Huly QB-1246). process_pending_requests() arms it, for what it submits and leaves.
    // One outcome for this call: its answer through the callback, or the exception that leaves it. What an exception
    // leaves this call with is taken back unanswered -- a submission cut short answered the request AND threw: a
    // coroutine caught the exception, awaited its next request, and was resumed by the answer of this one (Huly QB-1246).
    // The pass takes the request back itself.
    if (is_connected()) {
        process_pending_requests(from::the_client, request_id, 0, &callback);
        return request_id;
    }
    time_pending();
    if (!_is_connecting) {
        try {
            connect(nullptr);
        } catch (...) {
            withdraw(request_id, 0); // connect() holds the client to its end, and with a shared owner calls none of its callbacks
            throw;
        }
    }
    return request_id;
}

bool
Client::cancel_request(request_id id, std::string const &reason) {
    // The answer below, given inside this call when nothing forbids it, may drop the last reference: the client lives to
    // the end of this call (Huly QB-1246).
    auto owner = weak_from_this().lock();
    if (auto *const waits = _pending_requests.of(id, _step_reads.waiting)) { // found by its id, and no other read (Huly QB-1284)
        auto ctx = _pending_requests.take(*waits);
        ++_failed_requests;
        give(*ctx, create_error_response(qb::http::status::CLIENT_CLOSED_REQUEST, reason, qb::http::client_errc::cancelled), from::the_client);
        return true;
    }

    const auto active = _active_requests.of_request(id); // looked up, one entry read: the registry is not walked (Huly QB-1284)
    ++_step_reads.cancelling;
    if (active == _active_requests.end()) {
        return false;
    }
    const auto stream_id = active->first; // the client is kept through the callback and the RFC 9114 §4.1 stream reset (above)
    // What the callback of the cancelled request throws reaches this call, once the cancellation is whole: the stream
    // reset, then the pass for what waited for it -- the form of disconnect(). Thrown on at once, it left the stream
    // unreset, its state kept by the client, and a request that waited for it queued until the next push (Huly
    // QB-1246).
    std::exception_ptr thrown;
    try {
        fail_request(stream_id, reason, qb::http::status::CLIENT_CLOSED_REQUEST, qb::http::client_errc::cancelled, from::the_client);
    } catch (...) {
        thrown = std::current_exception();
    }
    try {
        reset_stream(0, stream_id, NGHTTP3_H3_REQUEST_CANCELLED);
    } catch (...) {
        // the reset could not be written: the stream ends with its connection. Thrown on, it left the pass below unrun:
        // a request that waited for this stream stayed queued until the next push (Huly QB-1246). Logged, never lost
        // without a word: it may be what a handler under the reset threw (Huly QB-1283)
        qb::http::detail::contained("HTTP/3", [] { throw; }, "request stream's reset");
    }
    try {
        process_pending_requests(from::the_client);
    } catch (...) {
        if (!thrown) {
            thrown = std::current_exception();
        }
    }
    if (thrown) {
        std::rethrow_exception(thrown);
    }
    return true;
}

bool
Client::push_requests(std::vector<qb::http::Request> requests, BatchResponseCallback callback) {
    // An answer given inside this call may drop the last reference: the client lives to the end of the call (Huly QB-1246).
    auto owner = weak_from_this().lock();
    if (requests.empty()) {
        if (callback && _destroying) {
            // As a request pushed from a callback the destructor runs: answered inside the push, and refused by the return
            // value alone from inside that answer -- an empty batch pushed back from its own callback had no end there.
            if (_destroy_answers.answering()) {
                _destroy_answers.refuse(callback);
                return false;
            }
            const qb::http::detail::destruction_answers::answer answering{_destroy_answers};
            notify(_destroying, "HTTP/3", [&] { call_now([&] { call_and_end(callback, std::vector<qb::http::Response>{}); }); });
        } else if (callback) { // an answer the client gives by itself: now, or on its turn
            answer_by_itself(callback, std::vector<qb::http::Response>{});
        }
        return true;
    }
    if (!callback) {
        return false;
    }
    if (!_destroying) {
        pay_owed_end();
    }
    if (_destroying || _remote_shutdown || _end_owed) { // while destroying: as push_request(), every member answered here (Huly QB-1246)
        const auto *reason = _destroying || (_deferred_close && _deferred_close->empty()) ? "HTTP/3 client disconnect"
                             : _end_owed ? "HTTP/3 connection ended: its QUIC backend was replaced"
                                         : "HTTP/3 server is shutting down";
        _total_requests += requests.size();
        _failed_requests += requests.size();
        if (_destroying && _destroy_answers.answering()) {
            _destroy_answers.refuse(callback); // as push_request() there: refused by the return value alone, its callback unheard
            return false;
        }
        const auto refusals = [&] {
            return qb::http::detail::answer_each(requests.size(), [&] {
                return create_error_response(qb::http::status::SERVICE_UNAVAILABLE, reason, qb::http::client_errc::unavailable);
            });
        };
        if (_destroying) {
            const qb::http::detail::destruction_answers::answer answering{_destroy_answers};
            notify(_destroying, "HTTP/3", [&] { call_now([&] { call_and_end(callback, refusals()); }); });
        } else {
            answer_by_itself(callback, refusals());
        }
        return true;
    }

    const auto  batch_id = _next_batch_id++;
    auto        created  = std::make_unique<BatchRequestContext>();
    auto *const batch    = created.get();
    keep(batch->callback, callback);
    batch->responses.resize(requests.size());
    batch->first_member = batch->members_end = _next_request_id; // the ids its queued members are given: none yet
    batch->completed.assign(requests.size(), false);
    bool admitted_all = true; // false once the bound refuses a member, as push_request() answers

    _total_requests += requests.size();

    // Registered before its first member waits: what this call throws from here on takes back the batch whole, and none of
    // its members is left in the queue for a later pass to send (withdraw(), Huly QB-1284).
    _active_batches.emplace(batch_id, std::move(created));
    try {
        for (std::size_t i = 0; i < requests.size(); ++i) {
            if (auto error = prepare_request(requests[i])) {
                ++_failed_requests;
                batch->responses[i] = std::move(*error);
                batch->completed[i] = true;
                ++batch->completed_count;
                continue;
            }
            // The bound counts queued + active requests whatever queued them: each member is
            // admitted as push_request would admit it, BEFORE its context and timer exist, and a
            // member past the bound is answered 503 at its index (Huly QB-499).
            if (_pending_requests.size() + _active_requests.size() >= _max_pending_requests) {
                ++_failed_requests;
                batch->responses[i] = create_error_response(qb::http::status::SERVICE_UNAVAILABLE,
                                                            "HTTP/3 client pending request limit reached", qb::http::client_errc::unavailable);
                batch->completed[i] = true;
                ++batch->completed_count;
                admitted_all = false;
                continue;
            }
            auto ctx           = std::make_unique<RequestContext>();
            ctx->request       = std::move(requests[i]);
            ctx->created_at    = std::chrono::steady_clock::now();
            ctx->timeout       = _request_timeout;
            ctx->request_id    = _next_request_id++;
            batch->members_end = _next_request_id; // its members' ids follow one another: nothing else is pushed meanwhile
            ctx->batch_id      = batch_id;
            ctx->batch_index   = i;                      // no callback of its own: its answer is recorded in its batch (give())
            _pending_requests.push_back(std::move(ctx)); // timed once it has come to rest, as a single request (admit_request())
        }
    } catch (...) {
        withdraw(0, batch_id);
        throw;
    }

    if (batch->completed_count == batch->responses.size()) {
        // Every member refused at once -- a batch of malformed URIs, a bound that is full: one refusal, answered as a
        // single request's is: inside this push, or on the client's turn when a callback of this client is on the stack
        // or an answer is owed, where a callback that pushes its batch back was called without end (Huly QB-1246).
        // Through the batch's own callback: `callback` was moved into it above, and is empty here.
        const auto registered = _active_batches.find(batch_id);
        const auto refused    = std::move(registered->second); // out of the registry before the program hears
        _active_batches.erase(registered);
        tell_batch(*refused, from::the_client, batch_id);
        if (callback) {
            call_now([&] { callback = nullptr; }); // a copy the move above left ends inside a call too, as push_request()'s
        }
        return admitted_all;
    }

    // One outcome for this call, as for a single request: an exception that leaves it takes the whole batch back -- the
    // members still queued and the batch's callback, which is never called. The pass takes it back, as it does a single
    // request.
    if (is_connected()) {
        process_pending_requests(from::the_client, 0, batch_id);
        return admitted_all;
    }
    time_pending();
    if (!_is_connecting) {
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
Client::time_pending() noexcept {
    try {
        for (auto *queued = _pending_requests.last(); queued != nullptr && !queued->timed; queued = queued->waits_ahead) {
            time(*queued);
        }
    } catch (...) {
        // no timer could be armed (an allocation): that request waits without one, as with no request timeout
    }
}

void
Client::withdraw(std::uint64_t request_id, std::uint64_t batch_id) noexcept {
    const auto owner = weak_from_this().lock(); // the end of what is taken back may drop the last reference
    taken_back taken;
    take_back(taken, request_id, batch_id);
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
Client::take_back(taken_back &taken, std::uint64_t request_id, std::uint64_t batch_id) noexcept {
    if (request_id == 0 && batch_id == 0) {
        return; // the pass ran for no push: nothing is taken back
    }
    // Out of the queue, and the batch with its callback. The request is found by its id, the members of a batch by
    // theirs, which the batch names: no request that waits beside them is read, and none in flight (Huly QB-1284). A
    // member already in flight needs nothing here: its answer finds no batch, and is dropped (batch_member_answered()).
    std::uint64_t first_member = 0;
    std::uint64_t members_end  = 0;
    bool          batch_told   = batch_id != 0; // a batch no longer registered was answered: that answer may be owed
    if (batch_id != 0) {
        if (const auto batch = _active_batches.find(batch_id); batch != _active_batches.end() && batch->second) {
            first_member = batch->second->first_member;
            members_end  = batch->second->members_end;
            batch_told   = false;
        }
    }
    const auto leaves_the_queue = [&](std::uint64_t const id) noexcept {
        if (auto *const waits = _pending_requests.of(id, _step_reads.waiting)) {
            ++_failed_requests;
            auto context = _pending_requests.take(*waits);
            if (request_id != 0) {
                context->timer.reset();
                taken.request = std::move(context);
            }
            return true;
        }
        return false;
    };
    const bool waited = request_id != 0 && leaves_the_queue(request_id); // a request is in one place: looked up no further
    for (auto member = first_member; member != members_end; ++member) {
        (void) leaves_the_queue(member);
    }
    if (batch_id != 0) {
        if (const auto batch = _active_batches.find(batch_id); batch != _active_batches.end()) {
            taken.batch = std::move(batch->second); // with its callback, unheard
            _active_batches.erase(batch);
        }
    }
    // It may have left the queue before the exception: a pass took it -- one a callback ran by pushing, before that
    // callback threw, or the pass of the push itself, before the callback of a request queued behind it threw. Refused
    // or failed there, its answer was kept for the client's turn, and is never heard (below). Submitted, it is given
    // up on the wire as well, as a cancellation is: it leaves the registry and its stream is reset with
    // H3_REQUEST_CANCELLED (RFC 9114 section 4.1), which frees that stream for what waits and tells the server that
    // nobody does. Where no reset can be written -- a close is under way -- it stays, marked: its answer is dropped
    // (TAKEN_BACK), and that close ends it. Left in flight, it was answered after its push had thrown, and held its stream
    // until the server answered (Huly QB-1246).
    std::vector<std::uint64_t> submitted; // their streams, taken first: a reset may end the connection and the registry
    const auto                 given_up_in_flight = [&](std::uint64_t const id) noexcept {
        ++_step_reads.taking_back;
        const auto held = _active_requests.of_request(id); // looked up, one entry read: the registry is not walked
        if (held == _active_requests.end() || !held->second) {
            return false;
        }
        if (held->second->batch_id == 0) {
            held->second->batch_id = RequestContext::TAKEN_BACK;
        }
        try {
            submitted.push_back(held->first);
        } catch (...) {
            // no room to name it (an allocation): it stays in flight, and its answer is dropped
        }
        return true;
    };
    const bool in_flight = request_id != 0 && !waited && given_up_in_flight(request_id);
    for (auto member = first_member; member != members_end; ++member) {
        (void) given_up_in_flight(member);
    }
    for (const auto stream : submitted) {
        if (!_h3 || !is_connected() || _deferred_close) {
            break;
        }
        const auto held = _active_requests.find(stream);
        if (held == _active_requests.end()) {
            continue; // ended under a reset before this one
        }
        auto context = _active_requests.release(held); // unanswered
        context->timer.reset();
        ++_failed_requests;
        if (context->batch_id == RequestContext::TAKEN_BACK) {
            taken.request = std::move(context);
        }
        try {
            reset_stream(0, stream, NGHTTP3_H3_REQUEST_CANCELLED);
        } catch (...) {
            // the reset could not be written: the stream ends with its connection -- logged (Huly QB-1283)
            qb::http::detail::contained("HTTP/3", [] { throw; }, "request stream's reset");
        }
    }
    // An answer is owed only to what was answered: a request found waiting or in flight was not, and a batch still
    // registered was not told. The answers owed are read for a request found nowhere, or a batch that was told.
    if (!batch_told && (request_id == 0 || waited || in_flight)) {
        return;
    }
    for (auto &kept : _owed) {
        ++_step_reads.owed;
        if ((request_id != 0 && kept.request == request_id) || (batch_id != 0 && kept.batch == batch_id)) {
            taken.owed = std::exchange(kept.answer, &unheard); // its place is kept: a turn counts what it hears
        }
    }
}

void
Client::process_pending_requests(from who, std::uint64_t own_request, std::uint64_t own_batch, ResponseCallback *moved_from) {
    auto                  owner = weak_from_this().lock();
    const EndsInsideACall left{*this, moved_from};
    // However this pass is left, what it leaves in the queue is timed: the requests pushed since the last one.
    struct TimesWhatWaits {
        Client &client;
        ~TimesWhatWaits() {
            client.time_pending();
        }
    } const timing{*this};
    taken_back taken;
    try {
        submit_pending(who, own_request, own_batch, taken);
    } catch (...) {
        // What the call that ran this pass pushed is taken back here, where the hold above is live: an exception is
        // leaving that call, and is its one outcome. The push did it after the pass, on a client that a callback under
        // the pass had destroyed as the pass let go of it -- the failure callback of another request, when a cut
        // submission ends the connection, or one that drops the last reference and throws (Huly QB-1246).
        take_back(taken, own_request, own_batch);
        // The others the pass carried go on: it runs again, to its end, whatever one more callback throws, and the
        // first exception goes on to the call once that is done -- the form of disconnect(). Thrown on at once, it
        // left the request behind the one whose callback threw unsubmitted until the next push (Huly QB-1246). After
        // a submission cut short there is nothing to go on with: the connection is ending.
        try {
            submit_pending(who, 0, 0, taken, true);
        } catch (...) {
            // what the client itself failed at (a submission cut short): the first exception is still the outcome
        }
        let_go(taken); // last: the end of what its callback holds may push, connect or disconnect
        throw;
    }
}

namespace {
/// What a connection close's code is a code of, in the words a failure's text gives it; none for a close that tells no
/// space (`close_code_space::none`: the number alone).
[[nodiscard]] std::string_view
close_code_space_words(qb::io::quic::close_code_space const space) noexcept {
    switch (space) {
        case qb::io::quic::close_code_space::peer_transport:
            return "the server's QUIC transport code";
        case qb::io::quic::close_code_space::peer_application:
            return "the server's HTTP/3 code";
        case qb::io::quic::close_code_space::local_transport:
            return "this client's QUIC transport code";
        case qb::io::quic::close_code_space::local_application:
            return "this client's HTTP/3 code";
        case qb::io::quic::close_code_space::system:
            return "a system error";
        case qb::io::quic::close_code_space::none:
            break;
    }
    return {};
}

/// The value of a request whose submission did not leave it in flight, for every arm of the pass (Huly QB-1284): one of
/// its stream may have reached the server -- submitted, or its stream opened and its submission cut short by an
/// exception, bytes of it handed to the transport before the cut -- is `connection_closed`; one of which nothing was
/// written -- no stream opened, or the engine's refusal, which comes before any drain (a refusal of the trailer section
/// comes once the header section is queued in the engine, still unwritten) -- `unavailable`. The arm of a submission
/// cut short under a read answered `unavailable` where the arm above it answered `connection_closed`.
[[nodiscard]] std::error_code
unsent_value(bool const submitted, bool const opened, bool const cut_short) noexcept {
    return submitted || (opened && cut_short) ? make_error_code(qb::http::client_errc::connection_closed)
                                              : make_error_code(qb::http::client_errc::unavailable);
}
} // namespace

void
Client::submit_pending(from who, std::uint64_t own_request, std::uint64_t own_batch, taken_back &taken, bool a_throw_is_kept) {
    if (!_h3 || !is_connected() || _remote_shutdown) {
        return;
    }
    // The pass stops at the client's own bound and at the server's QUIC stream credit (RFC 9000 §4.6): a request past
    // the credit waits in the queue -- its deadline, the pending bound, `unavailable` at a GOAWAY or a close --, sent when
    // qb-io tells the credit raised (dispatch(stream_limit_raised)). The open past it throws (NGTCP2_ERR_STREAM_ID_BLOCKED),
    // so the pass asks before it opens: 3.3.0 did not, and the push threw (Huly QB-1284). The credit as the transport
    // tells it: a value -- what is left, 0 included -- gates the pass, and at 0 a request waits; no value -- a QUIC
    // backend that does not tell its credit, and so tells no raise either -- gates nothing: the open is tried, and one
    // it refuses fails that request alone (below). Read as 0, such a backend's requests waited for a raise never told.
    const auto credit_allows_an_open = [this] {
        const std::optional<std::uint64_t> left = bidirectional_streams_left(0);
        return !left.has_value() || *left != 0;
    };
    while (_h3 && is_connected() && !_remote_shutdown && !_pending_requests.empty() && _active_requests.size() < _max_concurrent_streams
           && credit_allows_an_open()) {
        // A prior iteration's submit_request / reset_stream drains output; a >TX-cap send can
        // have reentrantly scheduled a connection teardown (deferred until the read unwinds —
        // see dispatch(stream_data)). Stop enqueuing onto a connection that is going away: the
        // deferred fail_all_requests will fail everything already in _active_requests. Checking
        // at the loop top covers BOTH the submit-success and the submit-failure (reset_stream)
        // paths below, either of which can set _deferred_close.
        if (_deferred_close) {
            return;
        }
        auto ctx = _pending_requests.take(*_pending_requests.first());

        // A submission that an exception cuts short -- an allocation, or what a hook of the transport throws under the
        // send it makes -- ends the connection, and gives its request one outcome (Huly QB-1246):
        // - cut short inside the call of the program that pushed it, the exception is that outcome: the request is taken
        //   back unanswered here, with whatever else that call pushed (withdraw()) -- the rule of an initiating function
        //   that throws: its completion handler is never invoked;
        // - cut short anywhere else -- the loop submitting what waited for a connection, a call the program made for
        //   another request --, the request is answered 503, once, and the exception goes on to whoever ran the pass.
        // The request had left the queue and was in no registry yet: it was destroyed unheard, and a close deferred to the
        // end of the submission stayed half done, its mark keeping every later request, disconnect() and connect() out.
        // Then it was answered AND thrown at. Then the connection was kept when no close was deferred: see below.
        std::uint64_t      stream_id     = 0;
        bool               opened        = false;
        bool               submitted     = false;
        const auto         attempt_epoch = _connect_epoch;
        std::exception_ptr cut_short;
        std::string        field_refusal; // a field HTTP/1.1 cannot write: no stream is opened for the request (Huly QB-1191)
        std::string        not_opened;    // the transport refused the request's stream: nothing of it written (Huly QB-1284)
        try {
            // Its sections first, then its stream: a request refused for a field opens none, so that nothing of it is
            // written. Such a field was dropped, and the request sent without it. What prepare_request() fails at -- an
            // allocation -- leaves nothing written and no encoder touched (it changes nothing): refused 503 below, as
            // the engine's own refusal is, on a connection that serves on. Taken for a submission cut short, it ended
            // the connection (Huly QB-1246).
            bool unprepared = false;
            auto prepared   = [&]() -> h3_connection::prepared_request {
                try {
                    return _h3->prepare_request(ctx->request);
                } catch (...) {
                    unprepared = true; // submitted stays false: the refusal below, no stream opened
                    return {};
                }
            }();
            // The transport's refusal of the stream -- past the credit, which the pass reads first, or any other: it
            // opens nothing and the connection goes on -- fails this request alone, `unavailable`, and closes nothing.
            // Taken for a submission cut short, it closed the connection, and the push threw (Huly QB-1284).
            std::optional<qb::io::async::quic::stream> request_stream;
            if (!unprepared && prepared.field_refusal.empty()) [[likely]] {
                try {
                    request_stream.emplace(open_bidirectional_stream(0));
                } catch (std::exception const &refusal) {
                    not_opened = refusal.what();
                } catch (...) {
                    not_opened = "unknown error";
                }
            }
            if (request_stream) [[likely]] {
                ctx->stream_id = request_stream->id();
                stream_id      = ctx->stream_id;
                opened         = true;
                struct SubmitGuard {
                    int &depth;
                    explicit SubmitGuard(int &value) noexcept
                        : depth(value) {
                        ++depth;
                    }
                    ~SubmitGuard() noexcept {
                        --depth;
                    }
                } guard(_submit_depth);
                submitted = _h3->submit_prepared(stream_id, ctx->request, std::move(prepared));
            } else if (!unprepared && not_opened.empty()) {
                field_refusal = std::move(prepared.field_refusal);
            }
        } catch (...) {
            cut_short = std::current_exception();
        }
        if (cut_short && !_deferred_close) {
            // A submission that threw stopped somewhere in the engine's own work -- a request nghttp3 holds, a header
            // block encoded against the dynamic table, its frames partly handed to the transport -- and nothing here
            // tells where. The connection ends, as nghttp3 itself treats a callback's failure: by the close below, with
            // this for its reason. Kept, one cut made 26 of the next 30 requests fail against a peer that advertises a
            // table (Huly QB-1246): the bytes the transport took before a send that threw went uncounted, and the
            // engine wrote them again on the QPACK encoder's stream, which lives on past the request's -- the peer read
            // an instruction twice (H3_QPACK_ENCODER_STREAM_ERROR) or kept another table than ours. drain() counts them
            // now (a send throws only for a refusal, Huly QB-1283); what else an exception left half done is not known.
            _deferred_close.emplace(close_reason("HTTP/3 submission cut short by an exception"));
        }
        const bool its_own_call = (own_request != 0 && ctx->request_id == own_request) || (own_batch != 0 && ctx->batch_id == own_batch);
        bool       thrown_at_its_own_call = cut_short && its_own_call;
        if (cut_short && (own_request != 0 || own_batch != 0)) {
            // The exception will leave the call of the program that ran this pass: what that call pushed goes out of the
            // registries now, before a close finished below can answer it -- whichever submission was cut short.
            take_back(taken, own_request, own_batch);
        }
        // The request this pass was writing: taken back, or refused -- an answer the client gives by itself, through the
        // queue of what is owed, as every refusal of a push.
        const auto settle = [&](std::string_view why, std::error_code const &failure) {
            ++_failed_requests;
            if (thrown_at_its_own_call) {
                ctx->timer.reset();
                taken.request = std::move(ctx); // unanswered: the exception is its outcome
                return;
            }
            // The answer is the client's own, made before any containment: what it fails to allocate is not something
            // a callback threw, and is not logged as one. A field HTTP/1.1 cannot write is the request's own fault: 400,
            // naming it, as the two other clients answer; any other refusal is the connection's, 503 (Huly QB-1191).
            auto refusal = field_refusal.empty() ? create_error_response(qb::http::status::SERVICE_UNAVAILABLE, why, failure)
                                                 : create_error_response(qb::http::status::BAD_REQUEST, reason_text("HTTP/3 ", field_refusal),
                                                                         qb::http::client_errc::refused);
            if (who == from::the_loop) {
                // A refusal is the client's own answer, given by its rule, but here the loop is who submits: no call of
                // the program is there to hear what its callback throws. Contained, and the pass goes on to what waits
                // behind (Huly QB-1246).
                qb::http::detail::contained("HTTP/3", [&] { refuse_request(std::move(ctx), std::move(refusal)); });
            } else {
                refuse_request(std::move(ctx), std::move(refusal));
            }
        };
        std::exception_ptr transition_error     = cut_short; // the submission's own exception is the one that goes on
        bool               closed_during_submit = false;
        if (_deferred_close && _read_depth == 0 && _submit_depth == 0) {
            closed_during_submit     = true;
            const std::string reason = std::move(*_deferred_close);
            _deferred_close.reset();
            try {
                // What this close ends is answered by who ran the pass: under a push of the program those failures are
                // the client's own answers, kept for its turn when a callback of this client is on the stack. Given as
                // the loop's, a push made from a callback heard the other requests' failures inside it (Huly QB-1246).
                if (reason.empty()) {
                    complete_disconnect(who == from::the_loop ? who
                                                              : from::disconnect); // the disconnect() deferred to the end of this submission
                } else {
                    close_failed_transport("HTTP/3 connection closed");
                    handle_connection_failure(reason, ended_in_flight(), who);
                    if (_auto_reconnect && has_pending_or_active_work()) {
                        connect(nullptr);
                    }
                }
            } catch (...) {
                if (!transition_error) {
                    transition_error = std::current_exception();
                }
            }
        }
        if (closed_during_submit || attempt_epoch != _connect_epoch || !_h3 || !is_connected()) {
            const FailureScope failing{_failure_callbacks}; // the request of a connection that has just ended (Huly QB-1246)
            try {
                // Submitted, it was written on its stream when the connection ended under it; its stream opened and its
                // submission cut short by an exception, bytes of it may have reached the transport before the cut --
                // either may have been processed: `connection_closed` (unsent_value()). Neither -- `unavailable` -- is an arm
                // no case reaches, nor any path by reading: nothing between the pass's test of the connection and here can end
                // it -- prepare_request() is const, qb-io's open_stream() drains nothing, the engine refuses before its drain (Huly QB-1284).
                settle("HTTP/3 connection closed during request submission", unsent_value(submitted, opened, static_cast<bool>(cut_short)));
            } catch (...) {
                if (!transition_error) {
                    transition_error = std::current_exception();
                }
            }
            if (transition_error) {
                std::rethrow_exception(transition_error);
            }
            return;
        }
        // In flight: timed from here if it was not while it waited, its timeout counted from its push (created_at). With no
        // memory to keep it there its answer would find no request: its stream is abandoned below, and the connection goes on.
        const bool kept = submitted && [&] {
            try {
                time(*ctx);
                _active_requests.hold(stream_id, ctx);
                return true;
            } catch (std::exception const &) {
                ctx->timer.reset();
                ctx->timed = false;
                if (its_own_call) {
                    cut_short              = std::current_exception();
                    thrown_at_its_own_call = true;
                    take_back(taken, own_request, own_batch); // the others its call pushed
                }
                return false;
            }
        }();
        if (!kept) [[unlikely]] {
            // The engine refused the request -- before nghttp3 took it, or after: its trailer section refused, nghttp3 holding
            // the header section and the body --, or an exception cut its submission short under a read, whose end closes the
            // connection. On a connection that stays, its stream is abandoned FIRST, the way the client cancels any request
            // (RFC 9114 section 4.1): nghttp3's write of it shut, then the QUIC stream reset, in a try of its own -- a reset
            // that threw left the request unanswered (Huly QB-1246) --; only then is the request settled. Settled first, a
            // callback of that answer that pushed ran a pass whose drain wrote what nghttp3 held of it -- the header section,
            // the body and a FIN: the request whole but its trailers -- before the reset, and its `unavailable` was untrue.
            // That way in -- nghttp3_conn_submit_trailers() refusing a request nghttp3 took -- is reached by no case: its
            // documented failures are an allocation and a section past what it can allocate (nghttp3 1.19.0), and the engine
            // is made with nghttp3's default allocator, which no seam replaces. A request refused for a field had no stream
            // opened. A submission cut short under a read -- its close deferred to the read's end -- had its stream opened:
            // `connection_closed`, as the arm above answers it (unsent_value()); the engine's refusal and the transport's
            // refusal of the stream wrote nothing: `unavailable` (Huly QB-1284). The cut under a read is held by no case:
            // the endpoint's hooks that throw into a send (its reap, a close it delivers) run at its outermost drain --
            // under a read, the read's own, once the read has returned --, so only an allocation inside the submission
            // reaches it.
            if (opened && _h3 && is_connected() && !_deferred_close) {
                _h3->shutdown_stream_write(stream_id); // nothing more of it handed out
                try {
                    reset_stream(0, stream_id, NGHTTP3_H3_REQUEST_CANCELLED);
                } catch (...) {
                    // the reset could not be written: the stream ends with its connection -- logged (Huly QB-1283)
                    qb::http::detail::contained("HTTP/3", [] { throw; }, "request stream's reset");
                }
            }
            std::exception_ptr heard_error; // what the callback of the refusal throws reaches the caller of the push, as before
            try {
                if (submitted) {
                    settle("HTTP/3 request given up: there was no memory to wait for its answer", no_memory());
                } else if (not_opened.empty()) {
                    settle(cut_short ? "HTTP/3 request submission cut short by an exception" : "Failed to submit HTTP/3 request",
                           unsent_value(false, opened, static_cast<bool>(cut_short)));
                } else {
                    settle(reason_text("HTTP/3 request stream not opened: ", not_opened),
                           unsent_value(false, opened, static_cast<bool>(cut_short)));
                }
            } catch (...) {
                heard_error = std::current_exception();
            }
            if (cut_short) {
                std::rethrow_exception(cut_short);
            }
            if (heard_error && !a_throw_is_kept) {
                // The callback of this refusal threw, under a call of the program -- under the loop it is contained
                // above. The first one leaves the pass: process_pending_requests() takes back what that call pushed,
                // then runs the pass again for the others, where what one more callback throws is dropped.
                std::rethrow_exception(heard_error);
            }
        }
    }
}

void
Client::handle_connection_success(std::string const &alpn) {
    // This side's own streams first: the control stream and the two QPACK streams, which the server's transport
    // parameters MUST allow (RFC 9114 §6.2), by the engine's one table (h3_connection::bind_own_streams()). A server whose
    // credit says it allows one or two -- or a bind that fails otherwise -- fails the connect: nothing is marked
    // connected, the connect() callbacks hear `false` once, what was queued fails `unavailable` (nothing of it was
    // written), and the connection is closed, H3_GENERAL_PROTOCOL_ERROR for that credit, H3_INTERNAL_ERROR for any other
    // failure (nothing establishes it as the server's). Nothing is left to reconnect for: one attempt per connect() or
    // push of the program. nghttp3 takes no request before the QPACK encoder stream is bound (Huly QB-1287).
    //
    // The bind's first write may end the transport under it: qb-io fails a transport whose datagram the system refuses
    // and tells its close at once, under the send (`fail_transport()`), and the close's handler fails this connect -- or
    // dials the next address. Every way the transport ends moves the endpoint's transport_epoch() first, and nothing else
    // runs under the bind: read before it and after it, a moved epoch means the attempt ended and was told by the close
    // (or will be, the close queued behind older ones). Its engine is dropped, nothing is marked, nothing told again --
    // the bind's own result says nothing of a transport that is gone --, and what the bind threw goes on as a handler's.
    const auto                         epoch = transport_epoch();
    std::unique_ptr<h3_connection>     h3;
    h3_connection::own_streams_outcome outcome;
    try {
        if (!_refusals)
            _refusals = std::make_unique<qb::http::detail::refusal_timer>([this]() noexcept { settle_refusals(); });
        h3      = std::make_unique<h3_connection>(*this, 0, h3_connection::role::client);
        outcome = h3->bind_own_streams(unidirectional_streams_left());
    } catch (std::exception const &failure) { // the engine's own making: nghttp3's allocation, or ours
        outcome = {NGHTTP3_H3_INTERNAL_ERROR, reason_text("making its HTTP/3 engine: ", failure.what()), nullptr};
    }
    if (transport_epoch() != epoch) {
        h3.reset();
        if (outcome.thrown) {
            std::rethrow_exception(outcome.thrown);
        }
        return;
    }
    if (!outcome.bound()) {
        h3.reset();
        close_failed_transport(outcome.close_code == NGHTTP3_H3_GENERAL_PROTOCOL_ERROR ? "HTTP/3 control and QPACK streams not allowed"
                                                                                       : "HTTP/3 control and QPACK streams could not be opened",
                               outcome.close_code);
        handle_connection_failure(close_reason("HTTP/3 control and QPACK streams could not be opened: ", outcome.cause),
                                  qb::http::client_errc::unavailable);
        return;
    }
    ++_connect_epoch;
    _is_connected    = true;
    _is_connecting   = false;
    _h3_ready        = true;
    _remote_shutdown = false;
    _h3              = std::move(h3);
    _connect_candidates.clear(); // the addresses of the connect() that has ended: none is left to fall back to
    _connect_next = 0;
    tell_connects(_connection_callbacks.take_all(), true, {}, from::the_loop);
    process_pending_requests();
    LOG_HTTP_INFO_PA(_client_id, "HTTP/3 connected with ALPN " << alpn);
}

void
Client::handle_connection_failure(std::string_view error, std::error_code const &in_flight, from who) {
    const FailureScope failing{_failure_callbacks};
    ++_connect_epoch;
    _is_connected    = false;
    _is_connecting   = false;
    _h3_ready        = false;
    _remote_shutdown = false;
    _h3.reset();
    _connect_candidates.clear(); // as on a connection: the connect() they were resolved for has ended
    _connect_next = 0;
    auto waited   = _connection_callbacks.take_all();
    // Retire old requests before connection callbacks can enqueue a new attempt.
    // fail_all_requests swaps its registries first, so work started by any of
    // its callbacks belongs to the next connection.
    auto callback_error = fail_all_requests(error, in_flight, who);
    if (auto thrown = tell_connects(std::move(waited), false, error, who); thrown && !callback_error) {
        callback_error = thrown;
    }
    if (callback_error) {
        std::rethrow_exception(callback_error);
    }
}

void
Client::close_failed_transport(std::string_view reason, std::uint64_t app_error_code) noexcept {
    struct CloseGuard {
        bool &flag;
        explicit CloseGuard(bool &value) noexcept
            : flag(value) {
            flag = true;
        }
        ~CloseGuard() noexcept {
            flag = false;
        }
    } guard(_closing_failed_attempt);
    // Nothing leaves this close: it ends a connection already given up, and what follows it -- the failure of what that
    // connection carried -- must run. The endpoint's close always ends -- its watchers stopped, its socket closed --
    // and then lets go on what a handler under it threw, or what its backend threw (Huly QB-1283): asked once, logged
    // here. It was asked twice when a throw left it half done, its socket open and no later connect() possible (Huly
    // QB-1246).
    qb::http::detail::contained("HTTP/3", [&] { qb::io::async::quic::endpoint::close(app_error_code, reason); }, "close of a failed transport");
}

std::exception_ptr
Client::fail_all_requests(std::string_view error, std::error_code const &in_flight, from who) {
    in_flight_requests::map_type                                           active = _active_requests.release_all();
    waiting_requests                                                       pending;
    qb::unordered_map<std::uint64_t, std::unique_ptr<BatchRequestContext>> batches;
    pending.swap(_pending_requests);
    batches.swap(_active_batches);
    // Every one of them is answered by this pass, a member of a batch with its batch: none stays timed while the
    // callbacks of the others run.
    for (auto &[id, ctx] : active) {
        (void) id;
        ctx->timer.reset();
    }
    for (auto *ctx = pending.first(); ctx != nullptr; ctx = ctx->waits_behind) {
        ctx->timer.reset();
    }
    std::exception_ptr callback_error;
    const auto         capture = [&](auto &&call) { // what `call` allocates for its answer is contained with it
        try {
            notify(_destroying, "HTTP/3", call);
        } catch (...) {
            if (!callback_error) {
                callback_error = std::current_exception();
            }
        }
    };

    // Written on its stream, a request fails with @p in_flight; queued, never written, `unavailable` -- a batch's members
    // too, each with its own: the one in flight is recorded in its batch here, the rest answered with it below (QB-1284).
    const std::error_code never_written = qb::http::client_errc::unavailable;
    for (auto &[id, ctx] : active) {
        (void) id;
        if (ctx->batch_id != 0 && ctx->batch_id != RequestContext::TAKEN_BACK) { // the latter is told nothing: give()
            if (const auto batch = batches.find(ctx->batch_id);
                batch != batches.end() && batch->second && ctx->batch_index < batch->second->responses.size()
                && (ctx->batch_index >= batch->second->completed.size() || !batch->second->completed[ctx->batch_index])) {
                ++_failed_requests;
                batch->second->responses[ctx->batch_index] = create_error_response(qb::http::status::SERVICE_UNAVAILABLE, error, in_flight);
                if (ctx->batch_index < batch->second->completed.size())
                    batch->second->completed[ctx->batch_index] = true;
            }
            continue;
        }
        ++_failed_requests;
        capture([&] { give(*ctx, create_error_response(qb::http::status::SERVICE_UNAVAILABLE, error, in_flight), who); });
    }
    while (!pending.empty()) {
        auto ctx = pending.take(*pending.first());
        if (ctx->batch_id != 0) {
            continue;
        }
        ++_failed_requests;
        capture([&] { give(*ctx, create_error_response(qb::http::status::SERVICE_UNAVAILABLE, error, never_written), who); });
    }
    for (auto &[id, batch] : batches) {
        capture([&] {
            for (std::size_t i = 0; i < batch->responses.size(); ++i) {
                if (i >= batch->completed.size() || !batch->completed[i]) {
                    ++_failed_requests;
                    batch->responses[i] = create_error_response(qb::http::status::SERVICE_UNAVAILABLE, error, never_written);
                }
            }
            tell_batch(*batch, who, id);
        });
    }
    return callback_error;
}

void
Client::let_go_of_unanswered_requests() noexcept {
    // Every table leaves the client first, whole: each swapped with an empty one, which allocates nothing. Then each
    // request is destroyed out of the table it left in, one at a time: what its callback holds may reach the client,
    // which is whole, its tables empty, and no request is destroyed inside a table. Left in them, the requests were
    // destroyed by the client's members after the destructor's body: inside the client's tables, the client going.
    in_flight_requests::map_type                                           active = _active_requests.release_all();
    waiting_requests                                                       pending;
    qb::unordered_map<std::uint64_t, std::unique_ptr<BatchRequestContext>> batches;
    pending.swap(_pending_requests);
    batches.swap(_active_batches);
    for (auto &[stream_id, ctx] : active) {
        (void) stream_id;
        const auto request = std::move(ctx); // destroyed here, out of the table
    }
    while (auto *const first = pending.first()) {
        const auto request = pending.take(*first); // destroyed here, out of the table
    }
    for (auto &[id, owned] : batches) {
        (void) id;
        const auto batch = std::move(owned); // destroyed here, out of the table
    }
    _connection_callbacks.splice_back(std::move(_deferred_connects));
    _connection_callbacks.take_all().clear();
    _destroy_answers.end_refused(); // what the client refused while its callbacks ran, or their ends
}

void
Client::fail_request(std::uint64_t stream_id, std::string_view error, qb::http::status status, std::error_code const &failure, from who) {
    auto it = _active_requests.find(stream_id);
    if (it == _active_requests.end()) {
        return;
    }
    auto ctx = _active_requests.release(it);
    ++_failed_requests;
    give(*ctx, create_error_response(status, error, failure), who);
}

void
Client::fail_pending_request(RequestContext &waits, std::string_view error, qb::http::status status, std::error_code const &failure) {
    auto ctx = _pending_requests.take(waits);
    if (!ctx) {
        return;
    }
    ++_failed_requests;
    give(*ctx, create_error_response(status, error, failure));
}

bool
Client::has_pending_or_active_work() const noexcept {
    return !_pending_requests.empty() || !_active_requests.empty() || !_active_batches.empty();
}

void
Client::arm_connect_timeout() {
    if (_destroying || _connect_timeout <= qb::duration::zero()) {
        return; // nothing is armed for a client being destroyed (Huly QB-1246)
    }
    auto       weak_self = weak_from_this();
    const auto epoch     = _connect_epoch;
    // What is left of the connect timeout: the lookup took its part (a microsecond at least: zero would arm nothing).
    const auto left = std::max(std::chrono::duration_cast<qb::duration>(_connect_deadline - std::chrono::steady_clock::now()),
                               qb::duration(std::chrono::microseconds(1)));
    qb::io::async::callback(
        [weak_self, epoch]() {
            auto self = weak_self.lock();
            if (!self || self->_connect_epoch != epoch || !self->_is_connecting || self->is_connected()) {
                return;
            }
            self->close_failed_transport("HTTP/3 connection timeout");
            self->handle_connection_failure("HTTP/3 connection timeout", qb::http::client_errc::unavailable);
        },
        left);
}

void
Client::refuse_request(std::unique_ptr<RequestContext> ctx, qb::http::Response response) {
    // The request ends here, whenever its refusal is heard: give() takes its callback, and nothing of it stays -- its
    // timer first.
    give(*ctx, std::move(response), from::the_client);
}

void
Client::time(RequestContext &ctx) {
    if (ctx.timed) {
        return;
    }
    ctx.timed = true;
    if (_destroying || ctx.timeout <= qb::duration::zero()) {
        return; // nothing is armed for a client being destroyed (Huly QB-1246)
    }
    // Owned by the request: it is stopped with the request's answer, whatever gives it (give(), refuse_request(),
    // fail_all_requests()). Armed through the loop, it stayed armed for the whole request timeout after the answer -- one
    // live watcher for every request of the last sixty seconds, at the default.
    const auto elapsed = std::chrono::duration_cast<qb::duration>(std::chrono::steady_clock::now() - ctx.created_at);
    ctx.timer.emplace(*this, ctx.request_id, elapsed < ctx.timeout ? ctx.timeout - elapsed : std::chrono::microseconds(1));
}

void
request_timer::on(qb::io::async::event::timer const &) noexcept {
    auto      &client     = _client; // read first: the request this timer belongs to, and the timer with it, may go below
    const auto request_id = _request_id;
    client.request_timed_out(request_id);
}

void
Client::request_timed_out(std::uint64_t request_id) noexcept {
    auto owner = weak_from_this().lock(); // a callback below may drop the last reference
    if (!owner) {
        return;
    }
    pay_owed_end();
    qb::http::detail::contained(
        "HTTP/3",
        [&] {
            const auto now = std::chrono::steady_clock::now();
            // The loop can wake before the steady clock reaches the deadline. Restart the one-shot timer
            // for the time left, whether the request is still queued or has acquired a stream.
            const auto due = [now](RequestContext &ctx) {
                if (ctx.timeout <= qb::duration::zero())
                    return false;
                const auto elapsed = std::chrono::duration_cast<qb::duration>(now - ctx.created_at);
                if (elapsed >= ctx.timeout)
                    return true;
                if (ctx.timer)
                    ctx.timer->setTimeout(ctx.timeout - elapsed);
                return false;
            };
            if (auto *const waits = _pending_requests.of(request_id, _step_reads.waiting)) {
                if (due(*waits)) {
                    fail_pending_request(*waits, "HTTP/3 request timeout while pending", qb::http::status::REQUEST_TIMEOUT,
                                         qb::http::client_errc::timeout);
                    process_pending_requests();
                }
                return;
            }
            ++_step_reads.timing_out;
            const auto it = _active_requests.of_request(request_id);
            if (it == _active_requests.end() || !due(*it->second))
                return;
            const auto epoch     = _connect_epoch;
            const auto stream_id = it->first;
            fail_request(stream_id, "HTTP/3 request timeout", qb::http::status::REQUEST_TIMEOUT, qb::http::client_errc::timeout);
            // The timeout callback may have connected again. A stream id belongs to just one connection.
            if (_connect_epoch != epoch)
                return;
            // Timeout aborts the in-flight request stream (RFC 9114 §4.1).
            try {
                reset_stream(0, stream_id, NGHTTP3_H3_REQUEST_CANCELLED);
            } catch (...) {
                // the reset could not be written: the stream ends with its connection, and the pass below still runs --
                // logged (Huly QB-1283)
                qb::http::detail::contained("HTTP/3", [] { throw; }, "request stream's reset");
            }
            process_pending_requests();
        },
        "timeout of a request");
}

qb::http::Response
Client::create_error_response(qb::http::status status, std::string_view message, std::error_code const &failure) noexcept {
    return qb::http::detail::made_by_the_client(status, message, failure);
}

std::uint64_t
Client::open_http3_unidirectional_stream(std::uint64_t connection_id) {
    return open_unidirectional_stream(connection_id).id();
}

void
Client::send_http3_stream_data(std::uint64_t connection_id, std::uint64_t stream_id, std::string_view data, bool fin) {
    send_stream_data(connection_id, stream_id, data, fin);
}

void
Client::on_http3_transport_refused() noexcept {
    if (_refusals)
        _refusals->refused();
}

void
Client::settle_refusals() noexcept {
    EventLifetime lifetime{*this}; // what the sends tell may let go of the client
    qb::http::detail::contained(
        "HTTP/3",
        [this] {
            if (_h3 && _h3->owes_transport())
                _h3->settle();
        },
        "output its transport had refused");
}

void
Client::extend_http3_stream_credit(std::uint64_t connection_id, std::uint64_t stream_id, std::uint64_t bytes) {
    extend_stream_credit(connection_id, stream_id, bytes);
}

void
Client::reset_http3_stream(std::uint64_t connection_id, std::uint64_t stream_id, std::uint64_t app_error_code) {
    reset_stream(connection_id, stream_id, app_error_code);
}

void
Client::stop_http3_stream(std::uint64_t connection_id, std::uint64_t stream_id, std::uint64_t app_error_code) {
    stop_stream(connection_id, stream_id, app_error_code);
}

void
Client::close_http3_connection(std::uint64_t, std::uint64_t app_error_code, std::string_view reason) {
    // nghttp3 found an error of the server's: what is in flight fails `protocol` (QB-1284). Or this side had no memory to read
    // or to write: no fault of the server's, and the program is told that.
    const bool no_room = _h3 && _h3->refused_memory();
    _closed_for        = no_room ? no_memory() : make_error_code(qb::http::client_errc::protocol);
    close(app_error_code, no_room ? std::string_view{"HTTP/3 connection ended: there was no memory to read or write on it"} : reason);
}

void
Client::on_http3_stream_acked(std::uint64_t, std::uint64_t) {}

void
Client::on_http3_stream_closed(std::uint64_t stream_id, std::uint64_t app_error_code) {
    if (_active_requests.find(stream_id) == _active_requests.end()) {
        return;
    }
    // Who ended the stream says what the request fails with (Huly QB-1284): this client's refusal of the response -- a
    // body past its limit, anything else it refused --, or the server's reset: H3_REQUEST_REJECTED says it processed
    // none of the request (RFC 9114 §4.1.1, §8.1) -- believed only where nothing of a response arrived on the stream:
    // after a response's header section the server contradicts itself, and the request fails `stream_reset` as for any
    // other code --, any other code that it may have, the code named.
    constexpr std::string_view text = "HTTP/3 stream closed before response completion";
    if (const auto own = _h3 ? _h3->refused_by_this_side(stream_id) : std::nullopt) {
        fail_request(stream_id, text, qb::http::status::BAD_GATEWAY,
                     *own ? make_error_code(qb::http::client_errc::body_limit) : make_error_code(qb::http::client_errc::protocol));
        return;
    }
    const bool begun = _h3 && _h3->response_begun(stream_id);
    fail_request(stream_id, reason_text(text, " (", h3_error_code_text(app_error_code), ")"), qb::http::status::BAD_GATEWAY,
                 app_error_code == NGHTTP3_H3_REQUEST_REJECTED && !begun ? make_error_code(qb::http::client_errc::not_processed)
                                                                         : make_error_code(qb::http::client_errc::stream_reset));
}

void
Client::on_http3_shutdown(std::uint64_t, std::uint64_t last_stream_id) {
    _remote_shutdown = true;
    // A request in flight on a stream at or above the GOAWAY's identifier was not processed and will not be (RFC 9114
    // §5.2): failed now, `not_processed` -- safe to send again --, its stream abandoned as a cancelled request's is. One
    // below it goes on to its answer. A later GOAWAY names an identifier no larger: each fails what it names, and what
    // an earlier one failed is gone already (Huly QB-1284). A LARGER one is a connection error of type H3_ID_ERROR for
    // the receiver (§5.2), and this callback does not close the connection for it: measured on nghttp3 1.19.0, the read
    // of that GOAWAY returns NGHTTP3_ERR_H3_ID_ERROR and this callback is not called -- a measurement of that version,
    // not a rule of every one --, and the connection closes on that read error as on any (h3_connection's read:
    // close_http3_connection() with H3_ID_ERROR, what is in flight failed `protocol`). Were this callback ever given a
    // larger one -- another version, or a test through ClientTestPeer -- the client fails nothing more: every request at
    // or above it is at or above the earlier, smaller one, which failed it already.
    std::vector<std::uint64_t> unprocessed;
    for (auto const &[stream_id, ctx] : _active_requests) {
        if (ctx && stream_id >= last_stream_id) {
            unprocessed.push_back(stream_id);
        }
    }
    std::sort(unprocessed.begin(), unprocessed.end());
    for (const auto stream_id : unprocessed) {
        if (_active_requests.find(stream_id) == _active_requests.end()) {
            continue; // answered under the callback of one before it
        }
        // One on whose stream a response had begun -- a header section, DATA -- has a server that contradicts itself: the
        // client claims nothing, `connection_closed`, the text saying so; `not_processed` only when nothing of a response
        // was received on the stream (Huly QB-1284).
        const bool begun = _h3 && _h3->response_begun(stream_id);
        qb::http::detail::contained(
            "HTTP/3",
            [&] {
                if (begun) {
                    fail_request(stream_id, "HTTP/3 server is shutting down (GOAWAY): a response had begun on the request's stream",
                                 qb::http::status::SERVICE_UNAVAILABLE, qb::http::client_errc::connection_closed);
                } else {
                    fail_request(stream_id, "HTTP/3 server is shutting down: the request was not processed (GOAWAY)",
                                 qb::http::status::SERVICE_UNAVAILABLE, qb::http::client_errc::not_processed);
                }
            },
            "request a GOAWAY failed");
        if (_h3 && is_connected()) {
            qb::http::detail::contained("HTTP/3", [&] { reset_stream(0, stream_id, NGHTTP3_H3_REQUEST_CANCELLED); }, "request stream's reset");
        }
    }
    // Every request that waited hears this refusal, whatever a callback throws: the loop brings it, and give() contains
    // what one throws. Thrown on, it left the others queued on a connection that takes nothing more, to be failed with
    // it under another text (Huly QB-1246).
    while (!_pending_requests.empty()) {
        auto ctx = _pending_requests.take(*_pending_requests.first());
        ++_failed_requests;
        give(*ctx, create_error_response(qb::http::status::SERVICE_UNAVAILABLE, "HTTP/3 server is shutting down",
                                         qb::http::client_errc::unavailable));
    }
}

void
Client::on_http3_response(std::uint64_t stream_id, qb::http::Response response) {
    auto it = _active_requests.find(stream_id);
    if (it == _active_requests.end()) {
        return;
    }
    response
        .parse_set_cookie_headers(); // as the HTTP/1.1 and HTTP/2 clients do; no memory for them ends the connection, and its requests are told
    auto ctx = _active_requests.release(it);
    ++_successful_requests;
    give(*ctx, std::move(response)); // called at once when nothing is owed, kept behind what is otherwise
    process_pending_requests();
}

void
Client::dispatch(qb::io::async::quic::event::connected const &ev) {
    EventLifetime lifetime{*this};
    if (ev.negotiated_alpn != "h3") {
        close_failed_transport("HTTP/3 ALPN negotiation failed");
        handle_connection_failure(reason_text("HTTP/3 ALPN negotiation failed: ", ev.negotiated_alpn), qb::http::client_errc::unavailable);
        return;
    }
    handle_connection_success(ev.negotiated_alpn);
}

void
Client::dispatch(qb::io::async::quic::event::connection_closed const &ev) {
    EventLifetime lifetime{*this};
    if (_starting_attempt) {
        _attempt_ended_at_start = true; // delivered inside the endpoint's connect(): start_attempt() reads it there, and goes on
        return;
    }
    if (_closing_failed_attempt || (_deferred_close && _deferred_close->empty())) {
        return; // the explicit close already owns notification and teardown
    }
    using qb::io::quic::disconnect_reason;
    if (_is_connecting && _connect_next < _connect_candidates.size()
        && (ev.reason == disconnect_reason::transport_error || ev.reason == disconnect_reason::idle_timeout)
        && (_connect_timeout <= qb::duration::zero() || std::chrono::steady_clock::now() < _connect_deadline)) {
        // QUIC gave this address up before its share ended -- its own handshake timeout, ten seconds unless the settings say
        // otherwise, or a datagram the network refused. That is no answer of a peer (a refusal by TLS, or by the peer, is
        // one: handshake_failed, and final): an address is left and time is left, so the next is dialled, without a word.
        // Taken as the end of the connect(), a silent first address failed it before the second was ever tried.
        next_attempt("was given up by QUIC");
        return;
    }
    const std::string_view told = ev.reason_phrase.empty() ? std::string_view{"HTTP/3 connection closed"} : std::string_view{ev.reason_phrase};
    std::string            reason;
    if (ev.error_code == 0) {
        reason = close_reason(told);
    } else {
        // The number, and what it is a number of: QUIC's transport codes and HTTP/3's share 0x0100 and up -- "(266)" is
        // H3_MISSING_SETTINGS or a TLS alert 10, unexpected_message (CRYPTO_ERROR) (Huly QB-1284). No space told: the number alone.
        const std::string_view space = close_code_space_words(ev.code_space);
        reason                       = close_reason(told, " (", qb::http::detail::digits(ev.error_code), space.empty() ? "" : ", ", space, ")");
    }
    // If a read is on the stack, this close was delivered reentrantly from a send inside
    // nghttp3_conn_read_stream2. Tearing _h3 down now would call nghttp3_conn_del mid-read
    // (UAF) and reconnect on a live-but-doomed stack. Defer: dispatch(stream_data) runs the
    // teardown + reconnect once the outermost read unwinds. First reason wins.
    if (_read_depth > 0 || _submit_depth > 0) {
        if (!_deferred_close) {
            _deferred_close = std::move(reason);
        }
        return;
    }
    // endpoint has marked its state closed, but its socket and watchers are
    // still attached. Retire them before failure callbacks may start a retry.
    close_failed_transport("HTTP/3 connection closed");
    handle_connection_failure(reason, ended_in_flight());
    if (_auto_reconnect && has_pending_or_active_work()) {
        connect(nullptr);
    }
}

void
Client::dispatch(qb::io::async::quic::event::stream_data const &ev) {
    if (!_h3) {
        return;
    }
    if (_deferred_close && _deferred_close->empty() && _read_depth == 0 && _submit_depth == 0) {
        // An explicit close is notifying -- nothing else leaves its mark with no read or submission on the stack --, and a
        // loop pumped from one of its callbacks delivers what its connection still carried: it goes with that connection.
        // Read, it would complete the close from inside the close (Huly QB-1246).
        return;
    }
    EventLifetime lifetime{*this};
    // Guard the read: a response callback reached from nghttp3_conn_read_stream2 can
    // reentrantly fail the connection (see _read_depth in client.h). While the read is on
    // the stack the teardown is deferred; run it here, after the outermost read unwinds and
    // the stack (including nghttp3's own frames) is clear. The RAII guard restores _read_depth
    // on EVERY exit — including an exception escaping read_stream — so a throw can never wedge
    // the counter ≥1 and permanently freeze the deferral / reconnect.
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
    const auto finish_deferred_close = [this] {
        if (_read_depth != 0 || _submit_depth != 0 || !_deferred_close) {
            return;
        }
        const std::string reason = std::move(*_deferred_close);
        _deferred_close.reset();
        if (reason.empty()) {
            complete_disconnect(); // explicit intent: fail once and close after nghttp3 unwinds
            return;
        }
        close_failed_transport("HTTP/3 connection closed");
        try {
            handle_connection_failure(reason, ended_in_flight());
        } catch (...) {
            start_deferred_connect();
            throw;
        }
        if (_auto_reconnect && has_pending_or_active_work()) {
            connect(nullptr);
        }
        start_deferred_connect(); // a connect() asked while this close was deferred: the teardown has completed
    };
    try {
        DepthGuard guard(_read_depth);
        _h3->read_stream(ev.id, ev.payload, ev.fin);
    } catch (...) {
        // A read cut short by an exception -- an allocation, as the engine's callbacks contain their own -- still completes
        // the close it deferred: left pending, its mark would keep every later disconnect() out (Huly QB-1246).
        try {
            finish_deferred_close();
        } catch (...) {
            // what a callback of that close throws: the read's own exception is the one that goes on
        }
        throw;
    }
    finish_deferred_close();
}

void
Client::dispatch(qb::io::async::quic::event::stream_data_acked const &ev) {
    if (_h3) {
        EventLifetime lifetime{*this};
        _h3->add_ack_offset(ev.id, ev.bytes);
    }
}

void
Client::dispatch(qb::io::async::quic::event::stream_limit_raised const &ev) {
    // The server's credit of bidirectional streams -- its initial one, told after `connected`, or a MAX_STREAMS -- raised:
    // what waited for it is submitted now (Huly QB-1284). Its own control and QPACK streams are unidirectional.
    if (ev.direction != qb::io::quic::stream_direction::bidirectional) {
        return;
    }
    EventLifetime lifetime{*this};
    process_pending_requests();
}

void
Client::dispatch(qb::io::async::quic::event::peer_stop_sending const &ev) {
    // The server's STOP_SENDING on a request stream, at its receipt (Huly QB-1284): it reads no more of the request --
    // its early answer to an upload, H3_NO_ERROR (RFC 9114 §4.1.1) --, which is no failure. The rest of the body is given
    // up -- nghttp3 hands nothing more of it --, the request stays in flight, and its answer is read to its end and
    // delivered ("Clients MUST NOT discard complete responses"). The body's copy goes with the stream's state, at its
    // close, as ever. Any other stream: as before.
    EventLifetime lifetime{*this};
    if ((ev.id & 0x3u) == 0 && _h3 && _active_requests.find(ev.id) != _active_requests.end()) {
        _h3->shutdown_stream_write(ev.id);
    } else if (_h3) {
        static_cast<void>(_h3->own_critical_stream_stopped(ev.id)); // its control or QPACK stream: 0x0104 (Huly QB-1287)
    }
}

void
Client::dispatch(qb::io::async::quic::event::stream_closed const &ev) {
    EventLifetime lifetime{*this};
    const bool    held = _active_requests.find(ev.id) != _active_requests.end();
    on_http3_stream_closed(ev.id, ev.error_code);
    // nghttp3 frees a stream only when told, and the request, the response and the body copy kept
    // beside it go with it: until 3.2 nobody told it, and a long-lived connection kept every
    // exchange it had ever made. The engine reports the close back through
    // on_http3_stream_closed(), which by then finds the request already settled.
    if (_h3) {
        _h3->close_stream(ev.id, ev.error_code);
    }
    if (held) {
        // A request this close failed -- a stream the server reset or closed, a response past the client's body limit
        // -- frees a stream: what waited for it is submitted now, as after a response. There was no pass, and under a
        // stream limit of 1 the request behind heard its own 408 without having been sent. The client's own resets take
        // their request out of the registry first -- a cancellation, a timeout, what a push that throws takes back
        // (withdraw()) -- and find nothing here (Huly QB-1246).
        process_pending_requests();
    }
}

qb::http::async::awaiter<ConnectResult>
Client::connect() {
    auto weak_self = weak_from_this();
    return qb::http::async::make_awaiter<ConnectResult>([weak_self](std::function<void(ConnectResult &&)> complete) mutable {
        auto self = weak_self.lock();
        if (!self) {
            complete(ConnectResult{false, "HTTP/3 client no longer available"});
            return;
        }
        if (self->_failure_callbacks > 0 || (self->_deferred_close && (self->_read_depth > 0 || self->_deferred_close->empty()))) {
            // Awaited from a callback of a close or of a failure, it answers at once. connect(callback) queues the attempt for
            // the end of a close, which cannot come before the callback returns; and a failure runs its callbacks inside the
            // endpoint's dispatch, which delivers an attempt's `connected` only once it has returned. A coroutine blocked on
            // either there -- run_sync() pumps the loop until it completes -- waited for ever (Huly QB-1246).
            // An answer the client gives by itself, as a refusal: kept for the client's turn, a callback being on the stack,
            // behind whatever is owed. The loop run_sync() runs hears it.
            self->answer_by_itself([complete]() mutable { complete(ConnectResult{false, "HTTP/3 connection is closing"}); });
            return;
        }
        // The callback answers every outcome, a refusal included. The one that never calls it -- by a client being
        // destroyed -- cannot come from here: such a client is not locked above.
        static_cast<void>(
            self->connect([complete = std::move(complete)](bool ok, std::string const &error) mutable { complete(ConnectResult{ok, error}); }));
    });
}

qb::http::async::awaiter<qb::http::Response>
Client::push_request(qb::http::Request request) {
    auto weak_self = weak_from_this();
    return qb::http::async::make_awaiter<qb::http::Response>(
        [weak_self, req = std::move(request)](std::function<void(qb::http::Response &&)> complete) mutable {
            auto self = weak_self.lock();
            if (!self) {
                qb::http::Response response;
                response.status() = qb::http::status::SERVICE_UNAVAILABLE;
                response.body()   = "HTTP/3 client no longer available";
                response.failure  = qb::http::client_errc::unavailable;
                complete(std::move(response));
                return;
            }
            if (self->_failure_callbacks > 0 || (self->_deferred_close && (self->_read_depth > 0 || self->_deferred_close->empty()))) {
                // Awaited from a callback of a close or of a failure, it is answered at once, as the coroutine connect() is
                // there: the callback form queues the request behind an attempt whose `connected` the endpoint delivers only
                // once its dispatch has returned, and a coroutine blocked on it -- run_sync() -- waited for that attempt's
                // connect timeout, or for the request's (Huly QB-1246).
                ++self->_total_requests;
                ++self->_failed_requests;
                // An answer the client gives by itself, as a refusal: kept for the client's turn, a callback being on the stack.
                self->answer_by_itself([complete, response = self->create_error_response(
                                                      qb::http::status::SERVICE_UNAVAILABLE, "HTTP/3 connection is closing",
                                                      qb::http::client_errc::unavailable)]() mutable { complete(std::move(response)); });
                return;
            }
            // The callback answers every outcome, a refusal by the pending bound included (push_request returns false then,
            // its 503 delivered or owed its turn). The one push that never calls its callback -- from inside an answer the
            // destructor's close delivers -- cannot come from here: a client being destroyed is not locked above.
            static_cast<void>(self->push_request(
                std::move(req), [complete = std::move(complete)](qb::http::Response response) mutable { complete(std::move(response)); }));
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
                    return create_error_response(qb::http::status::SERVICE_UNAVAILABLE, "HTTP/3 client no longer available",
                                                 qb::http::client_errc::unavailable);
                }));
                return;
            }
            if (self->_failure_callbacks > 0 || (self->_deferred_close && (self->_read_depth > 0 || self->_deferred_close->empty()))) {
                self->_total_requests += reqs.size(); // as the single request, above
                self->_failed_requests += reqs.size();
                auto closing = qb::http::detail::answer_each(reqs.size(), [] {
                    return create_error_response(qb::http::status::SERVICE_UNAVAILABLE, "HTTP/3 connection is closing",
                                                 qb::http::client_errc::unavailable);
                });
                self->answer_by_itself([complete, closing = std::move(closing)]() mutable { complete(std::move(closing)); });
                return;
            }
            static_cast<void>(
                self->push_requests(std::move(reqs), [complete = std::move(complete)](std::vector<qb::http::Response> responses) mutable {
                    complete(std::move(responses));
                }));
        });
}

std::shared_ptr<Client>
make_client(std::string const &base_uri) {
    return std::make_shared<Client>(base_uri);
}

std::shared_ptr<Client>
make_client(qb::io::uri const &uri) {
    return std::make_shared<Client>(uri);
}

void
Client::in_flight_requests::hold(std::uint64_t const stream_id, std::unique_ptr<RequestContext> &context) {
    const auto [held, added] = _by_stream.emplace(stream_id, nullptr);
    if (!added) {
        return; // as the registry always took one in: a stream that holds a request keeps it
    }
    try {
        _stream_of[context->request_id] = stream_id;
    } catch (...) {
        _by_stream.erase(held); // nothing is held on that stream, and the index says so
        throw;
    }
    held->second = std::move(context);
}

std::unique_ptr<RequestContext>
Client::in_flight_requests::release(iterator const it) noexcept {
    auto context = std::move(it->second);
    if (context) {
        if (const auto indexed = _stream_of.find(context->request_id); indexed != _stream_of.end() && indexed->second == it->first) {
            _stream_of.erase(indexed);
        }
    }
    _by_stream.erase(it);
    return context;
}

void
Client::waiting_requests::push_back(std::unique_ptr<RequestContext> context) {
    RequestContext *const pushed = context.get();
    if (!_by_id.emplace(pushed->request_id, std::move(context)).second) {
        return; // an id names one request: none is given twice (Client::_next_request_id)
    }
    pushed->waits_ahead  = _last;
    pushed->waits_behind = nullptr;
    if (_last != nullptr) {
        _last->waits_behind = pushed;
    } else {
        _first = pushed;
    }
    _last = pushed;
}

RequestContext *
Client::waiting_requests::of(request_id const id, std::uint64_t &reads) noexcept {
    const auto waits = _by_id.find(id);
    if (waits == _by_id.end()) {
        return nullptr;
    }
    ++reads;
    return waits->second.get();
}

std::unique_ptr<RequestContext>
Client::waiting_requests::take(RequestContext &context) noexcept {
    const auto owned = _by_id.find(context.request_id);
    if (owned == _by_id.end() || owned->second.get() != &context) {
        return nullptr; // it does not wait here
    }
    auto taken = std::move(owned->second);
    _by_id.erase(owned);
    if (context.waits_ahead != nullptr) {
        context.waits_ahead->waits_behind = context.waits_behind;
    } else {
        _first = context.waits_behind;
    }
    if (context.waits_behind != nullptr) {
        context.waits_behind->waits_ahead = context.waits_ahead;
    } else {
        _last = context.waits_ahead;
    }
    context.waits_ahead  = nullptr;
    context.waits_behind = nullptr;
    return taken;
}

void
Client::waiting_requests::swap(waiting_requests &other) noexcept {
    _by_id.swap(other._by_id);
    std::swap(_first, other._first);
    std::swap(_last, other._last);
}

Client::in_flight_requests::map_type
Client::in_flight_requests::release_all() noexcept {
    // Both leave with their storage: emptied in place, the index kept every slot it grew to, read again at each close.
    decltype(_stream_of) index;
    index.swap(_stream_of);
    map_type all;
    all.swap(_by_stream);
    return all;
}

Client::in_flight_requests::iterator
Client::in_flight_requests::of_request(request_id const id) {
    const auto indexed = _stream_of.find(id);
    if (indexed == _stream_of.end()) {
        return _by_stream.end();
    }
    const auto it = _by_stream.find(indexed->second);
    return it != _by_stream.end() && it->second && it->second->request_id == id ? it : _by_stream.end();
}

} // namespace qb::http3
