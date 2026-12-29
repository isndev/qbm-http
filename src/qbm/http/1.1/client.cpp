/**
 * @file qbm/http/1.1/client.cpp
 * @brief Implementation of the persistent HTTP/1.1 client.
 *
 * Contains the out-of-line definitions for `qb::http1::Client` (connection lifecycle, request queueing/dispatch, timeout and
 * reconnection handling, batch coordination, and the coroutine awaiter factories) together with the private
 * `connection<Transport>` adapter that bridges the client to qb-io's asynchronous TCP/TLS transports.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include "./client.h"

#include <chrono>
#include <cstddef>
#include <stdexcept>
#include <utility>

#include <qb/io/async/tcp/connector.h>
#include <qb/io/transport/tcp.h>
#ifdef QB_HAS_SSL
#include <qb/io/transport/stcp.h>
#endif

#include "../detail/client_callback.h"
#include "../headers.h"
#include "../origin.h"
#include "../utility.h"
#include "./http.h"

namespace qb::http1 {

using qb::http::detail::call_and_end; // a callback heard once, ended inside its call (Huly QB-1284)
using qb::http::detail::logged_error_text;
using qb::http::detail::reason_text;
namespace {

/// The failure of an attempt to connect that there was no memory to start.
constexpr std::string_view NO_MEMORY_TO_CONNECT = "There was no memory to start a connection";

/// Asks for no memory: the request it is read for is out of the client already (Huly QB-1284).
[[nodiscard]] bool
has_connection_close(qb::http::Response const &response) noexcept {
    auto it = response.headers().find("Connection");
    if (it == response.headers().end()) {
        return false;
    }
    for (auto const &value : it->second) {
        for (std::string_view rest = value;;) {
            const auto comma = rest.find(',');
            if (qb::http::utility::iequals(qb::http::utility::trim_http_whitespace(rest.substr(0, comma)), "close")) {
                return true;
            }
            if (comma == std::string_view::npos) {
                break;
            }
            rest.remove_prefix(comma + 1);
        }
    }
    return false;
}

} // namespace

template <typename Transport>
class Client::connection final
    : public connection_base
    , public qb::io::async::tcp::client<connection<Transport>, Transport>
    , public qb::io::use<connection<Transport>>::timeout {
    using base_t = qb::io::async::tcp::client<connection<Transport>, Transport>;
    Client               &_owner;
    qb::http::method      _active_method = qb::http::method::GET;
    std::size_t           _ahead         = 0; ///< bytes_written() once all queued ahead of the active request has left: past it, its own octets
    std::shared_ptr<bool> _alive         = std::make_shared<bool>(true);

public:
    using http_protocol = qb::protocol::http::client<connection<Transport>>;

    /// Typed protocol handle, captured from switch_protocol so on(disconnected) can flush a close-delimited response body (no
    /// Content-Length / Transfer-Encoding) that the parser buffered until EOF. Owned by the io base's protocol list; not freed here.
    http_protocol *_http_protocol = nullptr;

    explicit connection(Client &owner)
        : _owner(owner) {
        _http_protocol = this->template switch_protocol<http_protocol>(*this);
        this->setTimeout(qb::duration::zero());
        this->set_max_message_size(std::numeric_limits<std::size_t>::max()); // the parser bounds a response, by its body limit
    }

    ~connection() override {
        *_alive = false;
    }

    [[nodiscard]] bool
    http1_response_body_forbidden() const noexcept {
        return _active_method == qb::http::Method::HEAD;
    }
    /// Protocol hook: whether a request waits for a response: an octet of it has left (Huly QB-1471). A 32-bit count wraps.
    [[nodiscard]] bool
    http1_response_awaited() const noexcept {
        return _owner._active_request != nullptr && static_cast<std::ptrdiff_t>(this->bytes_written() - _ahead) > 0;
    }
    /// Protocol hook: octets came while none does. The connection is retired; what waits by then goes over another.
    /// @return Whether they answer the first request of the connection all the same: no response is before them, and what the
    ///         server says as it accepts one (a 503) it would say to the next, without end. Each connection answers one at least.
    [[nodiscard]] bool
    http1_unasked_octets() noexcept {
        if (_owner._active_request && _ahead == 0) {
            _retired_after = true;
            return true;
        }
        this->out().reset(); // the pass that reads them writes what is queued, retired or not: a request put back leaves once
        _owner.put_back_unsent();
        _owner.retire_connection();
        if (!_owner._intentional_disconnect) {
            _owner.serve_queue();
        }
        return false;
    }
    [[nodiscard]] bool
    octets_wait() const noexcept override {
#ifdef _WIN32
        constexpr int look = MSG_PEEK; // Winsock has no flag for a read that does not wait: a socket of the loop never does
#else
        constexpr int look = MSG_PEEK | MSG_DONTWAIT;
#endif
        char octet;
        return qb::io::socket::recv(this->transport().native_handle(), &octet, 1, look) > 0; // the end of the stream is no octet
    }
    /// Protocol hook: the limits of the next response -- the defaults, the body's this client's (defined below; Huly QB-1248).
    [[nodiscard]] qb::http::request_limits http_request_limits() const noexcept;

    void
    connect(qb::io::uri const &uri, qb::duration timeout, bool verify_peer) override {
        auto alive = std::weak_ptr<bool>(_alive);
        qb::io::async::tcp::connect<typename Transport::transport_io_type>(
            uri,
            [this, alive](auto &&socket, std::error_code const &code) {
                auto guard = alive.lock();
                if (!guard || !*guard) {
                    return;
                }
                // The connect's error, typed: no slot of the thread is read (Huly QB-1284).
                auto const failed = socket.is_open() ? qb::http::detail::failed_connect{} : qb::http::detail::failed_connect_of(socket, code);
                auto       owner_guard = _owner.weak_from_this().lock();
                if (!socket.is_open()) {
                    _owner.handle_connection_failure(failed.error
                                                         ? reason_text("Connection failed: ", logged_error_text(failed.error, failed.message))
                                                         : reason_text("Connection failed"),
                                                     qb::http::client_errc::unavailable);
                    return;
                }
                this->transport() = std::forward<decltype(socket)>(socket);
                this->start();
                _owner.handle_connection_success(); // no limit runs from here but a request's: send() arms it (Huly QB-1369)
            },
            timeout, verify_peer);
    }

    void
    disconnect() override {
        // Retiring an attempt invalidates its asynchronous connect completion,
        // even while the old connection must remain alive until dispatch returns.
        *_alive = false;
        this->setTimeout(qb::duration::zero());
        this->base_t::disconnect(1);
    }

    void
    send(qb::http::Request request, qb::duration timeout) override {
        _active_method = request.method();
#ifdef QB_HAS_COMPRESSION
        try {
            if (request.has_header("Content-Encoding")) {
                request.body().compress(request.header("Content-Encoding"));
            }
        } catch (std::exception const &e) {
            _owner.fail_unsent_request(e); // a body it cannot code
            return;
        }
#else
        request.remove_header("Content-Encoding");
#endif
        const std::size_t queued = this->out().size();
        _ahead                   = this->bytes_written() + queued;
        try {
            *this << request;
            if (timeout > qb::duration::zero()) {
                // Copying, coding and serializing also spent time. Zero would disable the timer.
                timeout = _owner.request_remaining(*_owner._active_request);
                if (timeout <= qb::duration::zero()) {
                    _owner.handle_timeout();
                    return;
                }
            }
            this->setTimeout(timeout);
        } catch (std::exception const &e) { // a request it cannot write: what was put of it is taken back, the connection serves on
            if (this->out().size() > queued) {
                this->out().free_back(this->out().size() - queued);
            }
            _owner.fail_unsent_request(e);
        }
    }

    [[nodiscard]] bool
    is_open() const noexcept override {
        return this->transport().is_open();
    }

    void
    on(typename http_protocol::response response) {
        const auto status = response.status().code();
        if (status >= 100 && status < 200 && status != 101) [[unlikely]] {
            // RFC 9110 section 15.2: the active request, its deadline and queue await the final response. An interim response of a
            // version other than 1.1 that names a Transfer-Encoding has faulty framing (RFC 9112 §6.1): remembered for the final one.
            _retired_after =
                _retired_after || (response.has_header("Transfer-Encoding") && !(response.major_version > 0 && response.minor_version > 0));
            return;
        }
        if (status == 101) [[unlikely]]
            return _owner.handle_switched_protocols(std::move(response)); // HTTP/1.1 ends at a 101 on its connection (QB-1248)
        if (std::exchange(_retired_after, false)) [[unlikely]] {          // such a connection is retired after it
            response.keep_alive = false;
            if (!http1_response_awaited()) {
                this->out().reset(); // answered before it left: it is not written
            }
        }
        auto owner_guard = _owner.weak_from_this().lock();
        this->setTimeout(qb::duration::zero());
#ifdef QB_HAS_COMPRESSION
        try {
            if (response.has_header("Content-Encoding")) {
                response.body().uncompress(response.header("Content-Encoding"), _owner.max_body_size());
            }
        } catch (std::exception const &e) {
            const bool no_room = qb::http::detail::refused_memory(e); // e is read before anything here asks for more
            response.status()  = qb::http::status::BAD_GATEWAY;       // the client cannot take the server's response (QB-1284)
            response.failure = no_room ? std::make_error_code(std::errc::not_enough_memory) : make_error_code(qb::http::client_errc::protocol);
            try {
                response.body() = std::string_view(no_room ? "There was no memory to decode the response" : e.what());
            } catch (std::exception const &) {
                response.body().clear();
            }
        }
#endif
        // Octets may be left behind the response: over TLS in the next record, over TCP where a read takes no more at once.
        _owner._next =
            this->transport().is_secure() || this->in().size() >= QB_DEFAULT_READ_BUFFER_SIZE ? next_request::looks : next_request::goes;
        _owner.handle_response(std::move(response));
        if (_owner._next == next_request::looks) {
            _owner._next = next_request::goes; // no request was there to write
        } else if (_owner._next == next_request::waits) {
            _owner._next = next_request::asked; // here, not as it began to wait: whoever runs that turn, this delivery is over
            if (!_owner.ask_turn()) {
                _owner.write_what_waits(); // no memory to ask it: it goes now, rather than never
            }
        }
    }

    void
    on(qb::io::async::event::timeout const &) {
        auto owner_guard = _owner.weak_from_this().lock();
        if (_owner._active_request) {
            const auto left = _owner.request_remaining(*_owner._active_request);
            if (left > qb::duration::zero()) {
                this->setTimeout(left);
                return;
            }
        }
        _owner.handle_timeout();
    }

    void
    on(qb::io::async::event::disconnected const &event) {
        auto owner_guard = _owner.weak_from_this().lock();
        if (_owner._deferred_connection_reset) {
            return;
        }
        // A close-delimited response (no Content-Length, no Transfer-Encoding) is framed by the connection close: deliver its
        // buffered body NOW, before the disconnect tears the active request down. flush_eof dispatches through on(response) ->
        // handle_response, completing the request, so handle_disconnected below then finds nothing to fail. No-op otherwise.
        // Only the peer's CLEAN close ends such a body (ends_cleanly()): any other end -- a cap qb-io enforced, a protocol error,
        // a reset, the loop's kill, a TLS close with no close_notify -- cut it, and the request fails below (Huly QB-1066, QB-1284).
        if (_http_protocol && _http_protocol->ends_cleanly(event, _owner._truncation_ok)) {
            _http_protocol->flush_eof();
        }
        const auto cut = _http_protocol ? _http_protocol->cut_of(event, _owner._truncation_ok) : typename http_protocol::cut{};
        if (!cut.text.empty()) {
            // The server is still sending what this client refused: the peer to reset. Closed at once -- a linger of zero,
            // read by the dispose() this handler runs under -- not handed to the loop to be read for linger() (Huly QB-1270).
            this->set_linger(qb::duration::zero());
        }
        // A cut names its bound or its end, once retired (QB-1248), and fails with its error (QB-1284).
        _owner.handle_disconnected(event.reason, cut.text, event.error_code, cut.failure, event.message);
    }

    void
    on(qb::io::async::event::dispose const &) {}

    /// The final response's connection is not kept: an interim one had faulty framing (QB-1248), or it came before its request left (QB-1471).
    bool _retired_after = false;
};

class Client::callback_scope {
    Client &_client;

public:
    explicit callback_scope(Client &client)
        : _client(client) {
        _client.enter_user_callback();
    }

    ~callback_scope() {
        _client.leave_user_callback();
    }
};

/// The share that keeps a client alive to the end of the loop turn, as the closure the deferred queue owns (Huly
/// QB-1246). It is counted while it is queued -- from its construction until it runs, or is destroyed unrun when the
/// queue is dropped --, so the client knows whether one still stands between it and its destruction: a loop turn run
/// from a callback drains it while that callback is on the stack (leave_user_callback()). Copies count each for
/// itself, a moved-from one for nothing: std::function may make either.
class Client::tick_hold {
    std::shared_ptr<Client> _self;

public:
    explicit tick_hold(std::shared_ptr<Client> self) noexcept
        : _self(std::move(self)) {
        ++_self->_holds_queued;
    }
    tick_hold(tick_hold const &other) noexcept
        : _self(other._self) {
        if (_self) {
            ++_self->_holds_queued;
        }
    }
    tick_hold(tick_hold &&other) noexcept
        : _self(std::move(other._self)) {}
    tick_hold &operator=(tick_hold const &) = delete;
    ~tick_hold() {
        if (_self) {
            --_self->_holds_queued; // dropped unrun; the share goes after it, and the client with it when it was the last
        }
    }

    void
    operator()() {
        auto self = std::move(_self); // run: no longer queued, and released when this returns
        --self->_holds_queued;
        self->reset_deferred_connection_if_ready();
    }
};

struct Client::failure_cohort {
    std::unique_ptr<RequestContext>                     active;
    qb::http::detail::waiting_line<RequestContext>      pending;
    qb::http::detail::callable_list<ConnectionCallback> callbacks;
};

template <typename Fn>
void
Client::call_now(Fn &&fn) noexcept {
    // The client lives to the end of the call: a callback may run the loop -- which runs the hold its entry queued, the
    // one share this call had on some paths (a connect() on a connected client, a refusal answered inside a push) -- and
    // then drop the last reference. The end of the scope below ran on a destroyed client (Huly QB-1246).
    auto           owner = weak_from_this().lock();
    callback_scope scope(*this);
    qb::http::detail::contained("HTTP/1.1", std::forward<Fn>(fn));
}

template <typename Fn>
void
Client::within_a_call(Fn &&fn) noexcept {
    auto owner = weak_from_this().lock(); // as above
    ++_callback_depth;
    qb::http::detail::contained("HTTP/1.1", std::forward<Fn>(fn));
    leave_user_callback(); // asks for the hold a callback leaves if none is queued
}

template <typename Callback>
void
Client::keep(Callback &place, Callback &callback) noexcept {
    ++_callback_depth;
    place = std::move(callback);
    if (_deferred_connection_reset) [[unlikely]] {
        leave_user_callback(); // the program's code disconnected: a hold sees to what it retired
    } else {
        --_callback_depth;
    }
}

template <typename Make>
void
Client::give(RequestContext &ctx, Make &&make, from who) noexcept {
    ctx.timer.reset(); // first: an answered request leaves nothing armed (Huly QB-1246)
    if (given_now(who)) [[likely]] {
        // As call_and_end(), the response made where the callback takes it: its closure ends inside the call.
        call_now([&] { std::exchange(ctx.callback, nullptr)(std::forward<Make>(make)()); });
        return;
    }
    // Behind what is owed: the request ends here, its callback and its answer wait for the client's turn. Kept inside a
    // call, the callback taken before its response is made: what ends of the closure ends here, the program's code.
    within_a_call([&] {
        owe([callback = std::exchange(ctx.callback, nullptr), response = std::forward<Make>(make)()]() mutable {
            call_and_end(callback, std::move(response));
        });
    });
}

Client::Client(std::string const &base_uri)
    : Client(qb::io::uri(base_uri)) {}

Client::Client(qb::io::uri const &uri) {
    initialize_from_uri(uri);
}

Client::~Client() {
    qb::http::detail::assert_not_destroyed_by_its_callback(_callback_depth);
    // The destruction contract of the three HTTP clients (Huly QB-1246): every request in flight or queued hears once, every
    // connect() still waiting hears `false` once -- disconnect() below answers both --, and from `_destroying` on nothing is
    // accepted, armed or connected: a request pushed from one of those callbacks is answered inside its push, a connect()
    // refused by its return value alone. A client with static storage is destroyed after its thread's event loop, where a
    // timer asked of the loop stops the process.
    _destroying = true;
    // What is still owed its turn is heard here, once, in order and before this end: each entry at the same level, so a
    // push its callback makes is answered inside that push, as from any callback the destructor runs.
    while (!_owed.empty()) {
        auto answer = std::move(_owed.front());
        _owed.pop_front();
        ++_owed_heard;
        call_now([&] { call_and_end(answer); });
    }
    try {
        disconnect();
    } catch (...) {
        // An allocation the close makes for itself failed -- its callbacks are contained --: nothing leaves a destructor.
    }
    let_go_of_unanswered_requests(); // what the close could not answer: out of the tables, the client still whole
}

void
Client::let_go_of_unanswered_requests() noexcept {
    // An allocation failed: each request, each batch, each connect() still held ends unheard, out of its table, and so does
    // every callback refused meanwhile. The end of what one holds may still push or connect (Huly QB-1284). Nothing here
    // asks for memory.
    {
        const auto request = std::move(_active_request);
    }
    while (!_pending_requests.empty()) {
        const auto request = _pending_requests.take_first();
    }
    qb::unordered_map<std::uint64_t, std::unique_ptr<BatchRequestContext>> batches;
    batches.swap(_active_batches);
    for (auto &[id, owned] : batches) {
        (void) id;
        const auto batch = std::move(owned);
    }
    _connection_callbacks.take_all().clear();
    _destroy_answers.end_refused();
}

void
Client::initialize_from_uri(qb::io::uri const &uri) {
#ifdef QB_HAS_SSL
    if (!qb::http::origin::scheme_eq(uri.scheme(), "http") && !qb::http::origin::scheme_eq(uri.scheme(), "https")) {
        throw std::invalid_argument("HTTP/1.1 client base URI must use http or https");
    }
#else
    if (!qb::http::origin::scheme_eq(uri.scheme(), "http")) {
        throw std::invalid_argument("HTTP/1.1 client base URI must use http when QB_HAS_SSL is disabled");
    }
#endif
    if (uri.host().empty()) {
        throw std::invalid_argument("HTTP/1.1 client base URI is missing a host");
    }
    _base_uri = uri;
    _host     = qb::http::host_header_value(_base_uri);
    create_connection();
}

void
Client::create_connection() {
#ifdef QB_HAS_SSL
    if (qb::http::origin::scheme_eq(_base_uri.scheme(), "https")) {
        _connection = std::make_unique<connection<qb::io::transport::stcp>>(*this);
    } else {
        _connection = std::make_unique<connection<qb::io::transport::tcp>>(*this);
    }
#else
    _connection = std::make_unique<connection<qb::io::transport::tcp>>(*this);
#endif
}

bool
Client::connect(ConnectionCallback callback) {
    if (_destroying) {
        // Refused, by the return value alone: the callback of a connect() a client being destroyed refuses is never called (QB-1246)
        _destroy_answers.refuse(callback);
        return false;
    }
    if (_is_connected) {
        tell_connect(callback, true, "", from::the_client); // contained, as every callback of this client (Huly QB-1246)
        return true;
    }
    const auto owner = weak_from_this().lock(); // to the end of the call: see push_request()
    if (!owner) {
        // No shared owner to connect for: refused, and its callback told so, once, as in 3.3.0 (Huly QB-1284).
        tell_connect(callback, false, "HTTP/1.1 client no longer available", from::the_client);
        return false;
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
    if (_is_connecting) {
        if (place) {
            _connection_callbacks.push_back(std::move(place));
            return true;
        }
        return false;
    }
    const auto *const waits = place ? _connection_callbacks.push_back(std::move(place)) : nullptr;
    _intentional_disconnect = false;
    _is_connecting          = true;
    _attempt_timeout        = _connect_timeout;
    _connect_started_at     = std::chrono::steady_clock::now();
    try {
        if (_deferred_connection_reset) {
            if (_attempt_timeout > qb::duration::zero())
                _retirement_timer.emplace(*this, _attempt_timeout);
            // The request is accepted, but the old protocol/dispose dispatch may
            // still be on the stack. Deferred cleanup starts this connection intent.
            see_the_retirement_through();
            return true;
        }
        dial();
    } catch (...) {
        // Nothing connects: the next call dials, and this one's callback ends unheard (Huly QB-1284).
        _retirement_timer.reset();
        _is_connecting = false;
        within_a_call([&] { static_cast<void>(_connection_callbacks.take(waits)); });
        throw;
    }
    return true;
}

qb::http::async::awaiter<ConnectResult>
Client::connect() {
    auto weak_self = weak_from_this();
    return qb::http::async::make_awaiter<ConnectResult>([weak_self](std::function<void(ConnectResult &&)> complete) mutable {
        auto self = weak_self.lock();
        if (!self) {
            complete(ConnectResult{false, reason_text("HTTP/1.1 client no longer available")});
            return;
        }
        if (self->_deferred_connection_reset && self->_callback_depth > 0) {
            // Awaited from a callback of a close -- the connection retired, its callbacks running --, it answers at once.
            // connect(callback) queues the attempt until those callbacks have unwound: a coroutine blocked on it there --
            // run_sync() pumps the loop until it completes -- waited for ever (Huly QB-1246).
            // An answer the client gives by itself, as a refusal: kept for the client's turn, a callback being on the stack,
            // behind whatever is owed. The loop run_sync() runs hears it.
            self->answer_by_itself([complete]() mutable { complete(ConnectResult{false, reason_text("HTTP/1.1 connection is closing")}); });
            return;
        }
        // The callback answers every outcome, a refusal included. The one that never calls it -- by a client being
        // destroyed -- cannot come from here: such a client is not locked above.
        static_cast<void>(self->connect(
            [complete = std::move(complete)](bool ok, std::string const &err) mutable { complete(ConnectResult{ok, reason_text(err)}); }));
    });
}

void
Client::disconnect() {
    auto       self_guard    = weak_from_this().lock();
    const bool defer_cleanup = _callback_depth != 0;
    auto       cohort        = detach_failure_cohort(true);
    _intentional_disconnect  = true;
    retire_connection(defer_cleanup);
    // What this close ends is answered by the client itself, as a cancellation is: the program asked for it. Inside the
    // call only with no callback of this client on the stack and nothing owed; on the client's turn otherwise. Given as
    // the loop's answers, a callback that called disconnect() heard them inside that call: one that also pushed its
    // request back was called from inside its own disconnect(), a hundred deep, and ten requests that each reset the
    // connection and retried cost 1023 calls inside one (Huly QB-1246; 3.3.0 did the same).
    fail_retired_requests(cohort, "Connection closed", qb::http::status::SERVICE_UNAVAILABLE, "Connection closed",
                          qb::http::status::SERVICE_UNAVAILABLE, from::the_client, qb::http::client_errc::connection_closed,
                          qb::http::client_errc::unavailable);
    if (!defer_cleanup) {
        reset_deferred_connection_if_ready();
    }
}

void
Client::ensure_absolute_uri(qb::http::Request &request) {
    if (!request.uri().host().empty()) {
        return;
    }
    std::string absolute = std::string(_base_uri.scheme()) + "://" + std::string(_base_uri.host());
    if (!_base_uri.port().empty()) {
        absolute.push_back(':');
        absolute += _base_uri.port();
    }
    absolute += request.uri().path().empty() ? "/" : std::string(request.uri().path());
    if (!request.uri().encoded_queries().empty()) {
        absolute.push_back('?');
        absolute += request.uri().encoded_queries();
    }
    request.uri() = qb::io::uri(std::move(absolute));
}

std::optional<qb::http::Response>
Client::prepare_request(qb::http::Request &request) {
    // A target the serializer refuses where it writes it is refused here, where it is pushed, as on the two other clients
    // and by the same check: a query with SP, a control byte or DEL -- it was refused only once its turn to be written
    // came, a connection made for it --, and a URI that failed to parse: made absolute below, it named another resource
    // than the one asked for, and was sent (Huly QB-1246).
    if (const char *why = qb::http::detail::unsendable_target(request.uri())) {
        return create_error_response(qb::http::status::BAD_REQUEST, reason_text("HTTP/1.1 request URI cannot be sent: ", why),
                                     qb::http::client_errc::refused);
    }
    ensure_absolute_uri(request);
    // Kept, and read by nothing (Huly QB-1284): the constructor refuses a base with no host, and ensure_absolute_uri() gives
    // a request with none the base's.
    if (request.uri().host().empty()) {
        return create_error_response(qb::http::status::BAD_REQUEST, "HTTP/1.1 request URI is missing a host", qb::http::client_errc::refused);
    }
    if (!qb::http::origin::same(request.uri(), _base_uri)) {
        return create_error_response(qb::http::status::BAD_REQUEST, "HTTP/1.1 persistent client only accepts same-origin requests",
                                     qb::http::client_errc::refused);
    }
    if (!request.has_header("Host")) {
        request.set_header("Host", _host);
    }
    if (!request.has_header("User-Agent")) {
        request.set_header("User-Agent", std::string(qb::http::default_user_agent));
    }
    if (!request.has_header("Accept-Encoding")) {
        request.set_header("Accept-Encoding", qb::http::accept_encoding());
    }
    return std::nullopt;
}

// The requests this client holds, waiting and in flight, against set_max_pending_requests().
bool
Client::at_the_bound() const noexcept {
    return _pending_requests.size() + (_active_request ? 1u : 0u) >= _max_pending_requests;
}

qb::http::Response
Client::refused_at_the_bound() {
    return create_error_response(qb::http::status::SERVICE_UNAVAILABLE, "HTTP/1.1 client pending request limit reached",
                                 qb::http::client_errc::unavailable);
}

std::optional<qb::http::Response>
Client::refusal_of(qb::http::Request &request, bool &past_the_bound) {
    if (auto error = prepare_request(request)) {
        return error;
    }
    if (at_the_bound()) {
        past_the_bound = true;
        return refused_at_the_bound();
    }
    if (!_auto_reconnect && !_is_connecting && !can_send()) {
        // Nothing will connect for it: refused here, before it is queued and before anything is armed for it. Queued first,
        // it failed with the queue -- inside this push, or a turn later -- and left the timer of its wait behind, one for
        // each push of a callback that pushes back at every failure (Huly QB-1246).
        return create_error_response(qb::http::status::SERVICE_UNAVAILABLE, "HTTP/1.1 client is not connected",
                                     qb::http::client_errc::unavailable);
    }
    return std::nullopt;
}

qb::http::Response
Client::refusal_while_destroying() {
    return create_error_response(qb::http::status::SERVICE_UNAVAILABLE,
                                 _auto_reconnect ? "HTTP/1.1 client no longer available" : "HTTP/1.1 client is not connected",
                                 qb::http::client_errc::unavailable);
}

bool
Client::push_request(qb::http::Request request, ResponseCallback callback) {
    if (!callback) {
        return false;
    }
    ++_total_requests;
    if (_destroying) { // pushed from a callback the destructor runs: answered here, never queued, nothing armed (Huly QB-1246)
        ++_failed_requests;
        if (_destroy_answers.answering()) {
            // Pushed from inside the answer of such a push: refused by the return value alone, as connect() is, and its callback
            // destroyed unheard. There is no later turn to hear it on, and answered here a callback that always pushes again
            // was called from inside its own push without end. Put aside, it ends with the outermost answer.
            _destroy_answers.refuse(callback);
            return false;
        }
        const qb::http::detail::destruction_answers::answer answering{_destroy_answers};
        call_now([&] { call_and_end(callback, refusal_while_destroying()); });
        return true;
    }
    bool past_the_bound = false;
    if (auto error = refusal_of(request, past_the_bound)) {
        ++_failed_requests;
        answer_by_itself(callback, std::move(*error));
        return !past_the_bound;
    }
    // Moved, a callable of the program may run the program's code (keep()). It may let go of the last owner of this client,
    // which lives to the end of the call: its request is then answered by the client's end. It may push: that request is
    // before this one in the queue, so this one's number and instant are read after it (Huly QB-1284).
    const auto owner   = weak_from_this().lock();
    auto       context = std::unique_ptr<RequestContext>(new RequestContext{
        .request_id = 0, .request = std::move(request), .callback = {}, .created_at = {}, .timeout = _request_timeout, .timer = {}
    });
    keep(context->callback, callback);
    if (at_the_bound()) { // a request it pushed took the last place
        ++_failed_requests;
        answer_by_itself(context->callback, refused_at_the_bound());
        return false;
    }
    const auto request_id = _next_request_id++;
    context->request_id   = request_id;
    context->created_at   = std::chrono::steady_clock::now();
    _pending_requests.push_back(std::move(context));
    bool rests = false;
    try {
        process_pending_requests();
        // Timed here only while it waits: sent, its connection times it; refused where it is sent, nothing is left to time.
        rests = arm_pending_timeout(request_id) || (_active_request && _active_request->request_id == request_id);
    } catch (...) {
        if (withdraw_request(request_id)) {
            throw; // its one outcome (Huly QB-1284)
        }
        serve_queue(); // answered inside this push: that was its outcome, and what else waits goes on
    }
    if (!rests && callback) {
        within_a_call([&] { callback = nullptr; }); // answered inside this push: a copy the move above left ends inside a call too
    }
    return true;
}

qb::http::async::awaiter<qb::http::Response>
Client::push_request(qb::http::Request request) {
    auto weak_self = weak_from_this();
    return qb::http::async::make_awaiter<qb::http::Response>(
        [weak_self, req = std::move(request)](std::function<void(qb::http::Response &&)> complete) mutable {
            auto self = weak_self.lock();
            if (!self) {
                complete(create_error_response(qb::http::status::SERVICE_UNAVAILABLE, "HTTP/1.1 client no longer available",
                                               qb::http::client_errc::unavailable));
                return;
            }
            if (self->_deferred_connection_reset && self->_callback_depth > 0) {
                // Awaited from a callback of a close, it is answered at once, as the coroutine connect() is there: the callback
                // form queues the request for the next connection, which cannot start before that callback returns, and a
                // coroutine blocked on it -- run_sync() -- waited for its request timeout (Huly QB-1246).
                ++self->_total_requests;
                ++self->_failed_requests;
                // An answer the client gives by itself, as a refusal: kept for the client's turn, a callback being on the stack.
                self->answer_by_itself([complete, response = self->create_error_response(
                                                      qb::http::status::SERVICE_UNAVAILABLE, "HTTP/1.1 connection is closing",
                                                      qb::http::client_errc::unavailable)]() mutable { complete(std::move(response)); });
                return;
            }
            // The callback answers every outcome. The one push that never calls its callback -- from inside an answer the
            // destructor's close delivers -- cannot come from here: a client being destroyed is not locked above.
            static_cast<void>(self->push_request(
                std::move(req), [complete = std::move(complete)](qb::http::Response response) mutable { complete(std::move(response)); }));
        });
}

bool
Client::push_requests(std::vector<qb::http::Request> requests, BatchResponseCallback callback) {
    if (!callback) {
        return requests.empty(); // nothing to send and nobody to tell is no refusal, as on the two other clients
    }
    if (_destroying) {
        // As a request pushed from a callback the destructor runs: every member answered here, the batch's callback called once,
        // and refused by the return value alone from inside that answer -- an empty batch too, which had no end there.
        _total_requests += requests.size();
        _failed_requests += requests.size();
        if (_destroy_answers.answering()) {
            _destroy_answers.refuse(callback);
            return false;
        }
        const qb::http::detail::destruction_answers::answer answering{_destroy_answers};
        call_now([&] { call_and_end(callback, qb::http::detail::answer_each(requests.size(), [&] { return refusal_while_destroying(); })); });
        return true;
    }
    if (requests.empty()) {
        answer_by_itself(callback, std::vector<qb::http::Response>{});
        return true;
    }
    const auto  owner    = weak_from_this().lock(); // as push_request()
    const auto  batch_id = _next_batch_id++;
    auto        created  = std::make_unique<BatchRequestContext>();
    auto *const batch    = created.get();
    keep(batch->callback, callback);
    batch->responses.resize(requests.size());
    // Its members follow one another in the queue, under ids that do: nothing of the program runs until the last is there.
    // What this call throws takes the batch back whole: a request of it no pass sends later, its callback ended unheard
    // (withdraw_batch(), Huly QB-1284).
    const auto first      = _next_request_id;
    bool       queued_all = true;
    _active_batches.emplace(batch_id, std::move(created));
    try {
        for (std::size_t i = 0; i < requests.size(); ++i) {
            ++_total_requests;
            bool past_the_bound = false;
            if (auto error = refusal_of(requests[i], past_the_bound)) {
                ++_failed_requests;
                batch->responses[i] = std::move(*error);
                ++batch->completed_count;
                queued_all = queued_all && !past_the_bound;
                continue;
            }
            _pending_requests.push_back(std::unique_ptr<RequestContext>(new RequestContext{
                .request_id = _next_request_id,
                .request    = std::move(requests[i]),
                .callback   = [this, batch_id,
                               index = i](qb::http::Response response) { batch_member_answered(batch_id, index, std::move(response)); },
                .created_at = std::chrono::steady_clock::now(),
                .timeout    = _request_timeout,
                .timer      = {}
            }));
            ++_next_request_id;
        }
    } catch (...) {
        withdraw_batch(batch_id, first, _next_request_id);
        throw;
    }
    if (const auto end = _next_request_id; first != end) {
        try {
            process_pending_requests();
            time_waiting(first, end); // as push_request() times its own: what has come to rest in the queue
        } catch (...) {
            if (withdraw_batch(batch_id, first, end)) {
                throw;
            }
            serve_queue(); // answered inside this push, as push_request() there
        }
    } else { // every member refused where it is pushed: one refusal, answered as a single request's is
        const auto registered = _active_batches.find(batch_id);
        const auto refused    = std::move(registered->second); // out of the registry before the program hears
        _active_batches.erase(registered);
        answer_by_itself(refused->callback, std::move(refused->responses));
    }
    if (callback && _active_batches.find(batch_id) == _active_batches.end()) {
        within_a_call([&] { callback = nullptr; }); // answered inside this push, as push_request() there
    }
    return queued_all;
}

void
Client::batch_member_answered(std::uint64_t batch_id, std::size_t index, qb::http::Response &&response) {
    const auto it = _active_batches.find(batch_id);
    if (it == _active_batches.end()) {
        return; // withdrawn: a member that was sent already
    }
    auto &batch            = *it->second;
    batch.responses[index] = std::move(response);
    if (++batch.completed_count == batch.responses.size()) {
        // The entry is retired before the program hears: its callback, called or ended, can push another batch or
        // disconnect (Huly QB-1284).
        const auto done = std::move(it->second);
        _active_batches.erase(it);
        call_now([&] { call_and_end(done->callback, std::move(done->responses)); });
    }
}

bool
Client::withdraw_request(std::uint64_t request_id) noexcept {
    // The queue is in the order of the ids: behind it waits only what a callback pushed since.
    for (auto *waits = _pending_requests.last(); waits != nullptr && waits->request_id >= request_id; waits = waits->waits_ahead) {
        if (waits->request_id == request_id) {
            ++_failed_requests;
            const auto owner   = weak_from_this().lock(); // the end of its callback may drop the last reference
            auto       request = _pending_requests.take(*waits);
            within_a_call([&] { request.reset(); }); // unheard: its closure's end is the program's code
            return true;
        }
    }
    return false;
}

bool
Client::withdraw_batch(std::uint64_t batch_id, std::uint64_t first, std::uint64_t end) noexcept {
    const auto owner = weak_from_this().lock(); // the end of its callback may drop the last reference
    for (auto *waits = _pending_requests.last(); waits != nullptr && waits->request_id >= first;) {
        auto &queued = *waits;
        waits        = queued.waits_ahead;
        if (queued.request_id < end) {
            ++_failed_requests;
            const auto member = _pending_requests.take(queued);
        }
    }
    const auto registered = _active_batches.find(batch_id);
    if (registered == _active_batches.end()) {
        return false;
    }
    auto batch = std::move(registered->second);
    _active_batches.erase(registered);
    within_a_call([&] { batch.reset(); }); // unheard: its closure's end is the program's code
    return true;
}

qb::http::async::awaiter<std::vector<qb::http::Response>>
Client::push_requests(std::vector<qb::http::Request> requests) {
    auto weak_self = weak_from_this();
    return qb::http::async::make_awaiter<std::vector<qb::http::Response>>(
        [weak_self, reqs = std::move(requests)](std::function<void(std::vector<qb::http::Response> &&)> complete) mutable {
            auto self = weak_self.lock();
            if (!self) {
                complete(qb::http::detail::answer_each(reqs.size(), [] {
                    return create_error_response(qb::http::status::SERVICE_UNAVAILABLE, "HTTP/1.1 client no longer available",
                                                 qb::http::client_errc::unavailable);
                }));
                return;
            }
            if (self->_deferred_connection_reset && self->_callback_depth > 0) { // as the single request, above
                self->_total_requests += reqs.size();
                self->_failed_requests += reqs.size();
                auto closing = qb::http::detail::answer_each(reqs.size(), [] {
                    return create_error_response(qb::http::status::SERVICE_UNAVAILABLE, "HTTP/1.1 connection is closing",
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

qb::duration
Client::request_remaining(RequestContext const &request) const noexcept {
    if (request.timeout <= qb::duration::zero())
        return qb::duration::zero();
    const auto elapsed = std::chrono::duration_cast<qb::duration>(std::chrono::steady_clock::now() - request.created_at);
    return elapsed < request.timeout ? request.timeout - elapsed : qb::duration::zero();
}

void
Client::process_pending_requests() {
    if (_active_request || _pending_requests.empty()) {
        return;
    }
    if (!_is_connected || !_connection || !_connection->is_open()) {
        // An explicitly accepted connect owns these requests even when automatic
        // reconnect is disabled, including an intent waiting behind retirement.
        if (_is_connecting) {
            see_the_retirement_through();
            return;
        }
        if (!_auto_reconnect) {
            // push_request() refuses such a request itself; a queue reaches here when a callback of the close that kept it
            // for reconnection turned automatic reconnection off (Huly QB-1284)
            fail_all_requests("HTTP/1.1 client is not connected", qb::http::status::SERVICE_UNAVAILABLE, qb::http::client_errc::unavailable);
            return;
        }
        if (!connect(nullptr)) {
            fail_all_requests("HTTP/1.1 client no longer available", qb::http::status::SERVICE_UNAVAILABLE, qb::http::client_errc::unavailable);
        }
        return;
    }
    // A response or a connect can release the queue before the loop delivers its timers.
    qb::duration remaining{};
    while (_pending_requests.first()->timeout > qb::duration::zero()) {
        remaining = request_remaining(*_pending_requests.first());
        if (remaining > qb::duration::zero())
            break;
        auto expired = _pending_requests.take_first();
        ++_failed_requests;
        // Answered by the client itself: reached from a callback that pushes, the next one due waits for the client's turn.
        // Heard there, a queue all due ran its callbacks one inside the other (Huly QB-1368).
        give(
            *expired,
            [&] {
                return create_error_response(qb::http::status::REQUEST_TIMEOUT, "HTTP/1.1 request timeout while pending",
                                             qb::http::client_errc::timeout);
            },
            from::the_client);
        // The callback may have sent the next request or closed this connection.
        if (_active_request || _pending_requests.empty() || !can_send())
            return;
    }
    if (next_waits()) {
        return;
    }
    _active_request = _pending_requests.take_first();
    _active_request->timer.reset();
    try {
        _connection->send(_active_request->request, remaining);
    } catch (std::exception const &e) { // no memory for the copy it is sent from: a request it cannot write, as in send()
        fail_unsent_request(e);
    }
    if (!_active_request) {
        process_pending_requests();
    }
}

// A request written inside the delivery of an answer leaves in the pass that read it, before the loop reads again: a response the
// server had sent behind that answer was then read as the request's own (Huly QB-1471). With octets waiting on the socket it is
// written at the tail of the turn: the pass that follows reads them first. A TLS session ticket ends nothing: it leaves there.
bool
Client::next_waits() noexcept {
    if (_next == next_request::looks) {
        _next = _connection->octets_wait() ? next_request::waits : next_request::goes;
    }
    return _next != next_request::goes;
}

void
Client::write_what_waits() noexcept {
    _next = next_request::goes;
    serve_queue();
}

void
Client::put_back_unsent() noexcept {
    if (!_active_request) {
        return;
    }
    _pending_requests.push_front(std::move(_active_request));
    try {
        time_waiting(*_pending_requests.first());
    } catch (...) {
        // No memory for its timer: its deadline is read again as it is sent.
    }
}

void
Client::serve_queue() noexcept {
    try {
        process_pending_requests();
    } catch (...) {
        not_connected();
    }
}

void
Client::not_connected() noexcept {
    auto self_guard = weak_from_this().lock();
    auto cohort     = detach_failure_cohort(true);
    fail_retired_requests(cohort, NO_MEMORY_TO_CONNECT, qb::http::status::BAD_GATEWAY, NO_MEMORY_TO_CONNECT,
                          qb::http::status::SERVICE_UNAVAILABLE, from::the_loop, qb::http::client_errc::connection_closed,
                          qb::http::client_errc::unavailable);
}

void
Client::hold_through_current_tick() {
    auto self = weak_from_this().lock();
    if (!self) {
        return; // no owner, nothing to hold: ~Client, or a client built without make_client() -- hence the owner, not `_destroying`
    }
    // Defer to the tail of this loop turn (not a magic 1µs timer): once the current
    // user callback has fully unwound, reset the deferred connection and drop the
    // self-hold. defer() runs after the dispatch, never inline.
    //
    // The self-hold lives in the CLOSURE, not in a member. That is the whole point: a
    // deferred callback is not guaranteed to run. `listener::clear()` drops the pending
    // queue outright, and a caller that simply stops turning the loop after its last
    // callback (three cases in tests/system/http1/http1-client.cpp do exactly that, and
    // it is legitimate — the client's contract does not promise another turn) leaves it
    // queued forever. A `std::shared_ptr<Client>` member released only by that callback
    // is therefore a self-referential cycle that nothing collects: the Client, its
    // connection, and the protocol `switch_protocol()` allocated all leak. LeakSanitizer
    // named it precisely — 15 blocks, every one of them *Indirect*, no Direct leak at all,
    // which is the signature of a cycle whose only inbound pointer is its own.
    //
    // Owned by the closure, both endings reclaim it: the callback runs and the closure is
    // destroyed, or the closure is destroyed unrun when the queue is dropped. It also
    // makes the hold provably sufficient — the Client cannot expire before the callback,
    // so there is no lock()-or-give-up path left to reason about.
    qb::io::async::defer(tick_hold{std::move(self)});
}

bool
Client::can_send() const noexcept {
    return _is_connected && _connection && _connection->is_open();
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
Client::owe(Answer answer) noexcept {
    // Its own memory first, asked before it is moved there: a std::function takes a closure by value and asks after, so a
    // failure ended the closure unheard.
    std::shared_ptr<Answer> kept;
    try {
        kept = std::make_shared<Answer>(std::move(answer));
        _owed.push_back([kept] { (*kept)(); });
    } catch (...) {
        call_now([&] { kept ? (*kept)() : answer(); }); // no room to keep it (an allocation): heard now, never lost
        return;
    }
    if (!ask_turn()) {
        _owed.pop_back(); // no turn could be asked either, and nothing else is due to ask one: heard now, as above
        call_now([&] { (*kept)(); });
    }
}

bool
Client::ask_turn() noexcept {
    if (_turn_asked) {
        return true;
    }
    try {
        // A task of its own, not the hold of a callback: several holds can be queued for one loop turn, and each one
        // hearing what is owed heard, in one turn, what the callbacks of the one before had pushed.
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
Client::answer_by_itself(std::function<void()> answer) {
    if (given_now(from::the_client)) {
        call_now([&] { call_and_end(answer); }); // ended inside the call: its closure's end is the program's code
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
    if (given_now(from::the_client)) {
        call_now([&] { call_and_end(callback, std::move(answer)); });
        return;
    }
    within_a_call([&] {
        owe([callback = std::exchange(callback, nullptr), answer = std::move(answer)]() mutable { call_and_end(callback, std::move(answer)); });
    });
}

void
Client::tell_connect(ConnectionCallback &callback, bool ok, std::string const &error, from who) noexcept {
    if (!callback) {
        return;
    }
    if (given_now(who)) {
        call_now([&] { call_and_end(callback, ok, error); });
        return;
    }
    // Kept inside a call as well: a copy of the closure that a move leaves behind ends here, and its end is the program's.
    within_a_call([&] {
        owe([ok, error = reason_text(error), callback = std::exchange(callback, nullptr)]() mutable { call_and_end(callback, ok, error); });
    });
}

void
Client::run_turn() noexcept {
    _turn_asked = false;
    // Those owed as this turn starts, oldest first: what their callbacks push is kept for the next turn (a callback of
    // this client is on the stack while one runs). Counted, not taken out: a turn the loop runs under one of them -- a
    // loop turn its callback runs -- hears the rest, and this one then finds its count reached. The caller holds the
    // client: an answer may drop the last reference.
    for (const auto end = _owed_heard + _owed.size(); _owed_heard < end && !_owed.empty();) {
        auto answer = std::move(_owed.front());
        _owed.pop_front();
        ++_owed_heard;
        call_now([&] { call_and_end(answer); }); // ended inside the call, where what its closure's end pushes is kept
    }
    // What was kept meanwhile has asked its own turn: nothing stays owed that no turn was asked for (owe()).
    if (_next == next_request::asked) {
        write_what_waits();
    }
}

void
Client::enter_user_callback() noexcept {
    ++_callback_depth;
    try {
        hold_through_current_tick();
    } catch (...) {
        // An allocation failed: call_now() holds the client to the end of this callback, and leave_user_callback(), which
        // finds no hold queued, asks for one again. Let out, it ended the process: call_now() is noexcept (Huly QB-1284).
    }
}

void
Client::leave_user_callback() noexcept {
    if (_callback_depth && --_callback_depth == 0 && _holds_queued == 0) [[unlikely]] {
        // A pump the callback ran -- run_sync() of a coroutine, a loop turn of its own -- drained the hold its entry queued
        // while the callback was still on the stack: that hold gave up a retirement it found under a callback, and it no
        // longer keeps this client. One more, now that no callback is: for the retirement, and for the client itself --
        // on a connection that is kept, a callback that then dropped the last reference destroyed the client, and its
        // connection with it, under that connection's own read pass (Huly QB-1246).
        try {
            hold_through_current_tick();
        } catch (...) {
            // An allocation failed: the retirement waits for the hold of the next callback.
        }
    }
}

qb::duration
Client::connect_remaining() const noexcept {
    if (_attempt_timeout <= qb::duration::zero())
        return qb::duration::zero();
    const auto elapsed = std::chrono::duration_cast<qb::duration>(std::chrono::steady_clock::now() - _connect_started_at);
    return elapsed < _attempt_timeout ? _attempt_timeout - elapsed : qb::duration::zero();
}

void
Client::dial() {
    if (!_connection || !_connection->is_open())
        create_connection();
    const auto remaining = connect_remaining();
    if (_attempt_timeout > qb::duration::zero() && remaining == qb::duration::zero()) {
        handle_connection_failure("Connection timeout", qb::http::client_errc::unavailable);
        return;
    }
    _connection->connect(_base_uri, remaining, _verify_peer);
}

void
Client::retirement_timer::on(qb::io::async::event::timer const &) noexcept {
    client.retirement_tick(); // the tick may destroy this timer
}

void
Client::retirement_tick() noexcept {
    const auto owner = weak_from_this().lock();
    if (!owner || !_retirement_timer)
        return;
    const auto remaining = connect_remaining();
    if (remaining > qb::duration::zero()) {
        _retirement_timer->setTimeout(remaining);
        return;
    }
    // Leave the retiring dispatch in place. A callback can start a new wait on it.
    _retirement_timer.reset();
    _is_connecting = false;
    auto cohort    = detach_failure_cohort(true);
    fail_retired_requests(cohort, "Connection timeout", qb::http::status::BAD_GATEWAY, "Connection timeout",
                          qb::http::status::SERVICE_UNAVAILABLE, from::the_loop, qb::http::client_errc::unavailable,
                          qb::http::client_errc::unavailable);
}

void
Client::reset_deferred_connection_if_ready() noexcept {
    if (_callback_depth || !_deferred_connection_reset) {
        return;
    }
    const bool start_connection = _is_connecting;
    _connection.reset();
    _deferred_connection_reset = false;
    if (start_connection) {
        _retirement_timer.reset();
        try {
            dial();
        } catch (...) {
            _is_connecting = false;
            not_connected();
        }
    } else if (!_intentional_disconnect) {
        serve_queue(); // a backstop: every close settles its queue inside itself, so nothing is left here to fail (QB-1246)
    }
}

void
Client::see_the_retirement_through() {
    if (_deferred_connection_reset && _holds_queued == 0 && _callback_depth == 0) [[unlikely]] {
        hold_through_current_tick(); // under a callback, leave_user_callback() asks it
    }
}

void
Client::retire_connection(bool defer_cleanup) noexcept {
    _retirement_timer.reset();
    _is_connected  = false;
    _is_connecting = false;
    _next          = next_request::goes; // what waited to be read ends with its connection
    if (_deferred_connection_reset) {
        return;
    }
    _deferred_connection_reset = true;
    if (_connection) {
        _connection->disconnect();
    }
    if (defer_cleanup) {
        try {
            hold_through_current_tick();
        } catch (...) {
            // No memory for it: the hold of the next callback, or the next request, sees the retirement through.
        }
    }
}

Client::failure_cohort
Client::detach_failure_cohort(bool fail_pending) noexcept {
    failure_cohort cohort{std::move(_active_request), {}, {}};
    if (fail_pending) {
        while (!_pending_requests.empty()) {
            auto request = _pending_requests.take_first();
            request->timer.reset(); // each is answered by this close: none waits any more, whatever its callbacks run
            cohort.pending.push_back(std::move(request));
        }
    }
    cohort.callbacks.splice_back(std::move(_connection_callbacks));
    return cohort;
}

void
Client::fail_retired_requests(failure_cohort &cohort, std::string_view error, qb::http::status active_status, std::string_view pending_error,
                              qb::http::status pending_status, from who, std::error_code const &failure,
                              std::error_code const &pending_failure) noexcept {
    // The active request fails with @p failure, what ended its connection. A queued one was never written: it fails
    // @p pending_failure, `client_errc::unavailable` whatever ended the connection before it -- a TLS handshake refused
    // included: the value tells an application whether a request may have reached the server --, its text naming that
    // end for people (QB-1284).
    while (const auto waited = cohort.callbacks.take_first()) {
        tell_connect(waited->callable, false, reason_text(error), who);
    }
    if (cohort.active) {
        auto ctx = std::move(cohort.active);
        ++_failed_requests;
        give(*ctx, [&] { return create_error_response(active_status, error, failure); }, who);
    }
    while (!cohort.pending.empty()) {
        const auto ctx = cohort.pending.take_first();
        ++_failed_requests;
        give(*ctx, [&] { return create_error_response(pending_status, pending_error, pending_failure); }, who);
    }
}

bool
Client::arm_pending_timeout(std::uint64_t request_id) {
    // Still in the queue: its last request, unless a callback of the push queued behind it.
    for (auto *queued = _pending_requests.last(); queued != nullptr && queued->request_id >= request_id; queued = queued->waits_ahead) {
        if (queued->request_id == request_id) {
            time_waiting(*queued);
            return true;
        }
    }
    return false; // sent or answered already
}

void
Client::time_waiting(std::uint64_t first, std::uint64_t end) {
    RequestContext *from = nullptr;
    for (auto *queued = _pending_requests.last(); queued != nullptr && queued->request_id >= first; queued = queued->waits_ahead) {
        from = queued;
    }
    for (; from != nullptr && from->request_id < end; from = from->waits_behind) {
        time_waiting(*from);
    }
}

void
Client::time_waiting(RequestContext &queued) {
    if (_destroying || queued.timeout <= qb::duration::zero()) {
        return; // nothing is armed for a client being destroyed: after its thread's loop a timer stops the process (Huly QB-1246)
    }
    if (queued.timer || weak_from_this().expired()) {
        return; // timed already; or no owner the timer could act for
    }
    // Owned by the request: it goes with it, when it is sent or answered (give()). Armed through the loop it stayed armed
    // for the whole request timeout whatever became of the request -- one live watcher a request that waited.
    const auto remaining = request_remaining(queued);
    // Already due during admission: dispatch on the next turn, outside the queue walk.
    queued.timer.emplace(*this, queued.request_id, remaining > qb::duration::zero() ? remaining : std::chrono::microseconds(1));
}

void
pending_timer::on(qb::io::async::event::timer const &) noexcept {
    auto      &client     = _client; // read first: the request this timer belongs to, and the timer with it, go below
    const auto request_id = _request_id;
    client.pending_timed_out(request_id);
}

void
Client::pending_timed_out(std::uint64_t request_id) noexcept {
    auto owner = weak_from_this().lock(); // a callback below may drop the last reference
    if (!owner)
        return;
    for (auto *queued = _pending_requests.first(); queued; queued = queued->waits_behind) {
        if (queued->request_id != request_id)
            continue;
        if (!queued->timer)
            return;
        // The loop can wake before the steady clock reaches the deadline.
        if (const auto left = request_remaining(*queued); left > qb::duration::zero()) {
            queued->timer->setTimeout(left);
            return;
        }
        const auto ctx = _pending_requests.take(*queued);
        ++_failed_requests;
        give(*ctx, [&] {
            return create_error_response(qb::http::status::REQUEST_TIMEOUT, "HTTP/1.1 request timeout while pending",
                                         qb::http::client_errc::timeout);
        });
        serve_queue();
        return;
    }
}

void
Client::handle_connection_success() noexcept {
    if (_deferred_connection_reset) {
        return;
    }
    if (_attempt_timeout > qb::duration::zero() && connect_remaining() == qb::duration::zero()) {
        handle_connection_failure("Connection timeout", qb::http::client_errc::unavailable);
        return;
    }
    auto self_guard         = weak_from_this().lock();
    _is_connected           = true;
    _is_connecting          = false;
    _intentional_disconnect = false;
    auto callbacks          = _connection_callbacks.take_all();
    while (const auto waited = callbacks.take_first()) {
        tell_connect(waited->callable, true, "", from::the_loop);
    }
    if (_intentional_disconnect) {
        return;
    }
    serve_queue();
}

void
Client::handle_connection_failure(std::string_view error, std::error_code const &failure) noexcept {
    if (_deferred_connection_reset) {
        return;
    }
    auto self_guard = weak_from_this().lock();
    auto cohort     = detach_failure_cohort(true);
    retire_connection();
    // No request is active on a connection that never opened -- process_pending_requests() makes one active only on an
    // open connection, the one place `_active_request` is assigned --: every request this fails was never written, and
    // fails @p failure, `unavailable` at every call, its cause named in @p error (Huly QB-1284).
    fail_retired_requests(cohort, error, qb::http::status::BAD_GATEWAY, error, qb::http::status::SERVICE_UNAVAILABLE, from::the_loop, failure,
                          failure);
}

void
Client::handle_response(qb::http::Response response) noexcept {
    auto self_guard = weak_from_this().lock();
    if (!_active_request) {
        return;
    }
    if (_active_request->timeout > qb::duration::zero() && request_remaining(*_active_request) == qb::duration::zero()) {
        handle_timeout();
        return;
    }
    auto       ctx        = std::move(_active_request);
    const bool keep_alive = response.keep_alive && !has_connection_close(response);
    if (response.failure)
        ++_failed_requests;
    else
        ++_successful_requests;
    if (keep_alive) {
        give(*ctx, [&] { return std::move(response); });
        if (!_intentional_disconnect) {
            serve_queue();
        }
        return;
    }
    // Availability and retirement are published before user code can submit the next request; neither the transport nor
    // the parser on this stack is replaced here. The queue is settled inside this close, the connection still retired --
    // a connection asked for it with automatic reconnection, failed without --, never by the reset the loop's deferred
    // queue runs later: no close is under way there, and a connect() awaited from a callback could not complete (QB-1246).
    retire_connection();
    give(*ctx, [&] { return std::move(response); });
    if (!_intentional_disconnect) {
        serve_queue();
    }
}

void
Client::handle_timeout() noexcept {
    if (_active_request && _active_request->timeout <= qb::duration::zero())
        return;
    if (_deferred_connection_reset) {
        return;
    }
    if (_is_connecting && !_is_connected) {
        // Read by nothing (Huly QB-1284): a connection's timeout is off until a request is sent on it, once this client is
        // connected; a retired connection's is disarmed by its disconnect(). The connect's deadline is qb-io's, failed
        // through handle_connection_failure(), `unavailable`.
        handle_connection_failure("Connection timeout", qb::http::client_errc::unavailable);
        return;
    }
    auto self_guard = weak_from_this().lock();
    auto cohort     = detach_failure_cohort(!_auto_reconnect);
    retire_connection();
    fail_retired_requests(cohort, "Request timeout", qb::http::status::GATEWAY_TIMEOUT, "Connection lost",
                          qb::http::status::SERVICE_UNAVAILABLE, from::the_loop, qb::http::client_errc::timeout,
                          qb::http::client_errc::unavailable);
    if (!_intentional_disconnect) {
        serve_queue(); // the queue kept for reconnection, settled inside the close: a callback may have ended that (QB-1246)
    }
}

void
Client::handle_disconnected(int reason, std::string_view cut, std::error_code const &system_error, std::error_code const &failure,
                            std::string_view message) noexcept {
    if (_deferred_connection_reset) {
        return;
    }
    // A connection that ended with an error is named by it (Huly QB-1284): "Connection lost: Connection reset by peer".
    auto       self_guard = weak_from_this().lock();
    const auto lost       = std::string_view(_intentional_disconnect || reason != 0 ? "Connection closed" : "Connection lost");
    const auto why_lost   = system_error ? reason_text(": ", logged_error_text(system_error, message)) : std::string();
    const auto error      = !cut.empty() ? reason_text(cut) : reason_text(lost, why_lost);
    // A queued request was never written: "Connection lost", and the error that ended the connection when there is one.
    const auto ended  = reason_text("Connection lost", why_lost);
    auto       cohort = detach_failure_cohort(!_auto_reconnect);
    // Retired before any callback, a cut response's included: what one pushes is for the next connection, never this one (QB-1248).
    retire_connection();
    // `failure` is always set (Huly QB-1284): cut_of() names one for every end, and the connection's protocol, which its
    // constructor installs, is never cleared -- the two other arms are read by nothing.
    const auto why = failure ? failure : system_error ? system_error : std::error_code(qb::http::client_errc::connection_closed);
    fail_retired_requests(cohort, error, qb::http::status::BAD_GATEWAY, ended, qb::http::status::SERVICE_UNAVAILABLE, from::the_loop, why,
                          qb::http::client_errc::unavailable);
    if (!_intentional_disconnect) {
        serve_queue(); // as after a timeout: the queue settled inside the close (QB-1246)
    }
}

void
Client::fail_active_request(std::string_view error, qb::http::status status, std::error_code const &failure) noexcept {
    auto self_guard = weak_from_this().lock();
    if (!_active_request) {
        return;
    }
    auto ctx = std::move(_active_request); // the request has its answer: none is active while its callback runs
    ++_failed_requests;
    // An answer the client gives by itself: a request that cannot be sent is refused inside the push that sent it, where
    // its callback may push it back -- behind what is owed, on the client's turn. Given as every answer of a request is:
    // its callback leaves the request for the call, and what its closure holds ends inside it.
    give(*ctx, [&] { return create_error_response(status, error, failure); }, from::the_client);
}

void
Client::fail_unsent_request(std::exception const &why) noexcept {
    if (qb::http::detail::refused_memory(why)) {
        fail_active_request("HTTP/1.1 request not sent: there was no memory for it", qb::http::status::SERVICE_UNAVAILABLE,
                            qb::http::client_errc::unavailable);
    } else {
        fail_active_request(why.what(), qb::http::status::BAD_REQUEST, qb::http::client_errc::refused);
    }
}

void
Client::fail_all_requests(std::string_view error, qb::http::status status, std::error_code const &failure) noexcept {
    auto self_guard = weak_from_this().lock();
    auto pending    = std::move(_pending_requests);
    while (!pending.empty()) {
        const auto ctx = pending.take_first();
        ++_failed_requests;
        give(*ctx, [&] { return create_error_response(status, error, failure); });
    }
}

bool
Client::has_pending_work() const noexcept {
    return _active_request || !_pending_requests.empty();
}

qb::http::Response
Client::create_error_response(qb::http::status status, std::string_view message, std::error_code const &failure) noexcept {
    auto response       = qb::http::detail::made_by_the_client(status, message, failure);
    response.keep_alive = false;
    return response;
}

std::shared_ptr<Client>
make_client(std::string const &base_uri) {
    return std::make_shared<Client>(base_uri);
}

std::shared_ptr<Client>
make_client(qb::io::uri const &uri) {
    return std::make_shared<Client>(uri);
}

// A 101 ends HTTP/1.1 on its connection (RFC 9110 section 15.2.2): what follows it is another protocol, which this client
// does not speak. The connection is retired, never handed the next request -- kept, it read the switched protocol's
// bytes as the next request's response (Huly QB-1248) -- and so is one that switches with no request in flight. A
// switch to what the request offered in its Upgrade field is its answer, delivered; any other, which a server must not
// send (section 7.8), fails it with 502, as a response the client cannot use. The queue goes to a new connection,
// with auto-reconnect (the default); without it, the queue fails as after any connection retired.
void
Client::handle_switched_protocols(qb::http::Response response) noexcept {
    auto self_guard = weak_from_this().lock();
    if (!_active_request) {
        retire_connection();
        if (!_intentional_disconnect) {
            serve_queue(); // inside the close, as every close settles its queue (QB-1246)
        }
        return;
    }
    if (!qb::http::detail::switch_was_offered(_active_request->request, response)) {
        retire_connection(); // published before user code can submit the next request, as handle_response() does
        fail_active_request("HTTP/1.1 server switched to a protocol the request did not offer", qb::http::status::BAD_GATEWAY,
                            qb::http::client_errc::protocol);
        if (!_intentional_disconnect) {
            serve_queue(); // the queue settled inside the close, as handle_response() settles it (QB-1246)
        }
        return;
    }
    response.keep_alive = false;
    handle_response(std::move(response));
}

/// The limits the protocol reads as each response begins (its `http_request_limits()` hook, the server's own name): the
/// defaults, the body's set_max_body_size() -- 0, none (Huly QB-1248).
template <typename Transport>
qb::http::request_limits
Client::connection<Transport>::http_request_limits() const noexcept {
    qb::http::request_limits limits;
    limits.max_body_size = _owner.max_body_size();
    return limits;
}

} // namespace qb::http1
