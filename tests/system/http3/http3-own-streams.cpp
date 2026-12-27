/**
 * @file qbm/http/tests/system/http3/http3-own-streams.cpp
 * @brief An HTTP/3 endpoint's own streams -- its control stream and its two QPACK streams -- at a connection's start, a
 *        transport that fails under their first write, and a peer that closes one of them (Huly QB-1287); a client's
 *        cancellations of its requests, and nothing served once a connection's close is asked (Huly QB-1288).
 *
 * Each HTTP/3 endpoint opens three unidirectional streams of its own before anything else: the control stream and the
 * QPACK encoder and decoder streams, and RFC 9114 section 6.2 says that the transport parameters of both sides MUST
 * allow the peer at least three. A connection's start asks the engine's one table (bind_own_streams()), with the
 * peer's credit as the transport tells it before anything is opened. A credit of 1 or 2 is the peer's violation of
 * that requirement, established: the connection is closed H3_GENERAL_PROTOCOL_ERROR (0x0101, section 8.1) with
 * nothing opened. Any other failure of the bind establishes nothing about the peer -- a credit of 0, which qb-io also
 * reads for a connection whose close was read before its start; no credit told; nghttp3's refusal of a bind; the first
 * write throwing; an open refused --: H3_INTERNAL_ERROR (0x0102). Either way the connection never exists for anything
 * above it: the server makes no session, runs no handler, and its application hears neither its `connected` nor its
 * close; the other connections are served. The client's connect fails: its callbacks are told once, the requests
 * queued at it fail 503 `unavailable` -- nothing of them was written --, and the client is not connected. nghttp3 takes
 * no request and no response before the QPACK encoder stream is bound.
 *
 * The client's transport may fail under the bind's first write: the connect has then failed -- told once, by the
 * close -- or moved on to the next address, and nothing of the dead attempt is marked. A control or QPACK stream the
 * peer closes -- its own reset, this side's stopped -- is a connection error, H3_CLOSED_CRITICAL_STREAM (0x0104, RFC
 * 9114 section 6.2.1, RFC 9204 section 4.2), on both roles.
 *
 * The engine cases drive one engine with a transport double. The others run the repository's HTTP/3 server and
 * clients on the test thread's loop, some through a backend that forwards to the native one and shapes what a case
 * needs (CountedOpens).
 *
 * Platforms: compiled wherever the module builds HTTP/3 (`QBM_HTTP_HAS_HTTP3`: Linux, macOS, Windows), and registered
 * `REQUIRES quic ssl live`. It holds no POSIX header, no errno value, no death test and no path: QUIC over UDP on the
 * loopback, the codes read from the peer's CONNECTION_CLOSE, the engine cases with a transport double. The transport
 * failure is a datagram to the IPv4 broadcast address with SO_BROADCAST off, which every system refuses with an error
 * qb-io's send does not take for a transient one: EADDRNOTAVAIL (macOS), EACCES (Linux), WSAEACCES (Windows).
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <functional>
#include <iostream>
#include <iterator>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include <qb/io/async.h>
#include <qbm/http/http.h>
#include <nghttp3/nghttp3.h>

#include "../../shared/loopback_server.h"
#include "../../shared/ssl_test_resource.h"
#include "qb_test_private_member.h"

using namespace std::chrono_literals;

namespace http3_own_streams_test {

using steady = std::chrono::steady_clock;

/// H3_GENERAL_PROTOCOL_ERROR: the close of a peer whose credit allows one or two unidirectional streams.
constexpr std::uint64_t general_protocol_error = 0x0101;
static_assert(general_protocol_error == NGHTTP3_H3_GENERAL_PROTOCOL_ERROR);
/// H3_INTERNAL_ERROR: the close of any other failure of the bind -- nothing establishes it as the peer's.
constexpr std::uint64_t internal_error = 0x0102;
static_assert(internal_error == NGHTTP3_H3_INTERNAL_ERROR);
/// H3_CLOSED_CRITICAL_STREAM: the close of a peer that closed a control or QPACK stream.
constexpr std::uint64_t closed_critical_stream = 0x0104;
static_assert(closed_critical_stream == NGHTTP3_H3_CLOSED_CRITICAL_STREAM);

/// What a client handed the application for one request.
struct Outcome {
    int             count  = 0;
    int             status = 0;
    std::string     body;
    std::error_code failure; ///< `Response::failure`

    void
    take(qb::http::Response &&answer) {
        ++count;
        status  = answer.status().code();
        body    = answer.body().template as<std::string>();
        failure = answer.failure;
    }

    /// The callback of its request. A case that ends early destroys its client after this, and the client answers what it
    /// still holds: such an answer is dropped.
    [[nodiscard]] auto
    taker() {
        return [this, alive = std::weak_ptr<char>(_alive)](qb::http::Response answer) {
            if (!alive.expired())
                take(std::move(answer));
        };
    }

    [[nodiscard]] std::string
    text() const {
        return std::to_string(count) + " answer(s), status " + std::to_string(status) + ", body \"" + body.substr(0, 200) + "\", failure "
               + (failure ? std::string(failure.category().name()) + ":" + std::to_string(failure.value()) : std::string("none"));
    }

private:
    std::shared_ptr<char> _alive = std::make_shared<char>();
};

/// What a connect() callback was told.
struct Told {
    int         count = 0;
    bool        ok    = false;
    std::string why;
};

/// A connection's close as one side read it: the peer's CONNECTION_CLOSE, its code on the wire.
struct CloseRead {
    int                             count  = 0;
    qb::io::quic::disconnect_reason reason = qb::io::quic::disconnect_reason::none;
    std::uint64_t                   code   = 0;
    std::string                     phrase;

    void
    take(qb::io::async::quic::event::connection_closed const &ev) {
        ++count;
        reason = ev.reason;
        code   = ev.error_code;
        phrase = ev.reason_phrase;
    }
};

/// Runs the thread's loop -- the servers' and the clients' -- until @p done holds, @p budget at most.
inline bool
pump(std::function<bool()> const &done, std::chrono::milliseconds const budget = 5s) {
    const auto deadline = steady::now() + budget;
    while (!done()) {
        if (steady::now() >= deadline)
            return false;
        if (!qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT))
            std::this_thread::sleep_for(1ms);
    }
    return true;
}

[[nodiscard]] inline std::string
origin(std::uint16_t const port) {
    return "https://127.0.0.1:" + std::to_string(port);
}

/// The native QUIC backend, its opens of unidirectional streams counted, and what a case shapes of it:
/// - `repeat_the_first`: the third unidirectional open answers the first one's identifier and opens nothing; nghttp3
///   1.19.0 refuses to bind a stream identifier twice, NGHTTP3_ERR_INVALID_ARGUMENT -- measured: its header documents
///   an already bound stream (NGHTTP3_ERR_INVALID_STATE) and an allocation, not this --, the bind's result, no
///   exception. A case that relies on it ends by name, skipped, where nghttp3 binds it.
/// - `tells_no_credit`: the credit is not told (no value), as by a backend that does not override its count.
/// - `refuse_open_at`: the unidirectional open of that number (1 for the first) throws, opening nothing.
/// - `first_send_throws`: the first stream send throws -- the bind's first write.
/// - `fails_after_first_send`: the datagrams of the drain that follows the first stream send go to the IPv4 broadcast
///   address, which the system refuses: qb-io fails the transport under that send, and tells its close there. A drain
///   the pacer left empty writes one datagram of the test's own there, so the refusal never waits for a later drain.
/// - `stop_at_first_bytes_of`: STOP_SENDING (H3_CLOSED_CRITICAL_STREAM) on that stream when its first bytes arrive,
///   once `armed`; with `and_reset`, a RESET_STREAM of that stream of this side's too. The close events this side's
///   own STOP_SENDING and RESET_STREAM make (`hidden`) are not handed to its engine: the peer's reading is the case.
class CountedOpens final : public qb::io::quic::backend {
    std::unique_ptr<qb::io::quic::backend> _native         = qb::io::quic::make_native_backend();
    bool                                   _native_started = false; ///< a native backend starts once: a fresh one for each start
    std::uint64_t                          _first          = 0;
    bool                                   _poison         = false;

public:
    int                               unidirectional_asked   = 0; ///< the opens asked, a refused one included
    int                               unidirectional_opened  = 0;
    bool                              repeat_the_first       = false;
    bool                              tells_no_credit        = false;
    int                               refuse_open_at         = 0; ///< 0: refuses none
    bool                              first_send_throws      = false;
    bool                              fails_after_first_send = false;
    int                               poisoned               = 0; ///< the datagrams sent to the broadcast address
    std::optional<std::uint64_t>      stop_at_first_bytes_of;
    std::optional<std::uint64_t>      and_reset;
    bool                              armed = true;
    int                               stops = 0;
    std::vector<std::uint64_t>        hidden;
    bool                              hold_incoming   = false; ///< the datagrams that arrive are kept, unread, until released
    bool                              hold_after_stop = false; ///< hold_incoming set as the stop is sent
    std::vector<qb::io::quic::packet> held_incoming;
    int                               sent_while_held = 0; ///< the datagrams this side sent meanwhile
    /// A client's `connected` -- and what follows it in its batch -- kept until this answers: the server has read the
    /// handshake's last flight (the Finished) by then, before anything the connection's start writes. A datagram sent
    /// meanwhile does not say so: ngtcp2 sends the acknowledgements alone while its pacer holds the Finished (Huly QB-1358).
    std::function<bool()>                    hold_connected_until;
    bool                                     holding_from_connected = false;
    std::vector<qb::io::quic::backend_event> held_from_connected;
    int                                      sent_while_connected_held = 0;
    int                                      connected_released        = 0;
    int                                      stream_sends              = 0; ///< the stream writes asked of this backend
    /// The streams whose ends -- the peer's STOP_SENDING, the stream's close -- are handed over in one batch: kept until each of
    /// them has one, in however many datagrams they came.
    std::vector<std::uint64_t>               gather_ends_of;
    std::vector<qb::io::quic::backend_event> gathered;
    int                                      batches_gathered = 0;
    /// The peer's STOP_SENDING never told at its receipt, as a native backend on ngtcp2 before 1.24.0 (Huly QB-1288).
    bool hide_stop_receipts = false;
    /// The connections it starts told with this ALPN instead of the one negotiated (Huly QB-1288).
    std::optional<std::string> told_alpn;
    /// The connection closes this side asked of the transport: (connection, code).
    std::vector<std::pair<std::uint64_t, std::uint64_t>> closes_asked;
    /// Run as this side asks one, before the transport is told (Huly QB-1288).
    std::function<void()> on_close_asked;
    /// The connections whose close the transport handed over in the batch of events that started them.
    int closed_in_the_batch_of_their_start = 0;
    /// Of those, the connections whose stream data -- a request -- came in that batch too.
    int data_and_close_in_the_batch_of_their_start = 0;
    /// The connections whose stream data came in the batch that started them (Huly QB-1288).
    int data_in_the_batch_of_their_start = 0;

    void
    configure(qb::io::quic::settings const &config) override { // the endpoint configures before each start
        if (std::exchange(_native_started, false))
            _native = qb::io::quic::make_native_backend();
        _native->configure(config);
    }
    void
    start_server(qb::io::endpoint const &local, std::vector<std::string> const &alpn, qb::io::quic::tls_config const &tls) override {
        _native_started = true;
        _native->start_server(local, alpn, tls);
    }
    void
    start_client(qb::io::endpoint const &local, qb::io::endpoint const &remote, std::vector<std::string> const &alpn,
                 qb::io::quic::tls_config const &tls) override {
        _native_started = true;
        _native->start_client(local, remote, alpn, tls);
    }
    void
    on_udp_datagram(qb::io::quic::packet_view packet) override {
        if (hold_incoming) { // read later, in order (release_incoming())
            held_incoming.push_back(qb::io::quic::packet{packet.remote, packet.local, {packet.payload.begin(), packet.payload.end()}});
            return;
        }
        _native->on_udp_datagram(packet);
    }
    /// What arrived while held, read now, in the order it came.
    void
    release_incoming() {
        hold_incoming = false;
        auto held     = std::move(held_incoming);
        held_incoming.clear();
        for (auto const &packet : held)
            _native->on_udp_datagram(qb::io::quic::packet_view{packet.remote, packet.local, packet.payload});
    }
    void
    on_timeout(std::chrono::steady_clock::time_point now) override {
        _native->on_timeout(now);
    }
    std::chrono::steady_clock::time_point
    next_timeout() const override {
        return _native->next_timeout();
    }
    bool
    wants_write() const noexcept override {
        return _native->wants_write();
    }
    std::vector<qb::io::quic::packet>
    drain_packets() override {
        auto packets = _native->drain_packets();
        if (std::exchange(_poison, false)) {
            if (packets.empty()) // the pacer held the stream's bytes: the refusal must still come under the send
                packets.push_back(qb::io::quic::packet{{}, {}, std::vector<std::byte>(1, std::byte{0})});
            for (auto &packet : packets) {
                packet.remote = qb::io::endpoint("255.255.255.255", 9);
                ++poisoned;
            }
        }
        if (hold_incoming)
            sent_while_held += static_cast<int>(packets.size());
        if (holding_from_connected)
            sent_while_connected_held += static_cast<int>(packets.size());
        return packets;
    }
    std::vector<qb::io::quic::backend_event>
    drain_events() override {
        auto                                     events = _native->drain_events();
        std::vector<qb::io::quic::backend_event> handed;
        const auto                               stops_before = stops;
        for (auto &event : events) {
            if (event.type == qb::io::quic::backend_event::kind::stream_data && stop_at_first_bytes_of && armed
                && event.stream_id == *stop_at_first_bytes_of && stops == 0) {
                ++stops;
                _native->stop_stream(event.connection_id, *stop_at_first_bytes_of, closed_critical_stream);
                if (hold_after_stop)
                    hold_incoming = true; // from here this side reads nothing: the stop's reset is never acknowledged
                hidden.push_back(*stop_at_first_bytes_of);
                if (and_reset) {
                    _native->reset_stream(event.connection_id, *and_reset, closed_critical_stream);
                    hidden.push_back(*and_reset);
                }
            }
            if (event.type == qb::io::quic::backend_event::kind::stream_closed
                && std::find(hidden.begin(), hidden.end(), event.stream_id) != hidden.end())
                continue; // this side's own STOP_SENDING or RESET_STREAM: the peer's reading is the case
            if (hide_stop_receipts && event.type == qb::io::quic::backend_event::kind::peer_stop_sending)
                continue;
            if (told_alpn && event.type == qb::io::quic::backend_event::kind::connected)
                event.text = *told_alpn;
            handed.push_back(std::move(event));
        }
        // What this side's own stop and reset queued, before the next drain: kept out the same way. Only then: a server's
        // drain retires the connections the one before listed closed, and drained twice the endpoint would dispatch a
        // start of a connection the backend no longer holds.
        if (stops != stops_before) {
            for (auto &event : _native->drain_events()) {
                if (event.type == qb::io::quic::backend_event::kind::stream_closed
                    && std::find(hidden.begin(), hidden.end(), event.stream_id) != hidden.end())
                    continue;
                handed.push_back(std::move(event));
            }
        }
        if (!gather_ends_of.empty()) {
            const auto awaited = [this](qb::io::quic::backend_event const &event) {
                return (event.type == qb::io::quic::backend_event::kind::stream_closed
                        || event.type == qb::io::quic::backend_event::kind::peer_stop_sending)
                       && std::find(gather_ends_of.begin(), gather_ends_of.end(), event.stream_id) != gather_ends_of.end();
            };
            const auto others = std::stable_partition(handed.begin(), handed.end(), [&](auto const &event) { return !awaited(event); });
            gathered.insert(gathered.end(), std::make_move_iterator(others), std::make_move_iterator(handed.end()));
            handed.erase(others, handed.end());
            if (std::all_of(gather_ends_of.begin(), gather_ends_of.end(), [this](std::uint64_t const id) {
                    return std::any_of(gathered.begin(), gathered.end(), [id](auto const &event) { return event.stream_id == id; });
                })) {
                handed.insert(handed.end(), std::make_move_iterator(gathered.begin()), std::make_move_iterator(gathered.end()));
                gathered.clear();
                gather_ends_of.clear();
                ++batches_gathered;
            }
        }
        for (auto const &start : handed) {
            if (start.type != qb::io::quic::backend_event::kind::connected)
                continue;
            const auto of_it = [&handed, &start](qb::io::quic::backend_event::kind const kind) {
                return std::any_of(handed.begin(), handed.end(),
                                   [&](auto const &event) { return event.type == kind && event.connection_id == start.connection_id; });
            };
            data_in_the_batch_of_their_start += static_cast<int>(of_it(qb::io::quic::backend_event::kind::stream_data));
            if (of_it(qb::io::quic::backend_event::kind::connection_closed)) {
                ++closed_in_the_batch_of_their_start;
                data_and_close_in_the_batch_of_their_start += static_cast<int>(of_it(qb::io::quic::backend_event::kind::stream_data));
            }
        }
        if (hold_connected_until && !holding_from_connected) {
            const auto at = std::find_if(handed.begin(), handed.end(),
                                         [](auto const &event) { return event.type == qb::io::quic::backend_event::kind::connected; });
            if (at != handed.end()) {
                held_from_connected.assign(std::make_move_iterator(at), std::make_move_iterator(handed.end()));
                handed.erase(at, handed.end());
                holding_from_connected = true;
            }
        } else if (holding_from_connected) {
            for (auto &event : handed)
                held_from_connected.push_back(std::move(event));
            handed.clear();
            if (hold_connected_until()) { // the start, and what came after it, now
                handed                 = std::move(held_from_connected);
                held_from_connected    = {};
                holding_from_connected = false;
                hold_connected_until   = nullptr;
                ++connected_released;
            }
        }
        return handed;
    }
    std::uint64_t
    open_stream(qb::io::quic::stream_direction direction) override {
        return open_stream(0, direction);
    }
    std::uint64_t
    open_stream(std::uint64_t id, qb::io::quic::stream_direction direction) override {
        if (direction != qb::io::quic::stream_direction::unidirectional)
            return _native->open_stream(id, direction);
        ++unidirectional_asked;
        if (unidirectional_asked == refuse_open_at)
            throw std::runtime_error("the test's backend refuses this stream");
        if (unidirectional_asked == 3 && repeat_the_first)
            return _first;
        const auto opened = _native->open_stream(id, direction);
        ++unidirectional_opened;
        if (unidirectional_asked == 1)
            _first = opened;
        return opened;
    }
    void
    send_stream_data(std::uint64_t id, std::uint64_t stream, std::span<const std::byte> bytes, bool fin) override {
        if (std::exchange(first_send_throws, false))
            throw std::runtime_error("the test's backend refuses the first write");
        _native->send_stream_data(id, stream, bytes, fin);
        if (std::exchange(fails_after_first_send, false))
            _poison = true;
    }
    void
    extend_stream_credit(std::uint64_t id, std::uint64_t stream, std::uint64_t bytes) override {
        _native->extend_stream_credit(id, stream, bytes);
    }
    void
    reset_stream(std::uint64_t id, std::uint64_t stream, std::uint64_t code) override {
        _native->reset_stream(id, stream, code);
    }
    void
    stop_stream(std::uint64_t id, std::uint64_t stream, std::uint64_t code) override {
        _native->stop_stream(id, stream, code);
    }
    void
    send_datagram(std::uint64_t id, std::span<const std::byte> bytes) override {
        _native->send_datagram(id, bytes);
    }
    void
    close_connection(std::uint64_t id, std::uint64_t code, std::string_view reason) override {
        closes_asked.emplace_back(id, code);
        if (on_close_asked)
            on_close_asked();
        _native->close_connection(id, code, reason);
    }
    void
    close(std::uint64_t code, std::string_view reason) override {
        _native->close(code, reason);
    }
    qb::io::quic::stats
    current_stats() const noexcept override {
        return _native->current_stats();
    }
    std::optional<qb::duration>
    smoothed_rtt(std::uint64_t id) const noexcept override {
        return _native->smoothed_rtt(id);
    }
    bool
    set_accepting_connections(bool accepting) noexcept override {
        return _native->set_accepting_connections(accepting);
    }

protected:
    std::optional<std::uint64_t>
    do_local_streams_left(std::uint64_t id, qb::io::quic::stream_direction direction, qb::io::quic::backend_hook) const noexcept override {
        if (tells_no_credit)
            return std::nullopt;
        return _native->local_streams_left(id, direction);
    }
};

class HookSession;
/// A server whose application hooks count what it is told of its connections: `on(connected)` and
/// `on(connection_closed)`, with the close each read.
/// With `drops_peer_closes`, the closes of its peers never reach the server -- the stand-in for an allocation that fails
/// while qb-io queues them: the listener's close then comes alone.
class HookServer : public qb::http3::use<HookServer>::server<HookSession> {
    using Base = qb::http3::use<HookServer>::server<HookSession>;

public:
    int                        connected               = 0;
    int                        handled                 = 0; ///< the requests a route handler ran for
    int                        held_runs               = 0; ///< the /held handler's runs (Huly QB-1288)
    int                        big_runs                = 0; ///< the /big handler's runs: a buffered answer of 256 KiB (Huly QB-1288)
    int                        whole_runs              = 0; ///< the /streamed-whole handler's runs
    int                        app_resets              = 0; ///< the /app-reset and /app-stop handlers' runs: the application's own
    int                        stops_meeting_a_session = 0; ///< a client's STOP_SENDING read while its request's session lived
    CloseRead                  closed;
    std::vector<std::uint64_t> connected_ids; ///< what the transport told connected, the refused ones included
    bool                       drops_peer_closes = false;
    std::function<void()>      after_a_close; ///< run by the application's hook of a close, once counted (Huly QB-1380)

    void
    on(qb::io::async::quic::event::connected const &) {
        ++connected;
    }
    void
    on(qb::io::async::quic::event::connection_closed const &ev) {
        closed.take(ev);
        if (after_a_close)
            after_a_close();
    }

protected:
    void
    dispatch(qb::io::async::quic::event::connected const &ev) override {
        connected_ids.push_back(ev.connection_id);
        Base::dispatch(ev);
    }
    void
    dispatch(qb::io::async::quic::event::connection_closed const &ev) override {
        if (drops_peer_closes && ev.connection_id != 0)
            return;
        Base::dispatch(ev);
    }
    void dispatch(qb::io::async::quic::event::peer_stop_sending const &ev) override; // counts the stops meeting a session

public:
    int stops_told = 0; ///< the client's STOP_SENDINGs the application heard (on(peer_stop_sending))
    int sent_told  = 0; ///< the responses told sent (POST_RESPONSE_SEND) of /close-then-answer
    void
    on(qb::io::async::quic::event::peer_stop_sending const &) {
        ++stops_told;
    }
};
class HookSession : public qb::http3::use<HookSession>::session<HookServer> {
public:
    using Base = qb::http3::use<HookSession>::session<HookServer>;
    explicit HookSession(HookServer &server)
        : Base(server) {}
};
using HookCtx = qb::http::Context<HookSession>;

/// Whether the transport told @p server a connection established: it has read the client's Finished, and dropped its
/// Handshake keys. What the client closes from there is read as the application close it is.
inline std::function<bool()>
has_established(HookServer const &server) {
    return [&server] {
        return !server.connected_ids.empty();
    };
}

/// A server listening on @p port whose transport parameters let each client open @p unidirectional streams.
inline std::unique_ptr<HookServer>
server_on(std::uint16_t const port, std::uint64_t const unidirectional = 100, std::unique_ptr<CountedOpens> backend = nullptr) {
    auto  server = std::make_unique<HookServer>();
    auto *self   = server.get();
    if (backend)
        server->set_backend(std::move(backend));
    server->router().get("/ok", [self](std::shared_ptr<HookCtx> ctx) {
        ++self->handled;
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = "ok";
        ctx->complete();
    });
    server->router().get("/held", [self](std::shared_ptr<HookCtx>) { ++self->held_runs; }); // answered by no one: in flight
    server->router().get("/big", [self](std::shared_ptr<HookCtx> ctx) {
        ++self->big_runs;
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = std::string(std::size_t{256} * 1024, 'b');
        ctx->complete();
    });
    // The application's own close and resets, by every member of the server (Huly QB-1288).
    server->router().get("/close-h3", [self](std::shared_ptr<HookCtx> ctx) {
        self->close_http3_connection(ctx->session()->connection_id(), NGHTTP3_H3_NO_ERROR, "application close");
    });
    server->router().get("/close-zero",
                         [self](std::shared_ptr<HookCtx>) { self->close_http3_connection(0, NGHTTP3_H3_NO_ERROR, "application close"); });
    // The connection's close asked, then the answer handed: it never leaves, and is never told sent (Huly QB-1288).
    server->router().get("/close-then-answer", [self](std::shared_ptr<HookCtx> ctx) {
        ctx->add_lifecycle_hook([self](HookCtx &, qb::http::HookPoint point) {
            if (point == qb::http::HookPoint::POST_RESPONSE_SEND)
                ++self->sent_told;
        });
        self->close_http3_connection(ctx->session()->connection_id(), NGHTTP3_H3_NO_ERROR, "application close");
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = "never sent";
        ctx->complete();
    });
    server->router().get("/close-endpoint", [self](std::shared_ptr<HookCtx> ctx) {
        self->close_connection(ctx->session()->connection_id(), NGHTTP3_H3_NO_ERROR, "application close");
    });
    server->router().get("/close-server", [self](std::shared_ptr<HookCtx>) { self->close(NGHTTP3_H3_NO_ERROR, "application close"); });
    // A DATAGRAM on a connection whose settings do not enable them: qb-io's own close, asked by no one.
    server->router().get("/close-by-transport", [self](std::shared_ptr<HookCtx> ctx) {
        self->send_datagram(ctx->session()->connection_id(), std::string_view{"refused"});
    });
    server->router().get("/app-reset", [self](std::shared_ptr<HookCtx> ctx) {
        ++self->app_resets;
        self->reset_stream(ctx->session()->connection_id(), ctx->session()->id(), NGHTTP3_H3_REQUEST_CANCELLED);
    });
    server->router().get("/app-stop", [self](std::shared_ptr<HookCtx> ctx) {
        ++self->app_resets;
        self->stop_stream(ctx->session()->connection_id(), ctx->session()->id(), NGHTTP3_H3_REQUEST_CANCELLED);
    });
    server->router().get("/streamed-whole", [self](std::shared_ptr<HookCtx> ctx) {
        ++self->whole_runs;
        ctx->response().status() = qb::http::status::OK;
        auto stream              = ctx->begin_stream();
        (void) stream->write("whole");
        stream->end();
    });
    // A response this side gives up itself: a stream begun, a piece written, the context cancelled -- the stream reset
    // by the server (Huly QB-1288).
    server->router().get("/given-up", [](std::shared_ptr<HookCtx> ctx) {
        ctx->response().status() = qb::http::status::OK;
        auto stream              = ctx->begin_stream();
        (void) stream->write("never whole");
        ctx->cancel("given up by the server");
    });
    auto settings            = server->settings();
    settings.max_streams_uni = unidirectional;
    server->set_settings(settings);
    server->router().compile();
    if (!server->listen(qb::io::uri(origin(port)), qb::http::test::ssl_cert_path(), qb::http::test::ssl_key_path()))
        return nullptr;
    return server;
}

/// A client that records the close of its connection as qb-io told it: the server's CONNECTION_CLOSE.
class RecordingClient : public qb::http3::Client {
public:
    using qb::http3::Client::Client;
    CloseRead closed;

protected:
    void
    dispatch(qb::io::async::quic::event::connection_closed const &ev) override {
        closed.take(ev);
        qb::http3::Client::dispatch(ev);
    }
};

/// A client of @p port, verifying nothing (the test's self-signed identity), whose transport parameters let its server
/// open @p unidirectional streams.
inline std::shared_ptr<RecordingClient>
client_of(std::uint16_t const port, std::uint64_t const unidirectional = 100) {
    auto client = std::make_shared<RecordingClient>(origin(port));
    client->set_verify_peer(false);
    client->set_request_timeout(5s);
    auto settings            = client->settings();
    settings.max_streams_uni = unidirectional;
    client->set_settings(settings);
    return client;
}

/// Whether nghttp3 refuses to bind, among the QPACK streams, the identifier it bound as the control stream -- what
/// `repeat_the_first` makes of a bind --, asked of nghttp3 alone, on each role: nothing of this module's code is in the
/// answer, so a case that needs the refusal skips on nghttp3's word, never on the outcome it exists to judge.
[[nodiscard]] inline bool
nghttp3_refuses_a_stream_bound_twice(bool const server) {
    nghttp3_callbacks callbacks{};
    nghttp3_settings  settings;
    nghttp3_settings_default(&settings);
    nghttp3_conn *conn = nullptr;
    const int     made = server ? nghttp3_conn_server_new(&conn, &callbacks, &settings, nghttp3_mem_default(), nullptr)
                                : nghttp3_conn_client_new(&conn, &callbacks, &settings, nghttp3_mem_default(), nullptr);
    if (made != 0)
        return false;
    const std::int64_t control = server ? 3 : 2; // the first unidirectional stream each role opens
    const std::int64_t encoder = server ? 7 : 6;
    const bool refused = nghttp3_conn_bind_control_stream(conn, control) == 0 && nghttp3_conn_bind_qpack_streams(conn, encoder, control) != 0;
    nghttp3_conn_del(conn);
    return refused;
}

[[nodiscard]] inline qb::http::Request
get(std::uint16_t const port, std::string const &path = "/ok") {
    return qb::http::Request{qb::io::uri(origin(port) + path)};
}

// ------------------------------------------------------------------------------------------------- the engine, directly
/// A transport double for one connection<Owner>: it records what the engine sends, and refuses the stream open number
/// `refuse_at` (1 for the first) and every one after it, as qb-io refuses an open past the peer's credit of
/// `refuse_at - 1` -- an exception, nothing opened --; with `first_send_throws`, its first send throws.
struct TransportDouble {
    std::uint64_t                   next_uni          = 0;
    int                             refuse_at         = 0; ///< 0: refuses none
    bool                            first_send_throws = false;
    int                             opens             = 0; ///< the opens asked, the refused one included
    std::vector<std::uint64_t>      opened;
    std::vector<std::uint64_t>      written; ///< the streams written to
    std::optional<std::uint64_t>    closed_with;
    std::vector<qb::http::Request>  requests;
    std::vector<qb::http::Response> responses;

    std::uint64_t
    open_http3_unidirectional_stream(std::uint64_t) {
        if (++opens >= refuse_at && refuse_at > 0)
            throw std::runtime_error("stream open refused: no credit left");
        const auto id = next_uni;
        next_uni += 4;
        opened.push_back(id);
        return id;
    }
    void
    send_http3_stream_data(std::uint64_t, std::uint64_t stream_id, std::string_view, bool) {
        if (std::exchange(first_send_throws, false))
            throw std::runtime_error("the transport refuses the first write");
        written.push_back(stream_id);
    }
    void
    extend_http3_stream_credit(std::uint64_t, std::uint64_t, std::uint64_t) {}
    void
    reset_http3_stream(std::uint64_t, std::uint64_t, std::uint64_t) {}
    void
    stop_http3_stream(std::uint64_t, std::uint64_t, std::uint64_t) {}
    void
    close_http3_connection(std::uint64_t, std::uint64_t code, std::string_view) {
        if (!closed_with)
            closed_with = code;
    }
    void
    on_http3_stream_acked(std::uint64_t, std::uint64_t) {}
    void
    on_http3_shutdown(std::uint64_t, std::uint64_t) {}
};

struct ServerSide : TransportDouble {
    ServerSide() {
        next_uni = 3; // server-initiated unidirectional
    }
    void
    on_http3_request(std::uint64_t, std::uint64_t, qb::http::Request request) {
        requests.push_back(std::move(request));
    }
    void
    on_http3_stream_closed(std::uint64_t, std::uint64_t, std::uint64_t) {}
};

struct ClientSide : TransportDouble {
    ClientSide() {
        next_uni = 2; // client-initiated unidirectional
    }
    void
    on_http3_response(std::uint64_t, qb::http::Response response) {
        responses.push_back(std::move(response));
    }
    void
    on_http3_stream_closed(std::uint64_t, std::uint64_t) {}
};

/// bind_local_streams() as a caller reads it: its result, or what it threw.
template <typename Connection>
[[nodiscard]] std::pair<bool, std::string>
bind(Connection &connection) {
    try {
        return {connection.bind_local_streams(), {}};
    } catch (std::exception const &refusal) {
        return {false, refusal.what()};
    }
}

/// A request answered 200 on @p client's connection.
inline bool
served(RecordingClient &client, std::uint16_t const port) {
    Outcome outcome;
    if (!client.push_request(get(port, "/ok"), outcome.taker()))
        return false;
    return pump([&] { return outcome.count > 0; }) && outcome.status == 200;
}
} // namespace http3_own_streams_test

namespace http3_own_streams_test {
/// The tag of qb's door to a private member (qb_test_private_member.h): the endpoint's watcher, to plant the loop's kill
/// as `fd_kill()` makes it. The door is instantiated once, below, at global scope.
struct endpoint_io_event {
    using type = qb::io::async::event::io *qb::io::async::quic::endpoint::*;
};
} // namespace http3_own_streams_test
template struct qb::io::test::private_member_door<http3_own_streams_test::endpoint_io_event, &qb::io::async::quic::endpoint::_io_event>;

namespace qb::http3 {
/// The server's record of the connections it refused, until their close or their generation's end.
struct ServerTestPeer {
    template <typename Derived, typename Session>
    static std::size_t
    refused(internal::server<Derived, Session> const &server) {
        return server._refused_connections.size();
    }
    /// The HTTP/3 engines the server keeps, one per connection it serves (Huly QB-1288).
    template <typename Derived, typename Session>
    static std::size_t
    engines(internal::server<Derived, Session> const &server) {
        return server._connections.size();
    }
    /// The requests @p connection_id cancelled before any work was done, as its engine counts them; none without an engine.
    template <typename Derived, typename Session>
    static std::optional<unsigned>
    premature(internal::server<Derived, Session> const &server, std::uint64_t connection_id) {
        const auto own = server._connections.find(connection_id);
        if (own == server._connections.end())
            return std::nullopt;
        return static_cast<unsigned>(own->second->cancellations().premature);
    }
    /// Whether the session of @p stream_id on @p connection_id is marked given up by the server; none without a session.
    template <typename Derived, typename Session>
    static std::optional<bool>
    given_up_here(internal::server<Derived, Session> const &server, std::uint64_t connection_id, std::uint64_t stream_id) {
        const auto own = server._sessions.find(connection_id);
        if (own == server._sessions.end())
            return std::nullopt;
        const auto session = own->second.find(stream_id);
        return session == own->second.end() ? std::nullopt : std::optional<bool>(session->second->given_up_here());
    }
    /// Whether the server holds the session of @p stream_id on @p connection_id (Huly QB-1288).
    template <typename Derived, typename Session>
    static bool
    has_session(internal::server<Derived, Session> const &server, std::uint64_t connection_id, std::uint64_t stream_id) {
        const auto own = server._sessions.find(connection_id);
        return own != server._sessions.end() && own->second.find(stream_id) != own->second.end();
    }
};
/// The client's own record: its connect attempts over its life, and whether it holds an HTTP/3 connection.
struct ClientTestPeer {
    static std::uint64_t
    attempts(Client const &client) {
        return client._connect_attempt;
    }
    /// The stream of the client's one request in flight, if it has exactly one.
    static std::optional<std::uint64_t>
    one_request_stream(Client const &client) {
        if (client._active_requests.size() != 1)
            return std::nullopt;
        return client._active_requests.begin()->first;
    }
    static bool
    holds_a_connection(Client const &client) {
        return client._h3 != nullptr;
    }
    /// A connect() given its addresses, as its lookup gives them: @p candidates, dialled in order.
    static bool
    dial(Client &client, std::vector<qb::io::endpoint> candidates, ConnectionCallback callback) {
        return client.dial(std::move(candidates), callback ? std::make_unique<Client::connect_place>(std::move(callback)) : nullptr,
                           client.deadline_from(std::chrono::steady_clock::now()));
    }
};
} // namespace qb::http3

inline void
http3_own_streams_test::HookServer::dispatch(qb::io::async::quic::event::peer_stop_sending const &ev) {
    if (qb::http3::ServerTestPeer::has_session(*this, ev.connection_id, ev.id))
        ++stops_meeting_a_session;
    Base::dispatch(ev);
}

/// What no transport makes: nghttp3's own refusal of a bind. Its control stream bound to @p stream_id beforehand,
/// nghttp3 refuses the bind of another one (NGHTTP3_ERR_INVALID_STATE): the bind's result is `false`, no exception.
template <>
struct qb::protocol::http3::ConnectionTestPeer<qb::protocol::http3::connection<http3_own_streams_test::ClientSide>> {
    static int
    bind_a_control_stream_first(qb::protocol::http3::connection<http3_own_streams_test::ClientSide> &connection,
                                std::uint64_t const                                                  stream_id) {
        return nghttp3_conn_bind_control_stream(connection._conn, static_cast<int64_t>(stream_id));
    }
};

using http3_own_streams_test::closed_critical_stream;
using http3_own_streams_test::CloseRead;
using http3_own_streams_test::general_protocol_error;
using http3_own_streams_test::internal_error;
using http3_own_streams_test::Outcome;
using http3_own_streams_test::pump;
using http3_own_streams_test::Told;
using qb::http::client_errc;
using qb::http3::ClientTestPeer;
using qb::http3::ServerTestPeer;

// One engine with the transport double, for a role; its stream open number `refuse_at` refused.
TEST(Http3OwnStreamsEngine, ABindThePeersCreditCutsShortIsFinalAndTheEngineRefusesEverySubmission) {
    using ServerConnection = qb::protocol::http3::connection<http3_own_streams_test::ServerSide>;
    using ClientConnection = qb::protocol::http3::connection<http3_own_streams_test::ClientSide>;
    for (int refuse_at = 1; refuse_at <= 3; ++refuse_at) {
        SCOPED_TRACE("the stream open number " + std::to_string(refuse_at) + " refused: a credit of " + std::to_string(refuse_at - 1));
        {
            http3_own_streams_test::ClientSide owner;
            owner.refuse_at = refuse_at;
            ClientConnection engine(owner, 0, ClientConnection::role::client);
            const auto [bound, why] = http3_own_streams_test::bind(engine);
            EXPECT_FALSE(bound);
            EXPECT_EQ(why, "stream open refused: no credit left");
            EXPECT_EQ(owner.opened.size(), static_cast<std::size_t>(refuse_at - 1));
            EXPECT_TRUE(owner.written.empty()) << "nothing of the engine's own streams is written before they are bound";
            // A partial bind leaves nothing to build on: a second one opens no stream and is refused at once.
            const auto opens_before       = owner.opens;
            const auto [again, again_why] = http3_own_streams_test::bind(engine);
            EXPECT_FALSE(again) << again_why;
            EXPECT_EQ(owner.opens, opens_before) << "the second bind opened streams again";
            // Every submission of a request is refused by the engine itself.
            qb::http::Request request{qb::io::uri("https://127.0.0.1:1/ok")};
            EXPECT_FALSE(engine.submit_request(0, request));
            EXPECT_FALSE(engine.submit_shutdown_notice());
            EXPECT_FALSE(engine.shutdown());
            EXPECT_TRUE(owner.written.empty());
        }
        {
            http3_own_streams_test::ServerSide owner;
            owner.refuse_at = refuse_at;
            ServerConnection engine(owner, 0, ServerConnection::role::server);
            const auto [bound, why] = http3_own_streams_test::bind(engine);
            EXPECT_FALSE(bound);
            EXPECT_EQ(why, "stream open refused: no credit left");
            EXPECT_EQ(owner.opened.size(), static_cast<std::size_t>(refuse_at - 1));
            const auto opens_before       = owner.opens;
            const auto [again, again_why] = http3_own_streams_test::bind(engine);
            EXPECT_FALSE(again) << again_why;
            EXPECT_EQ(owner.opens, opens_before) << "the second bind opened streams again";
            // Every submission of a response -- whole, or a streamed response's head -- and of a GOAWAY is refused.
            qb::http::Response response;
            response.status() = qb::http::status::OK;
            response.body()   = "ok";
            EXPECT_FALSE(engine.submit_response(0, response));
            EXPECT_FALSE(engine.begin_streamed_response(4, response));
            EXPECT_FALSE(engine.submit_shutdown_notice());
            EXPECT_FALSE(engine.shutdown());
            EXPECT_TRUE(owner.written.empty());
        }
    }
}

// The control: a transport that opens the three streams binds them, and the engine submits.
TEST(Http3OwnStreamsEngine, ABindWithTheThreeStreamsSubmitsAsBefore) {
    using ClientConnection = qb::protocol::http3::connection<http3_own_streams_test::ClientSide>;
    http3_own_streams_test::ClientSide owner;
    ClientConnection                   engine(owner, 0, ClientConnection::role::client);
    const auto [bound, why] = http3_own_streams_test::bind(engine);
    ASSERT_TRUE(bound) << why;
    EXPECT_EQ(owner.opened.size(), 3u);
    qb::http::Request request{qb::io::uri("https://127.0.0.1:1/ok")};
    EXPECT_TRUE(engine.submit_request(0, request));
}

// nghttp3 refuses the bind once the three streams are open -- the result, not an exception --: as final, and the
// engine refuses every submission all the same.
TEST(Http3OwnStreamsEngine, ABindNghttp3RefusesIsFinalAndTheEngineRefusesEverySubmission) {
    using ClientConnection = qb::protocol::http3::connection<http3_own_streams_test::ClientSide>;
    http3_own_streams_test::ClientSide owner;
    ClientConnection                   engine(owner, 0, ClientConnection::role::client);
    ASSERT_EQ(qb::protocol::http3::ConnectionTestPeer<ClientConnection>::bind_a_control_stream_first(engine, 102), 0);
    const auto [bound, why] = http3_own_streams_test::bind(engine);
    EXPECT_FALSE(bound);
    EXPECT_TRUE(why.empty()) << "an exception, where nghttp3's refusal is a result: " << why;
    EXPECT_EQ(owner.opens, 3);
    const auto [again, again_why] = http3_own_streams_test::bind(engine);
    EXPECT_FALSE(again) << again_why;
    EXPECT_EQ(owner.opens, 3) << "the second bind opened streams again";
    qb::http::Request request{qb::io::uri("https://127.0.0.1:1/ok")};
    EXPECT_FALSE(engine.submit_request(0, request));
    EXPECT_TRUE(owner.written.empty());
}

// The one table of a connection's start (bind_own_streams()), each row on its own engine, both roles: a credit of 1 or
// 2 is the peer's, established -- 0x0101, nothing opened --; a credit of 0, of three or more, or none told, and the
// streams are opened: bound, or any failure 0x0102, its cause named.
TEST(Http3OwnStreamsEngine, TheTableOfAConnectionsStart) {
    using ServerConnection = qb::protocol::http3::connection<http3_own_streams_test::ServerSide>;
    using ClientConnection = qb::protocol::http3::connection<http3_own_streams_test::ClientSide>;
    struct Row {
        std::string_view             what;
        std::optional<std::uint64_t> credit;
        int                          refuse_at;
        bool                         first_send_throws;
        std::uint64_t                code;
        int                          opens;  ///< the opens asked
        int                          opened; ///< the streams opened
        std::string_view             cause;
        bool                         thrown;
    };
    const Row rows[] = {
        {"a credit of 1", 1, 0, false, general_protocol_error, 0, 0,
         "the peer allows 1 unidirectional stream(s); RFC 9114 section 6.2 requires three", false},
        {"a credit of 2", 2, 0, false, general_protocol_error, 0, 0,
         "the peer allows 2 unidirectional stream(s); RFC 9114 section 6.2 requires three", false},
        {"a credit of 0, the first open refused", 0, 1, false, internal_error, 1, 0,
         "opening the control stream: stream open refused: no credit left", true},
        {"no credit told, the second open refused", std::nullopt, 2, false, internal_error, 2, 1,
         "opening the QPACK encoder stream: stream open refused: no credit left", true},
        {"a credit of 3, the third open refused", 3, 3, false, internal_error, 3, 2,
         "opening the QPACK decoder stream: stream open refused: no credit left", true},
        {"a credit of 3, the first write throws", 3, 0, true, internal_error, 3, 3,
         "the first write of the three streams: the transport refuses the first write", true},
        {"a credit of 0 that refuses nothing", 0, 0, false, 0, 3, 3, "", false},
        {"a credit of 3", 3, 0, false, 0, 3, 3, "", false},
        {"no credit told", std::nullopt, 0, false, 0, 3, 3, "", false},
    };
    const auto check = [](auto &engine, auto &owner, Row const &row) {
        SCOPED_TRACE(row.what);
        const auto outcome = engine.bind_own_streams(row.credit);
        EXPECT_EQ(outcome.close_code, row.code) << outcome.cause;
        EXPECT_EQ(outcome.bound(), row.code == 0);
        EXPECT_EQ(engine.bound(), row.code == 0) << "the engine's own fact and the outcome differ";
        EXPECT_EQ(outcome.cause, row.cause);
        EXPECT_EQ(static_cast<bool>(outcome.thrown), row.thrown);
        EXPECT_EQ(owner.opens, row.opens) << "the opens asked";
        EXPECT_EQ(static_cast<int>(owner.opened.size()), row.opened) << "the streams opened";
        if (row.code != internal_error)
            return; // bound; or a credit of 1 or 2, the engine untouched -- its caller drops it
        // A bind that failed is final: asked again, whatever the credit, it opens nothing and is refused.
        const auto opens_before = owner.opens;
        const auto again        = engine.bind_own_streams(3);
        EXPECT_EQ(again.close_code, internal_error);
        EXPECT_EQ(again.cause, "a bind that failed before");
        EXPECT_EQ(owner.opens, opens_before) << "a second bind opened streams again";
        EXPECT_FALSE(engine.bound());
    };
    for (auto const &row : rows) {
        {
            http3_own_streams_test::ClientSide owner;
            owner.refuse_at         = row.refuse_at;
            owner.first_send_throws = row.first_send_throws;
            ClientConnection engine(owner, 0, ClientConnection::role::client);
            check(engine, owner, row);
            qb::http::Request request{qb::io::uri("https://127.0.0.1:1/ok")};
            EXPECT_EQ(engine.submit_request(0, request), row.code == 0) << row.what;
        }
        {
            http3_own_streams_test::ServerSide owner;
            owner.refuse_at         = row.refuse_at;
            owner.first_send_throws = row.first_send_throws;
            ServerConnection engine(owner, 0, ServerConnection::role::server);
            check(engine, owner, row);
            EXPECT_EQ(engine.submit_shutdown_notice(), row.code == 0) << row.what;
        }
    }
}

// nghttp3's refusal of a bind -- a result --: this side's, 0x0102, the bind named with nghttp3's own words.
TEST(Http3OwnStreamsEngine, Nghttp3sRefusalOfABindIsThisSidesInTheTable) {
    using ClientConnection = qb::protocol::http3::connection<http3_own_streams_test::ClientSide>;
    http3_own_streams_test::ClientSide owner;
    ClientConnection                   engine(owner, 0, ClientConnection::role::client);
    ASSERT_EQ(qb::protocol::http3::ConnectionTestPeer<ClientConnection>::bind_a_control_stream_first(engine, 102), 0);
    const auto outcome = engine.bind_own_streams(100);
    EXPECT_EQ(outcome.close_code, internal_error);
    EXPECT_EQ(outcome.cause, std::string("nghttp3's bind of the control stream: ") + nghttp3_strerror(NGHTTP3_ERR_INVALID_STATE));
    EXPECT_FALSE(outcome.thrown);
    EXPECT_FALSE(engine.bound());
    EXPECT_EQ(owner.opens, 3);
}

class Http3OwnStreams : public ::testing::Test {
protected:
    void
    SetUp() override {
        ASSERT_TRUE(qb::http::test::certs_available());
        qb::io::async::init();
    }
};

// ----------------------------------------------------------------------------------------------------------- the client
// A server that allows the client fewer than three unidirectional streams: the connect fails, told once, the cause
// named; the request queued at it fails `unavailable` (nothing of it written: safe to send again); the client is not
// connected and holds no HTTP/3 connection; the server reads the client's close on the wire -- H3_GENERAL_PROTOCOL_ERROR
// with nothing opened for a credit of 1 or 2, H3_INTERNAL_ERROR for a credit of 0, which establishes nothing (its first
// open refused, nothing opened). The client's start is told once the server has read its handshake's last flight:
// the server has its handshake confirmed, and its Handshake keys gone, before the close arrives, which it reads
// as the application close it is. A close that rode with that flight was read in its Handshake packet, where RFC 9000
// section 10.2.3 sends an application close as a transport close, APPLICATION_ERROR (0x0c): measured 1 in 200.
TEST_F(Http3OwnStreams, AServerThatAllowsFewerThanThreeUnidirectionalStreamsFailsTheConnectAndTheRequestQueuedAtIt) {
    for (std::uint64_t credit = 0; credit < 3; ++credit) {
        SCOPED_TRACE("the server allows " + std::to_string(credit) + " unidirectional stream(s)");
        const auto port   = qb::http::test::ephemeral_udp_port();
        auto       server = http3_own_streams_test::server_on(port, credit);
        ASSERT_TRUE(server);
        Told    told;    // before the client
        Outcome outcome; //
        auto    client                = http3_own_streams_test::client_of(port);
        auto    counted               = std::make_unique<http3_own_streams_test::CountedOpens>();
        auto   *opens                 = counted.get();
        counted->hold_connected_until = http3_own_streams_test::has_established(*server);
        client->set_backend(std::move(counted));
        client->set_auto_reconnect(false);
        ASSERT_TRUE(client->connect([&told](bool ok, std::string const &why) {
            ++told.count;
            told.ok  = ok;
            told.why = why;
        }));
        ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port), outcome.taker()));
        ASSERT_TRUE(pump([&] { return outcome.count > 0 && told.count > 0; })) << outcome.text() << "; told " << told.count;
        ASSERT_EQ(opens->connected_released, 1) << "the case proves nothing: the start was not held";
        ASSERT_GT(opens->sent_while_connected_held, 0) << "the case proves nothing: the handshake's last flight did not leave first";
        ASSERT_TRUE(pump([&] { return server->closed.count > 0; })) << "the server read no close";
        static_cast<void>(pump([] { return false; }, 100ms)); // a second word, if any, has come by now
        std::cout << "[own streams] server credit " << credit << ": connect told " << told.count << " time(s), ok=" << told.ok << " \""
                  << told.why << "\"; request: " << outcome.text() << "; the server read the close " << server->closed.count
                  << " time(s): reason " << static_cast<int>(server->closed.reason) << ", code " << server->closed.code << " \""
                  << server->closed.phrase << "\"; opens asked " << opens->unidirectional_asked << ", opened " << opens->unidirectional_opened
                  << "; attempts " << ClientTestPeer::attempts(*client) << std::endl;
        EXPECT_EQ(told.count, 1);
        EXPECT_FALSE(told.ok);
        const std::string cause =
            credit == 0 ? "opening the control stream: ngtcp2 stream open failed with -206"
                        : "the peer allows " + std::to_string(credit) + " unidirectional stream(s); RFC 9114 section 6.2 requires three";
        EXPECT_EQ(told.why, "HTTP/3 control and QPACK streams could not be opened: " + cause);
        EXPECT_EQ(outcome.count, 1) << outcome.text();
        EXPECT_EQ(outcome.status, 503) << outcome.text();
        EXPECT_EQ(outcome.failure, client_errc::unavailable) << outcome.text();
        EXPECT_TRUE(qb::http::safe_to_send_again(outcome.failure));
        EXPECT_EQ(outcome.body, told.why) << outcome.text();
        EXPECT_FALSE(client->is_connected());
        EXPECT_FALSE(ClientTestPeer::holds_a_connection(*client));
        EXPECT_EQ(server->handled, 0);
        EXPECT_EQ(server->closed.reason, qb::io::quic::disconnect_reason::application_close) << server->closed.phrase;
        EXPECT_EQ(server->closed.code, credit == 0 ? internal_error : general_protocol_error) << server->closed.phrase;
        EXPECT_EQ(opens->unidirectional_asked, credit == 0 ? 1 : 0) << "a credit of 1 or 2 opens nothing; a 0, the first open, refused";
        EXPECT_EQ(opens->unidirectional_opened, 0);
        EXPECT_EQ(ServerTestPeer::refused(*server), 0u) << "the record of a refusal outlived the connection's close";
        client->disconnect();
        server->close();
    }
}

// connect() alone against such a server: told once, `false`; the client is not connected afterwards, and a request
// pushed later connects again and fails the same way -- one attempt per call, the application's.
TEST_F(Http3OwnStreams, AConnectAloneIsToldOnceAndARequestPushedLaterFailsTheSame) {
    const auto port   = qb::http::test::ephemeral_udp_port();
    auto       server = http3_own_streams_test::server_on(port, 2);
    ASSERT_TRUE(server);
    Told    told;
    Outcome outcome;
    auto    client = http3_own_streams_test::client_of(port);
    client->set_auto_reconnect(false);
    ASSERT_TRUE(client->connect([&told](bool ok, std::string const &why) {
        ++told.count;
        told.ok  = ok;
        told.why = why;
    }));
    ASSERT_TRUE(pump([&] { return told.count > 0; }, 4s));
    static_cast<void>(pump([] { return false; }, 100ms));
    EXPECT_EQ(told.count, 1);
    EXPECT_FALSE(told.ok) << told.why;
    EXPECT_FALSE(client->is_connected());
    EXPECT_FALSE(ClientTestPeer::holds_a_connection(*client));
    EXPECT_EQ(ClientTestPeer::attempts(*client), 1u);
    ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port), outcome.taker()));
    ASSERT_TRUE(pump([&] { return outcome.count > 0; }, 4s)) << outcome.text();
    EXPECT_EQ(outcome.status, 503) << outcome.text();
    EXPECT_EQ(outcome.failure, client_errc::unavailable) << outcome.text();
    EXPECT_FALSE(client->is_connected());
    EXPECT_EQ(ClientTestPeer::attempts(*client), 2u);
    EXPECT_EQ(server->handled, 0);
    client->disconnect();
    server->close();
}

// Automatic reconnection, on and with its default policy, against such a server: one push makes ONE connect -- the
// failed connect fails what waited on it, so nothing is left to reconnect for. Counted on both sides.
TEST_F(Http3OwnStreams, AutomaticReconnectionMakesOneConnectPerRequestAgainstSuchAServer) {
    const auto port   = qb::http::test::ephemeral_udp_port();
    auto       server = http3_own_streams_test::server_on(port, 2);
    ASSERT_TRUE(server);
    Outcome outcome;
    auto    client = http3_own_streams_test::client_of(port); // automatic reconnection: on, by default
    ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port), outcome.taker()));
    ASSERT_TRUE(pump([&] { return outcome.count > 0; }, 4s)) << outcome.text();
    // A reconnection starts inside the turn that tells the failure: a window of 500 ms more can only miss a late one.
    static_cast<void>(pump([] { return false; }, 500ms));
    std::cout << "[own streams] automatic reconnection on: " << outcome.text() << "; attempts " << ClientTestPeer::attempts(*client)
              << "; closes the server read " << server->closed.count << ", connections it was told " << server->connected << std::endl;
    EXPECT_EQ(outcome.count, 1) << outcome.text();
    EXPECT_EQ(outcome.failure, client_errc::unavailable) << outcome.text();
    EXPECT_EQ(ClientTestPeer::attempts(*client), 1u) << "the client connected again";
    EXPECT_EQ(server->closed.count, 1) << "the server read another number of connections' closes";
    EXPECT_FALSE(client->is_connected());
    EXPECT_FALSE(client->is_connecting());
    client->disconnect();
    server->close();
}

// An application that pushes again from the failure of each request -- three in all here --: each push is one connect,
// each fails the same way and is answered once; the close of the attempt before never reaches the next one.
TEST_F(Http3OwnStreams, ARequestPushedFromTheFailureOfAnotherIsOneMoreConnectAndFailsTheSame) {
    const auto port   = qb::http::test::ephemeral_udp_port();
    auto       server = http3_own_streams_test::server_on(port, 2);
    ASSERT_TRUE(server);
    std::vector<Outcome>             outcomes(3);
    std::size_t                      answered = 0;
    auto                             client   = http3_own_streams_test::client_of(port);
    std::function<void(std::size_t)> push_from;
    // Drop replies from client teardown before they can call a destroyed push_from.
    const auto lifetime = std::make_shared<char>();
    push_from           = [&](std::size_t const index) {
        ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port),
                                         [&, index, alive = std::weak_ptr<char>(lifetime)](qb::http::Response response) {
                                             if (alive.expired())
                                                 return;
                                             outcomes[index].take(std::move(response));
                                             ++answered;
                                             if (index + 1 < outcomes.size())
                                                 push_from(index + 1);
                                         }));
    };
    push_from(0);
    ASSERT_TRUE(pump([&] { return answered == outcomes.size(); }, 8s)) << answered << " answered";
    static_cast<void>(pump([] { return false; }, 300ms));
    std::cout << "[own streams] pushed from each failure: " << answered << " answered; attempts " << ClientTestPeer::attempts(*client)
              << "; closes the server read " << server->closed.count << std::endl;
    for (auto const &outcome : outcomes) {
        EXPECT_EQ(outcome.count, 1) << outcome.text();
        EXPECT_EQ(outcome.failure, client_errc::unavailable) << outcome.text();
    }
    EXPECT_EQ(ClientTestPeer::attempts(*client), outcomes.size());
    EXPECT_EQ(server->closed.count, static_cast<int>(outcomes.size()));
    EXPECT_FALSE(client->is_connected());
    client->disconnect();
    server->close();
}

// The control: a server that allows three serves the request on one connection.
TEST_F(Http3OwnStreams, AServerThatAllowsThreeUnidirectionalStreamsIsServed) {
    const auto port   = qb::http::test::ephemeral_udp_port();
    auto       server = http3_own_streams_test::server_on(port, 3);
    ASSERT_TRUE(server);
    Told    told;
    Outcome outcome;
    auto    client = http3_own_streams_test::client_of(port);
    ASSERT_TRUE(client->connect([&told](bool ok, std::string const &why) {
        ++told.count;
        told.ok  = ok;
        told.why = why;
    }));
    ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port), outcome.taker()));
    ASSERT_TRUE(pump([&] { return outcome.count > 0; }, 4s)) << outcome.text();
    EXPECT_EQ(told.count, 1);
    EXPECT_TRUE(told.ok) << told.why;
    EXPECT_EQ(outcome.status, 200) << outcome.text();
    EXPECT_FALSE(outcome.failure);
    EXPECT_TRUE(client->is_connected());
    EXPECT_EQ(ClientTestPeer::attempts(*client), 1u);
    client->disconnect();
    server->close();
}

// ----------------------------------------------------------------------------------------------------------- the server
// A client that allows the server fewer than three unidirectional streams sends a request: the server closes the
// connection, read by the client on the wire -- H3_GENERAL_PROTOCOL_ERROR with nothing opened for a credit of 1 or 2,
// H3_INTERNAL_ERROR for a credit of 0, which establishes nothing (its first open refused, nothing opened) --; no handler
// runs, and the server's application hears neither the connection nor its close. The request, written, fails as a
// connection closed under it: `connection_closed`.
TEST_F(Http3OwnStreams, AClientThatAllowsFewerThanThreeUnidirectionalStreamsIsClosedAndNothingAboveTheConnectionSeesIt) {
    for (std::uint64_t credit = 0; credit < 3; ++credit) {
        SCOPED_TRACE("the client allows " + std::to_string(credit) + " unidirectional stream(s)");
        const auto port    = qb::http::test::ephemeral_udp_port();
        auto       counted = std::make_unique<http3_own_streams_test::CountedOpens>();
        auto      *opens   = counted.get();
        auto       server  = http3_own_streams_test::server_on(port, 100, std::move(counted));
        ASSERT_TRUE(server);
        Outcome outcome;
        auto    client = http3_own_streams_test::client_of(port, credit);
        client->set_auto_reconnect(false);
        ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port), outcome.taker()));
        ASSERT_TRUE(pump([&] { return outcome.count > 0; })) << outcome.text();
        static_cast<void>(pump([] { return false; }, 100ms));
        std::cout << "[own streams] client credit " << credit << ": request: " << outcome.text() << "; the client read the close "
                  << client->closed.count << " time(s): reason " << static_cast<int>(client->closed.reason) << ", code " << client->closed.code
                  << " \"" << client->closed.phrase << "\"; server: handled " << server->handled << ", told connected " << server->connected
                  << ", told closed " << server->closed.count << "; opens asked " << opens->unidirectional_asked << ", opened "
                  << opens->unidirectional_opened << std::endl;
        const auto code = credit == 0 ? internal_error : general_protocol_error;
        EXPECT_EQ(outcome.count, 1) << outcome.text();
        EXPECT_EQ(outcome.status, 503) << outcome.text();
        EXPECT_EQ(outcome.failure, client_errc::connection_closed) << outcome.text();
        EXPECT_NE(outcome.body.find("(" + std::to_string(code) + ", the server's HTTP/3 code)"), std::string::npos) << outcome.body;
        EXPECT_EQ(client->closed.reason, qb::io::quic::disconnect_reason::application_close) << client->closed.phrase;
        EXPECT_EQ(client->closed.code, code) << client->closed.phrase;
        EXPECT_EQ(server->handled, 0);
        EXPECT_EQ(server->connected, 0) << "the server's application heard the connection";
        EXPECT_EQ(server->closed.count, 0) << "the server's application heard the connection's close";
        // One bind, and only one -- none for a credit of 1 or 2. What the connection's streams delivered after the
        // refusal -- the client's control, QPACK and request streams -- was dropped, never a bind again.
        EXPECT_EQ(opens->unidirectional_asked, credit == 0 ? 1 : 0);
        EXPECT_EQ(opens->unidirectional_opened, 0);
        client->disconnect();
        server->close();
    }
}

// nghttp3 refuses the bind of the server's own streams -- a result, not an exception: the third stream's identifier is
// the first one's --: this side's failure, H3_INTERNAL_ERROR read by the client, nothing above the connection.
TEST_F(Http3OwnStreams, AServerWhoseOwnStreamsNghttp3RefusesToBindClosesTheConnection) {
    if (!http3_own_streams_test::nghttp3_refuses_a_stream_bound_twice(true))
        GTEST_SKIP() << "this nghttp3 binds a stream identifier twice: its refusal of a bind cannot be made";
    const auto port           = qb::http::test::ephemeral_udp_port();
    auto       counted        = std::make_unique<http3_own_streams_test::CountedOpens>();
    counted->repeat_the_first = true;
    auto server               = http3_own_streams_test::server_on(port, 100, std::move(counted));
    ASSERT_TRUE(server);
    Outcome outcome;
    auto    client = http3_own_streams_test::client_of(port);
    client->set_auto_reconnect(false);
    ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port), outcome.taker()));
    ASSERT_TRUE(pump([&] { return outcome.count > 0; })) << outcome.text();
    std::cout << "[own streams] the server's bind refused by nghttp3: " << outcome.text() << "; the client read the close: code "
              << client->closed.code << " \"" << client->closed.phrase << "\"" << std::endl;
    EXPECT_EQ(outcome.status, 503) << outcome.text();
    EXPECT_EQ(outcome.failure, client_errc::connection_closed) << outcome.text();
    EXPECT_EQ(client->closed.code, internal_error) << client->closed.phrase;
    EXPECT_EQ(server->handled, 0);
    EXPECT_EQ(server->connected, 0);
    EXPECT_EQ(server->closed.count, 0);
    client->disconnect();
    server->close();
}

// nghttp3 refuses the bind of the client's own streams: the connect fails the same way, the bind named in nghttp3's
// words; the server reads H3_INTERNAL_ERROR.
TEST_F(Http3OwnStreams, AClientWhoseOwnStreamsNghttp3RefusesToBindFailsTheConnect) {
    if (!http3_own_streams_test::nghttp3_refuses_a_stream_bound_twice(false))
        GTEST_SKIP() << "this nghttp3 binds a stream identifier twice: its refusal of a bind cannot be made";
    const auto port   = qb::http::test::ephemeral_udp_port();
    auto       server = http3_own_streams_test::server_on(port);
    ASSERT_TRUE(server);
    Told    told;
    Outcome outcome;
    auto    client                = http3_own_streams_test::client_of(port);
    auto    counted               = std::make_unique<http3_own_streams_test::CountedOpens>();
    counted->repeat_the_first     = true;
    counted->hold_connected_until = http3_own_streams_test::has_established(*server);
    auto *opens                   = counted.get();
    client->set_backend(std::move(counted));
    client->set_auto_reconnect(false);
    ASSERT_TRUE(client->connect([&told](bool ok, std::string const &why) {
        ++told.count;
        told.ok  = ok;
        told.why = why;
    }));
    ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port), outcome.taker()));
    ASSERT_TRUE(pump([&] { return outcome.count > 0 && told.count > 0; })) << outcome.text();
    ASSERT_TRUE(pump([&] { return server->closed.count > 0; })) << "the server read no close";
    ASSERT_EQ(opens->connected_released, 1) << "the case proves nothing: the start was not held";
    ASSERT_GT(opens->sent_while_connected_held, 0) << "the case proves nothing: the handshake's last flight did not leave first";
    std::cout << "[own streams] the client's bind refused by nghttp3: told \"" << told.why << "\"; " << outcome.text()
              << "; the server read the close: code " << server->closed.code << std::endl;
    EXPECT_EQ(told.count, 1);
    EXPECT_EQ(told.why, std::string("HTTP/3 control and QPACK streams could not be opened: nghttp3's bind of the QPACK streams: ")
                            + nghttp3_strerror(NGHTTP3_ERR_INVALID_ARGUMENT));
    EXPECT_EQ(outcome.status, 503) << outcome.text();
    EXPECT_EQ(outcome.failure, client_errc::unavailable) << outcome.text();
    EXPECT_FALSE(client->is_connected());
    EXPECT_EQ(server->closed.code, internal_error) << server->closed.phrase;
    client->disconnect();
    server->close();
}

// The other failures of a bind, each this side's -- nothing establishes the peer's --: a backend that tells no credit
// and a peer that allows none (the first open refused by the transport), the first write throwing, the second open
// refused where the peer allows three. Each is closed H3_INTERNAL_ERROR and read so by the peer, on each role.
TEST_F(Http3OwnStreams, AnyOtherFailureOfABindIsThisSidesAndClosedInternalError) {
    enum class how { no_credit_told_and_none_allowed, first_write_throws, second_open_refused };
    for (const auto shape : {how::no_credit_told_and_none_allowed, how::first_write_throws, how::second_open_refused}) {
        const auto shaped = [shape](http3_own_streams_test::CountedOpens &backend) {
            backend.tells_no_credit   = shape == how::no_credit_told_and_none_allowed;
            backend.first_send_throws = shape == how::first_write_throws;
            backend.refuse_open_at    = shape == how::second_open_refused ? 2 : 0;
        };
        const std::uint64_t allowed = shape == how::no_credit_told_and_none_allowed ? 0 : 3;
        {
            SCOPED_TRACE("the server's bind, shape " + std::to_string(static_cast<int>(shape)));
            const auto port    = qb::http::test::ephemeral_udp_port();
            auto       counted = std::make_unique<http3_own_streams_test::CountedOpens>();
            shaped(*counted);
            auto server = http3_own_streams_test::server_on(port, 100, std::move(counted));
            ASSERT_TRUE(server);
            Outcome outcome;
            auto    client = http3_own_streams_test::client_of(port, allowed);
            client->set_auto_reconnect(false);
            ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port), outcome.taker()));
            ASSERT_TRUE(pump([&] { return outcome.count > 0; })) << outcome.text();
            EXPECT_EQ(outcome.status, 503) << outcome.text();
            EXPECT_EQ(client->closed.code, internal_error) << client->closed.phrase;
            EXPECT_EQ(server->handled, 0);
            EXPECT_EQ(server->connected, 0);
            EXPECT_EQ(server->closed.count, 0);
            client->disconnect();
            server->close();
        }
        {
            SCOPED_TRACE("the client's bind, shape " + std::to_string(static_cast<int>(shape)));
            const auto port   = qb::http::test::ephemeral_udp_port();
            auto       server = http3_own_streams_test::server_on(port, allowed);
            ASSERT_TRUE(server);
            Told    told;
            Outcome outcome;
            auto    client  = http3_own_streams_test::client_of(port);
            auto    counted = std::make_unique<http3_own_streams_test::CountedOpens>();
            shaped(*counted);
            counted->hold_connected_until = http3_own_streams_test::has_established(*server);
            auto *opens                   = counted.get();
            client->set_backend(std::move(counted));
            client->set_auto_reconnect(false);
            ASSERT_TRUE(client->connect([&told](bool ok, std::string const &why) {
                ++told.count;
                told.ok  = ok;
                told.why = why;
            }));
            ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port), outcome.taker()));
            ASSERT_TRUE(pump([&] { return outcome.count > 0 && told.count > 0; })) << outcome.text();
            ASSERT_TRUE(pump([&] { return server->closed.count > 0; })) << "the server read no close";
            ASSERT_EQ(opens->connected_released, 1) << "the case proves nothing: the start was not held";
            std::cout << "[own streams] shape " << static_cast<int>(shape) << ": told \"" << told.why << "\"; the server read code "
                      << server->closed.code << std::endl;
            EXPECT_EQ(told.count, 1);
            EXPECT_FALSE(told.ok);
            EXPECT_EQ(told.why.rfind("HTTP/3 control and QPACK streams could not be opened: ", 0), 0u) << told.why;
            EXPECT_EQ(outcome.failure, client_errc::unavailable) << outcome.text();
            EXPECT_EQ(server->closed.code, internal_error) << server->closed.phrase;
            EXPECT_FALSE(client->is_connected());
            client->disconnect();
            server->close();
        }
    }
}

// Several connections, one of them such a client: the others are served, before and after it, and one that was
// served before is served again after.
TEST_F(Http3OwnStreams, TheServerServesItsOtherConnectionsBesideSuchAClient) {
    const auto port   = qb::http::test::ephemeral_udp_port();
    auto       server = http3_own_streams_test::server_on(port);
    ASSERT_TRUE(server);
    Outcome before, refused, after, again;
    auto    first  = http3_own_streams_test::client_of(port);
    auto    second = http3_own_streams_test::client_of(port, 2);
    auto    third  = http3_own_streams_test::client_of(port);
    second->set_auto_reconnect(false);
    ASSERT_TRUE(first->push_request(http3_own_streams_test::get(port), before.taker()));
    ASSERT_TRUE(pump([&] { return before.count > 0; }, 4s)) << before.text();
    ASSERT_TRUE(second->push_request(http3_own_streams_test::get(port), refused.taker()));
    ASSERT_TRUE(third->push_request(http3_own_streams_test::get(port), after.taker()));
    ASSERT_TRUE(pump([&] { return refused.count > 0 && after.count > 0; }, 4s)) << refused.text() << " / " << after.text();
    ASSERT_TRUE(first->push_request(http3_own_streams_test::get(port), again.taker()));
    ASSERT_TRUE(pump([&] { return again.count > 0; }, 4s)) << again.text();
    EXPECT_EQ(before.status, 200) << before.text();
    EXPECT_EQ(after.status, 200) << after.text();
    EXPECT_EQ(again.status, 200) << again.text();
    EXPECT_EQ(refused.status, 503) << refused.text();
    EXPECT_EQ(second->closed.code, general_protocol_error) << second->closed.phrase;
    EXPECT_EQ(server->handled, 3);
    EXPECT_EQ(server->connected, 2) << "the server's application heard the refused connection";
    EXPECT_TRUE(first->is_connected());
    EXPECT_TRUE(third->is_connected());
    first->disconnect();
    second->disconnect();
    third->disconnect();
    server->close();
}

// The control: a client that allows three is served, and the server's application hears its connection.
TEST_F(Http3OwnStreams, AClientThatAllowsThreeUnidirectionalStreamsIsServed) {
    const auto port   = qb::http::test::ephemeral_udp_port();
    auto       server = http3_own_streams_test::server_on(port);
    ASSERT_TRUE(server);
    Outcome outcome;
    auto    client = http3_own_streams_test::client_of(port, 3);
    ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port), outcome.taker()));
    ASSERT_TRUE(pump([&] { return outcome.count > 0; }, 4s)) << outcome.text();
    EXPECT_EQ(outcome.status, 200) << outcome.text();
    EXPECT_EQ(server->handled, 1);
    EXPECT_EQ(server->connected, 1);
    client->disconnect();
    server->close();
}

// ------------------------------------------------------------------------------------- a connection whose close is read
// A well-behaved client that closes inside its own connect callback: its close and the server's start of the connection
// come in one batch of the transport's events, and the credit the server reads there is 0 -- what the transport also
// reads for a peer that allows none. The server names it nothing: it never asks a close H3_GENERAL_PROTOCOL_ERROR, and a
// client connected beside it is served before and after.
TEST_F(Http3OwnStreams, AClientThatClosesInsideItsConnectCallbackIsNeverNamedAViolator) {
    for (const bool beside_another : {false, true}) {
        SCOPED_TRACE(beside_another ? "beside another client" : "alone");
        const auto port    = qb::http::test::ephemeral_udp_port();
        auto       counted = std::make_unique<http3_own_streams_test::CountedOpens>();
        auto      *asked   = counted.get();
        auto       server  = http3_own_streams_test::server_on(port, 100, std::move(counted));
        ASSERT_TRUE(server);
        Outcome before, after;
        auto    other = http3_own_streams_test::client_of(port);
        if (beside_another) {
            ASSERT_TRUE(other->push_request(http3_own_streams_test::get(port), before.taker()));
            ASSERT_TRUE(pump([&] { return before.count > 0; })) << before.text();
        }
        Told  told;
        auto  closing = http3_own_streams_test::client_of(port);
        auto *raw     = closing.get();
        closing->set_auto_reconnect(false);
        ASSERT_TRUE(closing->connect([&told, raw](bool ok, std::string const &why) {
            ++told.count;
            told.ok  = ok;
            told.why = why;
            if (ok)
                raw->disconnect();
        }));
        ASSERT_TRUE(pump([&] { return told.count > 0; })) << "the connect was never told";
        static_cast<void>(pump([] { return false; }, 300ms)); // its close and the server's reading of it have crossed
        if (beside_another) {
            ASSERT_TRUE(other->push_request(http3_own_streams_test::get(port), after.taker()));
            ASSERT_TRUE(pump([&] { return after.count > 0; })) << after.text();
            EXPECT_EQ(before.status, 200) << before.text();
            EXPECT_EQ(after.status, 200) << after.text();
        }
        std::cout << "[own streams] a client closing in its connect callback, " << (beside_another ? "beside another" : "alone") << ": told "
                  << told.count << " ok=" << told.ok << "; the server asked " << asked->closes_asked.size() << " close(s); hooks connected "
                  << server->connected << ", closed " << server->closed.count << std::endl;
        EXPECT_TRUE(told.ok) << told.why;
        for (auto const &[connection, code] : asked->closes_asked)
            EXPECT_NE(code, general_protocol_error) << "the server named connection " << connection << " a violator";
        EXPECT_EQ(ServerTestPeer::refused(*server), 0u) << "the record of a refusal outlived the connection's close";
        other->disconnect();
        closing->disconnect();
        server->close();
    }
}

// A client that sends one request and is gone at once -- destroyed as soon as its request has left --, beside a client
// already served: the server reads its close in the batch of events that starts its connection, and the bind of that
// connection finds it closed. No violation of anything: the server never names it a violator, keeps no record of it once
// its close is read, and the other client is served after it. qb-io takes such an open on the connection it still holds,
// inert, and the connection binds. The transport hands the request or the close in a later batch now and then (1 run in
// 7 measured): a new client goes the same way until one's request and close come in the batch of its start, five at most.
TEST_F(Http3OwnStreams, AClientGoneAtOnceAfterItsRequestBesideAnotherLeavesTheOtherServed) {
    const auto port    = qb::http::test::ephemeral_udp_port();
    auto       counted = std::make_unique<http3_own_streams_test::CountedOpens>();
    auto      *asked   = counted.get();
    auto       server  = http3_own_streams_test::server_on(port, 100, std::move(counted));
    ASSERT_TRUE(server);
    Outcome before, after;
    auto    other = http3_own_streams_test::client_of(port);
    ASSERT_TRUE(other->push_request(http3_own_streams_test::get(port), before.taker()));
    ASSERT_TRUE(pump([&] { return before.count > 0; })) << before.text();
    int gone = 0, told = 0;
    for (; gone < 5 && asked->data_and_close_in_the_batch_of_their_start == 0; ++gone) {
        Outcome outcome;
        {
            auto client = http3_own_streams_test::client_of(port);
            client->set_auto_reconnect(false);
            ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port), outcome.taker()));
            ASSERT_TRUE(pump([&] { return client->is_connected() && client->get_active_request_count() == 1; }))
                << "the case proves nothing: the request never left";
        } // gone at once: its close follows its request
        static_cast<void>(pump([] { return false; }, 300ms)); // the server has read the close
        told += outcome.count;
    }
    ASSERT_TRUE(other->push_request(http3_own_streams_test::get(port), after.taker()));
    ASSERT_TRUE(pump([&] { return after.count > 0; })) << after.text();
    std::cout << "[own streams] clients gone at once beside another: " << gone << ", a close in the batch of its start "
              << asked->closed_in_the_batch_of_their_start << ", with its request " << asked->data_and_close_in_the_batch_of_their_start
              << "; the server asked " << asked->closes_asked.size() << " close(s); their requests told " << told
              << "; the other, after: " << after.text() << std::endl;
    ASSERT_EQ(asked->data_and_close_in_the_batch_of_their_start, 1)
        << "the case proves nothing: no request and close came in the batch of a connection's start";
    EXPECT_EQ(before.status, 200) << before.text();
    EXPECT_EQ(after.status, 200) << after.text();
    EXPECT_EQ(told, gone) << "a request of a client gone was told other than once";
    for (auto const &[connection, code] : asked->closes_asked)
        EXPECT_NE(code, general_protocol_error) << "the server named connection " << connection << " a violator";
    EXPECT_EQ(ServerTestPeer::refused(*server), 0u) << "the record of a refusal outlived the connection's close";
    other->disconnect();
    server->close();
}

// ------------------------------------------------------------------------- a transport that fails under the bind's write
// The client's transport fails under the first write of its own streams -- its datagram refused by the system, a close
// qb-io tells at once, under the send --, automatic reconnection off: the connect is told once, `false`, the cause the
// transport's; the request queued at it fails `unavailable`; afterwards the client is not connected, holds no engine,
// its endpoint is closed, and a request pushed later is answered by a NEW connect. Marked connected after the bind,
// the client sat on a closed endpoint: a later request waited for its deadline.
TEST_F(Http3OwnStreams, ATransportThatFailsUnderTheBindsFirstWriteFailsTheConnectAndNothingIsMarked) {
    const auto port   = qb::http::test::ephemeral_udp_port();
    auto       server = http3_own_streams_test::server_on(port);
    ASSERT_TRUE(server);
    Told    told;
    Outcome first, later;
    auto    client                  = http3_own_streams_test::client_of(port);
    auto    backend                 = std::make_unique<http3_own_streams_test::CountedOpens>();
    auto   *poison                  = backend.get();
    backend->fails_after_first_send = true;
    client->set_backend(std::move(backend));
    client->set_auto_reconnect(false);
    ASSERT_TRUE(client->connect([&told](bool ok, std::string const &why) {
        ++told.count;
        told.ok  = ok;
        told.why = why;
    }));
    ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port), first.taker()));
    ASSERT_TRUE(pump([&] { return first.count > 0 && told.count > 0; })) << first.text() << "; told " << told.count;
    static_cast<void>(pump([] { return false; }, 200ms));
    std::cout << "[own streams] transport failed under the bind: poisoned " << poison->poisoned << "; told " << told.count << " ok=" << told.ok
              << " \"" << told.why << "\"; first: " << first.text() << "; connected " << client->is_connected() << ", engine "
              << ClientTestPeer::holds_a_connection(*client) << ", endpoint open " << client->is_open() << ", attempts "
              << ClientTestPeer::attempts(*client) << std::endl;
    ASSERT_GT(poison->poisoned, 0) << "the case proves nothing: no datagram was refused";
    EXPECT_EQ(told.count, 1);
    EXPECT_FALSE(told.ok);
    EXPECT_EQ(told.why.rfind("QUIC UDP write failed", 0), 0u) << told.why;
    EXPECT_EQ(first.count, 1) << first.text();
    EXPECT_EQ(first.failure, client_errc::unavailable) << first.text();
    EXPECT_FALSE(client->is_connected());
    EXPECT_FALSE(client->is_connecting());
    EXPECT_FALSE(ClientTestPeer::holds_a_connection(*client));
    EXPECT_FALSE(client->is_open());
    EXPECT_EQ(ClientTestPeer::attempts(*client), 1u);
    ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port), later.taker()));
    ASSERT_TRUE(pump([&] { return later.count > 0; })) << later.text();
    EXPECT_EQ(later.status, 200) << later.text();
    EXPECT_EQ(ClientTestPeer::attempts(*client), 2u) << "the request pushed later was not answered by a new connect";
    EXPECT_EQ(told.count, 1) << "the failed connect was told again";
    client->disconnect();
    server->close();
}

// The same with automatic reconnection on and connect() alone -- nothing queued, nothing to reconnect for --: not
// connected afterwards, and a connect() asked again dials anew and is told `true`.
TEST_F(Http3OwnStreams, ATransportThatFailsUnderTheBindsFirstWriteLeavesNothingToReconnectAndAConnectDialsAnew) {
    const auto port   = qb::http::test::ephemeral_udp_port();
    auto       server = http3_own_streams_test::server_on(port);
    ASSERT_TRUE(server);
    Told  told, again;
    auto  client                    = http3_own_streams_test::client_of(port); // automatic reconnection: on, by default
    auto  backend                   = std::make_unique<http3_own_streams_test::CountedOpens>();
    auto *poison                    = backend.get();
    backend->fails_after_first_send = true;
    client->set_backend(std::move(backend));
    ASSERT_TRUE(client->connect([&told](bool ok, std::string const &why) {
        ++told.count;
        told.ok  = ok;
        told.why = why;
    }));
    ASSERT_TRUE(pump([&] { return told.count > 0; }));
    static_cast<void>(pump([] { return false; }, 300ms)); // a reconnection would have started by now
    ASSERT_GT(poison->poisoned, 0) << "the case proves nothing: no datagram was refused";
    EXPECT_EQ(told.count, 1);
    EXPECT_FALSE(told.ok) << told.why;
    EXPECT_FALSE(client->is_connected());
    EXPECT_FALSE(client->is_open());
    EXPECT_EQ(ClientTestPeer::attempts(*client), 1u) << "a reconnection ran with nothing to reconnect for";
    ASSERT_TRUE(client->connect([&again](bool ok, std::string const &why) {
        ++again.count;
        again.ok  = ok;
        again.why = why;
    }));
    ASSERT_TRUE(pump([&] { return again.count > 0; }));
    EXPECT_TRUE(again.ok) << again.why;
    EXPECT_TRUE(client->is_connected());
    EXPECT_TRUE(client->is_open());
    EXPECT_EQ(ClientTestPeer::attempts(*client), 2u);
    EXPECT_EQ(told.count, 1);
    client->disconnect();
    server->close();
}

// Two addresses: the transport of the first attempt fails under the bind's first write, and the close's handler dials
// the second -- under the bind. The code after the bind marks nothing of the dead attempt: the connect is told once,
// `true`, when the SECOND connection is up (the endpoint connected, two attempts), and its request is served.
TEST_F(Http3OwnStreams, ATransportThatFailsUnderTheBindWithAnAddressLeftIsToldOnceWhenTheNextIsUp) {
    const auto port   = qb::http::test::ephemeral_udp_port();
    auto       server = http3_own_streams_test::server_on(port);
    ASSERT_TRUE(server);
    Told                                                told;
    std::optional<qb::io::async::quic::endpoint::state> state_when_told;
    std::uint64_t                                       attempts_when_told = 0;
    Outcome                                             outcome;
    auto                                                client  = http3_own_streams_test::client_of(port);
    auto                                               *raw     = client.get();
    auto                                                backend = std::make_unique<http3_own_streams_test::CountedOpens>();
    auto                                               *poison  = backend.get();
    backend->fails_after_first_send                             = true;
    client->set_backend(std::move(backend));
    client->set_auto_reconnect(false);
    const qb::io::endpoint address("127.0.0.1", port);
    ASSERT_TRUE(ClientTestPeer::dial(*client, {address, address}, [&, raw](bool ok, std::string const &why) {
        ++told.count;
        told.ok            = ok;
        told.why           = why;
        state_when_told    = raw->current_state();
        attempts_when_told = ClientTestPeer::attempts(*raw);
    }));
    ASSERT_TRUE(pump([&] { return told.count > 0; }));
    static_cast<void>(pump([] { return false; }, 300ms));
    ASSERT_GT(poison->poisoned, 0) << "the case proves nothing: no datagram was refused";
    ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port), outcome.taker()));
    ASSERT_TRUE(pump([&] { return outcome.count > 0; })) << outcome.text();
    std::cout << "[own streams] two addresses: told " << told.count << " ok=" << told.ok << " \"" << told.why << "\" in state "
              << static_cast<int>(state_when_told.value_or(qb::io::async::quic::endpoint::state::idle)) << " at attempt " << attempts_when_told
              << "; request " << outcome.text() << "; attempts " << ClientTestPeer::attempts(*client) << std::endl;
    EXPECT_EQ(told.count, 1);
    EXPECT_TRUE(told.ok) << told.why;
    EXPECT_EQ(state_when_told, qb::io::async::quic::endpoint::state::connected) << "told while the second address was still dialled";
    EXPECT_EQ(attempts_when_told, 2u);
    EXPECT_EQ(outcome.status, 200) << outcome.text();
    EXPECT_EQ(ClientTestPeer::attempts(*client), 2u);
    client->disconnect();
    server->close();
}

// ------------------------------------------------------------------------------------------- a critical stream closed
// A peer that closes a control stream -- it stops this side's, or resets its own -- after the connection is up: a
// connection error, H3_CLOSED_CRITICAL_STREAM (RFC 9114 section 6.2.1), on each role. The server closes it, the code
// read by the client on the wire, its request failed as a connection closed under it; the client closes it, the code
// read by the server, its request failed `protocol` (an error of the server's).
TEST_F(Http3OwnStreams, APeerThatClosesAControlStreamIsAConnectionErrorOnEachRole) {
    for (const bool also_reset : {false, true}) {
        {
            SCOPED_TRACE(also_reset ? "the client stops the server's control stream and resets its own"
                                    : "the client stops the server's control stream");
            const auto port   = qb::http::test::ephemeral_udp_port();
            auto       server = http3_own_streams_test::server_on(port);
            ASSERT_TRUE(server);
            Outcome outcome;
            auto    client                  = http3_own_streams_test::client_of(port);
            auto    backend                 = std::make_unique<http3_own_streams_test::CountedOpens>();
            auto   *probe                   = backend.get();
            backend->stop_at_first_bytes_of = 3; // the server's control stream
            if (also_reset)
                backend->and_reset = 2; // the client's own
            client->set_backend(std::move(backend));
            client->set_auto_reconnect(false);
            client->set_request_timeout(30s); // past every bound below: an answer that waited for it is the failure
            ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port, "/held"), outcome.taker()));
            ASSERT_TRUE(pump([&] { return outcome.count > 0; })) << outcome.text() << "; stops " << probe->stops;
            std::cout << "[own streams] critical stream, server role, reset too " << also_reset << ": stops " << probe->stops << "; request "
                      << outcome.text() << "; the client read the close: code " << client->closed.code
                      << "; the server's application told closed " << server->closed.count << std::endl;
            ASSERT_GT(probe->stops, 0) << "the case proves nothing: no STOP_SENDING";
            EXPECT_EQ(client->closed.code, closed_critical_stream) << client->closed.phrase;
            EXPECT_EQ(outcome.failure, client_errc::connection_closed) << outcome.text();
            EXPECT_EQ(server->closed.count, 1) << "the server's application heard its connection end";
            client->disconnect();
            server->close();
        }
        {
            SCOPED_TRACE(also_reset ? "the server stops the client's control stream and resets its own"
                                    : "the server stops the client's control stream");
            const auto port                 = qb::http::test::ephemeral_udp_port();
            auto       backend              = std::make_unique<http3_own_streams_test::CountedOpens>();
            auto      *probe                = backend.get();
            backend->stop_at_first_bytes_of = 2; // the client's control stream
            if (also_reset)
                backend->and_reset = 3; // the server's own
            auto server = http3_own_streams_test::server_on(port, 100, std::move(backend));
            ASSERT_TRUE(server);
            Outcome outcome;
            auto    client = http3_own_streams_test::client_of(port);
            client->set_auto_reconnect(false);
            client->set_request_timeout(30s);
            ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port, "/held"), outcome.taker()));
            ASSERT_TRUE(pump([&] { return outcome.count > 0; })) << outcome.text() << "; stops " << probe->stops;
            ASSERT_TRUE(pump([&] { return server->closed.count > 0; })) << "the server read no close";
            std::cout << "[own streams] critical stream, client role, reset too " << also_reset << ": stops " << probe->stops << "; request "
                      << outcome.text() << "; the server read the close: code " << server->closed.code << std::endl;
            ASSERT_GT(probe->stops, 0) << "the case proves nothing: no STOP_SENDING";
            EXPECT_EQ(server->closed.code, closed_critical_stream) << server->closed.phrase;
            EXPECT_EQ(outcome.failure, client_errc::protocol) << outcome.text();
            EXPECT_FALSE(client->is_connected());
            client->disconnect();
            server->close();
        }
    }
}

// A peer that resets a critical stream of ITS OWN and stops none of this side's: the close alone tells the error, at the
// stream's close in nghttp3 (RFC 9114 section 6.2.1, RFC 9204 section 4.2). Every other case stops a stream too, and the
// stop's receipt tells the error first. One close is asked, whichever door told it (Huly QB-1380).
TEST_F(Http3OwnStreams, APeerThatResetsItsOwnCriticalStreamAloneIsAConnectionErrorOnEachRole) {
    using namespace http3_own_streams_test;
    struct Named {
        std::uint64_t server_id, client_id;
        char const   *name;
    };
    for (auto const &each : {Named{3, 2, "control"}, Named{7, 6, "QPACK encoder"}, Named{11, 10, "QPACK decoder"}}) {
        for (const bool by_the_client : {true, false}) {
            SCOPED_TRACE(std::string(by_the_client ? "the client resets its " : "the server resets its ") + each.name + " stream");
            const auto port      = qb::http::test::ephemeral_udp_port();
            auto       served_by = std::make_unique<CountedOpens>(), asked_by = std::make_unique<CountedOpens>();
            auto      *server_backend = served_by.get(), *client_backend = asked_by.get();
            // the resetting side's own engine does not read its own reset: the peer's reading is the case
            (by_the_client ? client_backend : server_backend)->hidden.push_back(by_the_client ? each.client_id : each.server_id);
            auto server = server_on(port, 100, std::move(served_by));
            ASSERT_TRUE(server);
            auto client = client_of(port);
            client->set_backend(std::move(asked_by));
            client->set_auto_reconnect(false);
            client->set_request_timeout(30s); // past the pump's bound: an answer that waited for it is the failure
            ASSERT_TRUE(served(*client, port));
            Outcome outcome;
            ASSERT_TRUE(client->push_request(get(port, "/held"), outcome.taker()));
            ASSERT_TRUE(pump([&] { return server->held_runs == 1; }));
            if (by_the_client)
                client->reset_stream(0, each.client_id, closed_critical_stream);
            else
                server->reset_stream(server->connected_ids.at(0), each.server_id, closed_critical_stream);
            EXPECT_TRUE(pump([&] { return outcome.count > 0 && client->closed.count > 0 && server->closed.count > 0; }))
                << "the connection was served on";
            EXPECT_EQ(by_the_client ? client->closed.code : server->closed.code, closed_critical_stream);
            if (by_the_client) { // a client ends its endpoint, and asks its backend no connection's close
                EXPECT_EQ(server_backend->closes_asked.size(), 1u);
            }
            client->disconnect();
            server->close();
        }
    }
}

// The stop and the reset in one batch: two doors, one close asked.
TEST_F(Http3OwnStreams, ACriticalStreamStoppedAndAnotherResetInOneBatchAskOneClose) {
    using namespace http3_own_streams_test;
    const auto port      = qb::http::test::ephemeral_udp_port();
    auto       served_by = std::make_unique<CountedOpens>(), asked_by = std::make_unique<CountedOpens>();
    auto      *server_backend = served_by.get(), *client_backend = asked_by.get();
    client_backend->hidden = {2, 3}; // its own reset and stop: ngtcp2 before 1.24.0 closes the stopped stream at once
    auto server            = server_on(port, 100, std::move(served_by));
    ASSERT_TRUE(server);
    auto client = client_of(port);
    client->set_backend(std::move(asked_by));
    client->set_auto_reconnect(false);
    ASSERT_TRUE(served(*client, port));
    server_backend->gather_ends_of = {3, 2}; // both are read, then told in one batch
    client->stop_stream(0, 3, closed_critical_stream);
    client->reset_stream(0, 2, closed_critical_stream);
    ASSERT_TRUE(pump([&] { return client->closed.count > 0 && server->closed.count > 0; }));
    ASSERT_EQ(server_backend->batches_gathered, 1) << "the case proves nothing: the stop and the reset were not told together";
    EXPECT_EQ(server_backend->closes_asked.size(), 1u);
    EXPECT_EQ(client->closed.code, closed_critical_stream);
    client->disconnect();
    server->close();
}

// A drain under way when the peer stops the server's control stream -- the stream its GOAWAY rides --: where the
// transport tells the stop at its receipt, the connection is closed at once, H3_CLOSED_CRITICAL_STREAM, and the drain
// reports `drained` long before its deadline -- whatever of the GOAWAY was acknowledged: the stop is the violation. Where
// it cannot (ngtcp2 before 1.24.0), the error is told at the stream's close, and the drain may end gracefully first, its
// GOAWAY acknowledged before the reset that answers the stop: either outcome, each named. Served on, the GOAWAY was never
// acknowledged and the drain waited for its deadline.
TEST_F(Http3OwnStreams, ADrainEndsWithoutItsDeadlineWhenThePeerClosesTheServersControlStream) {
    const auto port   = qb::http::test::ephemeral_udp_port();
    auto       server = http3_own_streams_test::server_on(port);
    ASSERT_TRUE(server);
    Outcome served;
    auto    client  = http3_own_streams_test::client_of(port);
    auto    backend = std::make_unique<http3_own_streams_test::CountedOpens>();
    auto   *probe   = backend.get();
    client->set_backend(std::move(backend));
    client->set_auto_reconnect(false);
    ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port), served.taker()));
    ASSERT_TRUE(pump([&] { return served.count > 0; })) << served.text();
    ASSERT_EQ(served.status, 200) << served.text();
    const bool                             hears = qb::io::quic::make_native_backend()->tells_received_stop_sending();
    std::optional<qb::http::drain_outcome> drained;
    const auto                             began = http3_own_streams_test::steady::now();
    ASSERT_TRUE(server->drain(10s, [&drained](qb::http::drain_outcome outcome) { drained = outcome; }));
    probe->hidden.push_back(3);                     // this side's own stop: the peer's reading is the case
    client->stop_stream(3, closed_critical_stream); // the server's control stream
    ASSERT_TRUE(pump([&] { return drained.has_value(); }, 12s)) << "the drain never reported";
    const auto took = std::chrono::duration_cast<std::chrono::milliseconds>(http3_own_streams_test::steady::now() - began);
    ASSERT_TRUE(pump([&] { return client->closed.count > 0; })) << "the client read no close";
    std::cout << "[own streams] a drain with the server's control stream stopped (the stop heard at its receipt " << hears << "): reported "
              << static_cast<int>(*drained) << " after " << took.count() << " ms; the client read code " << client->closed.code << std::endl;
    EXPECT_EQ(*drained, qb::http::drain_outcome::drained);
    EXPECT_LT(took, 5s) << "the drain waited for its deadline";
    if (hears) {
        EXPECT_EQ(client->closed.code, closed_critical_stream) << client->closed.phrase;
    } else {
        EXPECT_TRUE(client->closed.code == closed_critical_stream || client->closed.code == 0x0100)
            << "neither the connection error nor the graceful end: " << client->closed.code << " " << client->closed.phrase;
    }
    client->disconnect();
    server->close();
}

// The peer stops one of this side's critical streams -- its control stream, its QPACK encoder or decoder stream -- and
// reads nothing more: the reset that answers the stop is never acknowledged, so the stream never closes. Where the
// transport tells the stop at its receipt, this side closes the connection at once, H3_CLOSED_CRITICAL_STREAM (RFC 9114
// section 6.2.1, RFC 9204 section 4.2), on each role -- its own close told while the peer still reads nothing --, once;
// the peer, reading again, reads that code. Where it cannot, nothing is closed until the stream's close, which comes once
// the peer reads again. A stop of a request stream stays a stream matter (the public cases of http3-client-failure).
TEST_F(Http3OwnStreams, AStopOfACriticalStreamIsAConnectionErrorAtItsReceiptOnEachRole) {
    const bool hears = qb::io::quic::make_native_backend()->tells_received_stop_sending();
    struct Named {
        std::uint64_t server_id, client_id;
        char const   *name;
    };
    for (auto const &each : {Named{3, 2, "control"}, Named{7, 6, "QPACK encoder"}, Named{11, 10, "QPACK decoder"}}) {
        {
            SCOPED_TRACE(std::string("the client stops the server's ") + each.name + " stream");
            const auto port   = qb::http::test::ephemeral_udp_port();
            auto       server = http3_own_streams_test::server_on(port);
            ASSERT_TRUE(server);
            Outcome outcome;
            auto    client                  = http3_own_streams_test::client_of(port);
            auto    backend                 = std::make_unique<http3_own_streams_test::CountedOpens>();
            auto   *probe                   = backend.get();
            backend->stop_at_first_bytes_of = each.server_id;
            backend->hold_after_stop        = true;
            client->set_backend(std::move(backend));
            client->set_auto_reconnect(false);
            client->set_request_timeout(30s);
            ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port, "/held"), outcome.taker()));
            ASSERT_TRUE(pump([&] { return probe->stops > 0; })) << "the case proves nothing: no STOP_SENDING";
            const bool closed_at_receipt = pump([&] { return server->closed.count > 0; }, hears ? 2s : 500ms);
            std::cout << "[own streams] the server's " << each.name << " stream stopped, the client reading nothing: the server closed "
                      << closed_at_receipt << " (code " << server->closed.code << "; the receipt heard " << hears << ")" << std::endl;
            if (hears) {
                EXPECT_TRUE(closed_at_receipt) << "the server did not close at the stop's receipt";
                EXPECT_EQ(server->closed.code, closed_critical_stream) << server->closed.phrase;
            } else {
                EXPECT_FALSE(closed_at_receipt) << "a build that cannot hear the receipt closes at the stream's close";
            }
            probe->release_incoming();
            ASSERT_TRUE(pump([&] { return client->closed.count > 0; })) << "the client read no close";
            EXPECT_EQ(client->closed.code, closed_critical_stream) << client->closed.phrase;
            EXPECT_EQ(server->closed.count, 1) << "the connection's end was told twice";
            client->disconnect();
            server->close();
        }
        {
            SCOPED_TRACE(std::string("the server stops the client's ") + each.name + " stream");
            const auto port                 = qb::http::test::ephemeral_udp_port();
            auto       backend              = std::make_unique<http3_own_streams_test::CountedOpens>();
            auto      *probe                = backend.get();
            backend->stop_at_first_bytes_of = each.client_id;
            backend->hold_after_stop        = true;
            auto server                     = http3_own_streams_test::server_on(port, 100, std::move(backend));
            ASSERT_TRUE(server);
            Outcome outcome;
            auto    client = http3_own_streams_test::client_of(port);
            client->set_auto_reconnect(false);
            client->set_request_timeout(30s);
            ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port, "/held"), outcome.taker()));
            ASSERT_TRUE(pump([&] { return probe->stops > 0; })) << "the case proves nothing: no STOP_SENDING";
            const bool closed_at_receipt = pump([&] { return client->closed.count > 0; }, hears ? 2s : 500ms);
            std::cout << "[own streams] the client's " << each.name << " stream stopped, the server reading nothing: the client closed "
                      << closed_at_receipt << " (code " << client->closed.code << "); request " << outcome.text() << std::endl;
            if (hears) {
                EXPECT_TRUE(closed_at_receipt) << "the client did not close at the stop's receipt";
                EXPECT_EQ(client->closed.code, closed_critical_stream) << client->closed.phrase;
                EXPECT_EQ(outcome.failure, client_errc::protocol) << outcome.text();
            } else {
                EXPECT_FALSE(closed_at_receipt) << "a build that cannot hear the receipt closes at the stream's close";
            }
            probe->release_incoming();
            ASSERT_TRUE(pump([&] { return server->closed.count > 0; })) << "the server read no close";
            EXPECT_EQ(server->closed.code, closed_critical_stream) << server->closed.phrase;
            EXPECT_EQ(client->closed.count, 1) << "the connection's end was told twice";
            client->disconnect();
            server->close();
        }
    }
}

// ------------------------------------------------------------------------------------------- a generation's end
// The server's record of a refused connection lasts until that connection's close -- or the end of its generation: the
// listener's own close told alone (its peers' closes dropped: the stand-in for qb-io's allocation failure while it
// queues them, the loop's kill planted) or a backend replaced on a live server. listen() again counts connection ids
// from 1: a new connection that reuses the refused one's id is served. Kept, the record refused it in silence -- no
// close, its request answered by its own timeout.
// ------------------------------------------------------------------------------------- a client's cancellations
// A client gives up a request it sent by its RESET_STREAM and STOP_SENDING, or by a STOP_SENDING alone (Huly QB-1288).
// The server counts the client's PREMATURE cancellations of dispatched requests -- no work done,
// within RAPID_RESET_WINDOW_SECONDS whole seconds of the dispatch -- as HTTP/2's guard counts its RST_STREAMs, and closes
// the connection H3_EXCESSIVE_LOAD (0x0107) once they pass MAX_RAPID_RESETS and half the requests dispatched on it.
namespace http3_own_streams_test {
constexpr std::uint64_t excessive_load = 0x0107;
static_assert(excessive_load == NGHTTP3_H3_EXCESSIVE_LOAD);
constexpr int limit = static_cast<int>(qb::http2::protocol_limits::MAX_RAPID_RESETS);
/// The server's credit of bidirectional streams (qb-io's settings: max_streams_bidi), given back at every close.
constexpr int stream_credit = static_cast<int>(qb::io::quic::settings{}.max_streams_bidi);

/// One request to @p path pushed, its handler run, then given up by the client: cancel_request() -- RESET_STREAM and
/// STOP_SENDING -- or, @p stop_alone, a STOP_SENDING alone. False when it could not be pushed or the client was told a
/// close before its handler ran; a handler that did not run within the suite's bound, the connection still open, is a
/// failure of its own, never read as a close.
inline bool
cancel_one(RecordingClient &client, HookServer &server, std::uint16_t const port, bool const stop_alone, char const *path = "/held") {
    int       &runs   = std::string_view(path) == "/big"                     ? server.big_runs
                        : std::string_view(path).rfind("/streamed-", 0) == 0 ? server.whole_runs
                                                                             : server.held_runs;
    const auto before = runs;
    const auto id     = client.push_request_with_id(get(port, path), [](qb::http::Response) {});
    if (!id)
        return false;
    if (!pump([&] { return runs > before || client.closed.count > 0; }))
        ADD_FAILURE() << "the handler of " << path << " did not run within the suite's bound, the connection still open";
    if (runs == before)
        return false;
    if (!stop_alone)
        return client.cancel_request(id);
    const auto stream = qb::http3::ClientTestPeer::one_request_stream(client);
    if (!stream)
        return false;
    client.stop_stream(0, *stream, NGHTTP3_H3_REQUEST_CANCELLED);
    return true;
}

/// One request to @p path pushed, its handler run, then cancelled by the client while it holds the server's answer
/// unread -- the client's backend @p held keeps what arrives until the cancel has left --: the request is still the
/// client's to cancel, whatever the server answered. False when that premise does not hold (cancel_request() refused).
inline bool
cancel_one_unread(RecordingClient &client, CountedOpens &held, HookServer &server, std::uint16_t const port, char const *path) {
    int       &runs    = std::string_view(path) == "/big" ? server.big_runs : server.whole_runs;
    const auto before  = runs;
    held.hold_incoming = true;
    const auto id      = client.push_request_with_id(get(port, path), [](qb::http::Response) {});
    if (!id)
        return false;
    if (!pump([&] { return runs > before || client.closed.count > 0; }))
        ADD_FAILURE() << "the handler of " << path << " did not run within the suite's bound, the connection still open";
    const bool cancelled = runs > before && client.cancel_request(id);
    for (int turn = 0; turn < 3; ++turn)
        (void) qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT);
    held.release_incoming();
    return cancelled;
}
} // namespace http3_own_streams_test

TEST_F(Http3OwnStreams, AConnectionThatCancelsItsRequestsAsTheyArriveIsClosedExcessiveLoad) {
    const auto port   = qb::http::test::ephemeral_udp_port();
    auto       server = http3_own_streams_test::server_on(port);
    ASSERT_TRUE(server);
    auto client = http3_own_streams_test::client_of(port);
    client->set_auto_reconnect(false);
    ASSERT_TRUE(http3_own_streams_test::served(*client, port));
    int cancelled = 0;
    while (cancelled < 4 * http3_own_streams_test::limit && client->closed.count == 0
           && http3_own_streams_test::cancel_one(*client, *server, port, false))
        ++cancelled;
    ASSERT_TRUE(pump([&] { return client->closed.count > 0; })) << "the client was never told a close";
    std::cout << "[cancellations] reset and stop: " << cancelled << " cancelled, " << server->held_runs
              << " handler run(s); the client read code " << client->closed.code << " \"" << client->closed.phrase << "\"" << std::endl;
    EXPECT_EQ(client->closed.code, http3_own_streams_test::excessive_load) << client->closed.phrase;
    EXPECT_NE(client->closed.phrase.find("Excessive premature request cancellations"), std::string::npos) << client->closed.phrase;
    // Cut at the cancellation past the limit; the loop's next request -- pushed as that cancellation left -- may be
    // dispatched before it is read: one more run at most.
    EXPECT_GE(server->held_runs, http3_own_streams_test::limit + 1);
    EXPECT_LE(server->held_runs, http3_own_streams_test::limit + 2) << "the connection was cut later than past the limit";
    client->disconnect();
    server->close();
}

// A STOP_SENDING alone gives a request up as a reset of the client's half does: counted, at its receipt where the
// transport tells it, at the close of the stream the reset it draws makes elsewhere (a backend that hides the receipt
// stands for ngtcp2 before 1.24.0 here). Where the stop is heard only at the close, more requests may be dispatched
// before the count catches up -- at most the stream credit's worth.
TEST_F(Http3OwnStreams, AStopAloneIsACancellationToo) {
    for (const bool hidden : {false, true}) {
        SCOPED_TRACE(hidden ? "the stop known at the stream's close" : "the stop heard at its receipt");
        const auto port             = qb::http::test::ephemeral_udp_port();
        auto       backend          = std::make_unique<http3_own_streams_test::CountedOpens>();
        backend->hide_stop_receipts = hidden;
        auto server                 = http3_own_streams_test::server_on(port, 100, std::move(backend));
        ASSERT_TRUE(server);
        auto client = http3_own_streams_test::client_of(port);
        client->set_auto_reconnect(false);
        ASSERT_TRUE(http3_own_streams_test::served(*client, port));
        // Heard at its receipt only where the build hears it: this one's ngtcp2 (1.24.0 or later), and no double hides it.
        const bool heard     = !hidden && qb::io::quic::make_native_backend()->tells_received_stop_sending();
        int        cancelled = 0;
        while (cancelled < 4 * http3_own_streams_test::limit && client->closed.count == 0
               && http3_own_streams_test::cancel_one(*client, *server, port, true))
            ++cancelled;
        ASSERT_TRUE(pump([&] { return client->closed.count > 0; })) << "the client was never told a close";
        std::cout << "[cancellations] stop alone, hidden " << hidden << ", heard " << heard << ": " << cancelled << " stopped, "
                  << server->held_runs << " handler run(s); the client read code " << client->closed.code << std::endl;
        EXPECT_EQ(client->closed.code, http3_own_streams_test::excessive_load) << client->closed.phrase;
        EXPECT_GE(server->held_runs, http3_own_streams_test::limit + 1);
        if (heard) {
            EXPECT_LE(server->held_runs, http3_own_streams_test::limit + 2);
        } else { // counted at the stream's close: at most the stream credit's worth of requests past the limit
            EXPECT_LE(server->held_runs, http3_own_streams_test::limit + 1 + http3_own_streams_test::stream_credit)
                << "the count lagged past the stream credit";
        }
        client->disconnect();
        server->close();
    }
}

// What the SERVER gives up is not the client's cancellation: a response it begins and abandons itself, its stream reset
// by the server, more times than the limit -- the connection serves on.
TEST_F(Http3OwnStreams, ARequestTheServerGaveUpIsNotTheClientsCancellation) {
    const auto port   = qb::http::test::ephemeral_udp_port();
    auto       server = http3_own_streams_test::server_on(port);
    ASSERT_TRUE(server);
    auto client = http3_own_streams_test::client_of(port);
    client->set_auto_reconnect(false);
    int answered = 0;
    for (int i = 0; i < 3 * http3_own_streams_test::limit && client->closed.count == 0; ++i) {
        Outcome outcome;
        ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port, "/given-up"), outcome.taker()));
        ASSERT_TRUE(pump([&] { return outcome.count > 0 || client->closed.count > 0; }));
        answered += outcome.count;
    }
    const bool then_served = http3_own_streams_test::served(*client, port);
    std::cout << "[cancellations] given up by the server: " << answered << " outcome(s); the client told closed " << client->closed.count
              << " (code " << client->closed.code << "); a request after served " << then_served << std::endl;
    EXPECT_EQ(answered, 3 * http3_own_streams_test::limit);
    EXPECT_EQ(client->closed.count, 0) << client->closed.phrase;
    EXPECT_TRUE(then_served);
    client->disconnect();
    server->close();
    // The same requests, each and its client's stop read by the server in ONE batch: the stop door meets the session the
    // server has just given up -- its reset's or its own stop's close is told at the end of that batch --, and reads the
    // server's own give-up as the close door does: a response the server begins and abandons (its reset), and a request
    // whose reading the application stops by the endpoint's own stop_stream().
    for (char const *path : {"/given-up", "/app-stop"}) {
        SCOPED_TRACE(path);
        const auto port2   = qb::http::test::ephemeral_udp_port();
        auto       backend = std::make_unique<http3_own_streams_test::CountedOpens>();
        auto      *probe   = backend.get();
        auto       server2 = http3_own_streams_test::server_on(port2, 100, std::move(backend));
        ASSERT_TRUE(server2);
        auto client2 = http3_own_streams_test::client_of(port2);
        client2->set_auto_reconnect(false);
        ASSERT_TRUE(http3_own_streams_test::served(*client2, port2));
        int stopped = 0;
        for (int i = 0; i < 3 * http3_own_streams_test::limit && client2->closed.count == 0; ++i) {
            Outcome outcome;
            probe->hold_incoming = true;
            ASSERT_TRUE(client2->push_request(http3_own_streams_test::get(port2, path), outcome.taker()));
            std::optional<std::uint64_t> stream;
            ASSERT_TRUE(pump([&] { return (stream = qb::http3::ClientTestPeer::one_request_stream(*client2)).has_value(); }));
            for (int turn = 0; turn < 3; ++turn)
                (void) qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT);
            client2->stop_stream(0, *stream, NGHTTP3_H3_REQUEST_CANCELLED);
            (void) qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT);
            probe->release_incoming();
            ASSERT_TRUE(pump([&] { return outcome.count > 0 || client2->closed.count > 0; }));
            stopped += outcome.count;
        }
        const bool heard = qb::io::quic::make_native_backend()->tells_received_stop_sending();
        if (heard) {
            EXPECT_GT(server2->stops_meeting_a_session, 0) << "the case proves nothing: no stop met the session the server gave up";
        }
        std::cout << "[cancellations] " << path << ", given up by the server, the client's stop read in the same batch: " << stopped << " ("
                  << server2->stops_meeting_a_session << " stop(s) met its session)" << "; the client told closed " << client2->closed.count
                  << " (code " << client2->closed.code << ")" << std::endl;
        EXPECT_EQ(stopped, 3 * http3_own_streams_test::limit);
        EXPECT_EQ(client2->closed.count, 0) << client2->closed.phrase;
        EXPECT_TRUE(http3_own_streams_test::served(*client2, port2));
        client2->disconnect();
        server2->close();
    }
}

// What a browser does is served: a burst of cancellations at the limit, more than the limit on a connection where they
// are fewer than half of its requests, of downloads whose buffered answer began, and any number past the window.
TEST_F(Http3OwnStreams, ABrowsersBurstOfCancellationsIsServed) {
    using http3_own_streams_test::limit;
    {
        SCOPED_TRACE("a burst of cancellations at the limit");
        const auto port   = qb::http::test::ephemeral_udp_port();
        auto       server = http3_own_streams_test::server_on(port);
        ASSERT_TRUE(server);
        auto client = http3_own_streams_test::client_of(port);
        client->set_auto_reconnect(false);
        ASSERT_TRUE(http3_own_streams_test::served(*client, port));
        for (int i = 0; i < limit; ++i)
            ASSERT_TRUE(http3_own_streams_test::cancel_one(*client, *server, port, false)) << i;
        EXPECT_TRUE(http3_own_streams_test::served(*client, port)) << client->closed.phrase;
        EXPECT_EQ(client->closed.count, 0);
        client->disconnect();
        server->close();
    }
    {
        SCOPED_TRACE("one and a half times the limit, fewer than half of the requests");
        const auto port   = qb::http::test::ephemeral_udp_port();
        auto       server = http3_own_streams_test::server_on(port);
        ASSERT_TRUE(server);
        auto client = http3_own_streams_test::client_of(port);
        client->set_auto_reconnect(false);
        for (int i = 0; i < 2 * limit; ++i)
            ASSERT_TRUE(http3_own_streams_test::served(*client, port)) << i;
        for (int i = 0; i < limit + limit / 2; ++i)
            ASSERT_TRUE(http3_own_streams_test::cancel_one(*client, *server, port, false)) << i;
        EXPECT_TRUE(http3_own_streams_test::served(*client, port)) << client->closed.phrase;
        EXPECT_EQ(client->closed.count, 0);
        client->disconnect();
        server->close();
    }
    {
        SCOPED_TRACE("cancelled once its buffered answer began, its answer unread by the client");
        const auto port   = qb::http::test::ephemeral_udp_port();
        auto       server = http3_own_streams_test::server_on(port);
        ASSERT_TRUE(server);
        auto  client  = http3_own_streams_test::client_of(port);
        auto  backend = std::make_unique<http3_own_streams_test::CountedOpens>();
        auto *held    = backend.get();
        client->set_backend(std::move(backend));
        client->set_auto_reconnect(false);
        ASSERT_TRUE(http3_own_streams_test::served(*client, port));
        for (int i = 0; i < limit + limit / 2; ++i)
            ASSERT_TRUE(http3_own_streams_test::cancel_one_unread(*client, *held, *server, port, "/big"))
                << i << ": the case proves nothing: the client had its answer before it cancelled";
        EXPECT_TRUE(http3_own_streams_test::served(*client, port)) << client->closed.phrase;
        EXPECT_EQ(client->closed.count, 0);
        client->disconnect();
        server->close();
    }
    {
        SCOPED_TRACE("cancelled once its streamed answer was ended, its answer unread by the client");
        const auto port   = qb::http::test::ephemeral_udp_port();
        auto       server = http3_own_streams_test::server_on(port);
        ASSERT_TRUE(server);
        auto  client  = http3_own_streams_test::client_of(port);
        auto  backend = std::make_unique<http3_own_streams_test::CountedOpens>();
        auto *held    = backend.get();
        client->set_backend(std::move(backend));
        client->set_auto_reconnect(false);
        ASSERT_TRUE(http3_own_streams_test::served(*client, port));
        for (int i = 0; i < limit + limit / 2; ++i)
            ASSERT_TRUE(http3_own_streams_test::cancel_one_unread(*client, *held, *server, port, "/streamed-whole"))
                << i << ": the case proves nothing: the client had its answer before it cancelled";
        EXPECT_TRUE(http3_own_streams_test::served(*client, port)) << client->closed.phrase;
        EXPECT_EQ(client->closed.count, 0);
        client->disconnect();
        server->close();
    }
    {
        SCOPED_TRACE("past the window");
        const auto port   = qb::http::test::ephemeral_udp_port();
        auto       server = http3_own_streams_test::server_on(port);
        ASSERT_TRUE(server);
        auto client = http3_own_streams_test::client_of(port);
        client->set_auto_reconnect(false);
        ASSERT_TRUE(http3_own_streams_test::served(*client, port));
        constexpr int batch = 60; // within the stream credit
        for (int round = 0; round < 2; ++round) {
            std::vector<qb::http3::request_id> ids;
            const auto                         before = server->held_runs;
            for (int i = 0; i < batch; ++i)
                ids.push_back(client->push_request_with_id(http3_own_streams_test::get(port, "/held"), [](qb::http::Response) {}));
            ASSERT_TRUE(pump([&] { return server->held_runs == before + batch; })) << server->held_runs;
            (void) pump([] { return false; },
                        std::chrono::milliseconds{(qb::http2::protocol_limits::RAPID_RESET_WINDOW_SECONDS + 1) * 1000 + 100});
            for (auto const id : ids)
                EXPECT_TRUE(client->cancel_request(id));
            (void) pump([] { return false; }, 100ms);
        }
        EXPECT_TRUE(http3_own_streams_test::served(*client, port)) << client->closed.phrase;
        EXPECT_EQ(client->closed.count, 0);
        client->disconnect();
        server->close();
    }
}

// Once this side has asked a connection's close, nothing more of it is served: its close is told at the end of the batch
// of transport events, and a request that batch still holds is not dispatched. The client's requests and their
// cancellations, one after the other, reach the server in ONE batch (the server reads nothing while they are sent):
// past the limit the connection is cut, and the requests read after the decision run no handler. The runs are compared
// with those at the decision, which has no fixed place: a transport that does not tell a stop at its receipt tells a
// cancellation whose stop is read before its reset at the stream's close, later than the requests that follow it.
TEST_F(Http3OwnStreams, NothingReadAfterTheCloseIsAskedIsDispatched) {
    using http3_own_streams_test::limit;
    const auto port    = qb::http::test::ephemeral_udp_port();
    auto       backend = std::make_unique<http3_own_streams_test::CountedOpens>();
    auto      *probe   = backend.get();
    auto       server  = http3_own_streams_test::server_on(port, 100, std::move(backend));
    ASSERT_TRUE(server);
    auto client = http3_own_streams_test::client_of(port);
    client->set_auto_reconnect(false);
    ASSERT_TRUE(http3_own_streams_test::served(*client, port));
    constexpr int before = 60; // cancelled one at a time: counted, under the limit
    for (int i = 0; i < before; ++i)
        ASSERT_TRUE(http3_own_streams_test::cancel_one(*client, *server, port, false)) << i;
    ASSERT_TRUE(pump([&] { // their streams closed, the credit back for the whole flight
        const auto left = client->bidirectional_streams_left(0);
        return left && *left >= 90u;
    }));
    int at_the_decision   = 0;
    probe->on_close_asked = [&] {
        at_the_decision = server->held_runs;
    };
    probe->hold_incoming = true; // from here the server reads nothing until released
    constexpr int flight = 90;   // within the credit; past the limit with the 60 before
    for (int i = 0; i < flight; ++i) {
        const auto id = client->push_request_with_id(http3_own_streams_test::get(port, "/held"), [](qb::http::Response) {});
        ASSERT_NE(id, 0u) << i;
        for (int turn = 0; turn < 3; ++turn)
            (void) qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT);
        ASSERT_TRUE(client->cancel_request(id)) << i;
        (void) qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT);
    }
    ASSERT_EQ(server->held_runs, before) << "the case proves nothing: the server read the flight while it was sent";
    probe->release_incoming();
    ASSERT_TRUE(pump([&] { return client->closed.count > 0; })) << "the client was never told a close";
    std::cout << "[cancellations] a flight of " << flight << " requests and their cancellations in one batch, " << before
              << " counted before: " << at_the_decision << " handler run(s) at the decision, " << server->held_runs
              << " in all; the client read code " << client->closed.code << std::endl;
    EXPECT_EQ(client->closed.code, http3_own_streams_test::excessive_load) << client->closed.phrase;
    EXPECT_GE(at_the_decision, limit + 1);
    EXPECT_LT(at_the_decision, before + flight) << "the case proves nothing: no request was left to read";
    EXPECT_EQ(server->held_runs, at_the_decision) << "a request read after the decision ran its handler";
    EXPECT_EQ(probe->closes_asked.size(), 1u) << "the close was asked more than once";
    client->disconnect();
    server->close();
}

// The requests first, then their cancellations, in ONE batch: every request is dispatched before the first cancellation
// is read; the cut comes at the cancellation past the limit, and the cancellations the batch still holds after it --
// of requests already dispatched, premature too -- ask no second close.
TEST_F(Http3OwnStreams, CancellationsReadAfterTheCutAskNoSecondClose) {
    using http3_own_streams_test::limit;
    const auto port    = qb::http::test::ephemeral_udp_port();
    auto       backend = std::make_unique<http3_own_streams_test::CountedOpens>();
    auto      *probe   = backend.get();
    auto       server  = http3_own_streams_test::server_on(port, 100, std::move(backend));
    ASSERT_TRUE(server);
    auto client = http3_own_streams_test::client_of(port);
    client->set_auto_reconnect(false);
    ASSERT_TRUE(http3_own_streams_test::served(*client, port));
    constexpr int before = 60;
    for (int i = 0; i < before; ++i)
        ASSERT_TRUE(http3_own_streams_test::cancel_one(*client, *server, port, false)) << i;
    ASSERT_TRUE(pump([&] { // their streams closed, the credit back for the whole flight
        const auto left = client->bidirectional_streams_left(0);
        return left && *left >= 90u;
    }));
    probe->hold_incoming                      = true;
    constexpr int                      flight = 90;
    std::vector<qb::http3::request_id> ids;
    for (int i = 0; i < flight; ++i) {
        ids.push_back(client->push_request_with_id(http3_own_streams_test::get(port, "/held"), [](qb::http::Response) {}));
        ASSERT_NE(ids.back(), 0u) << i;
        for (int turn = 0; turn < 3; ++turn)
            (void) qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT);
    }
    for (auto const id : ids) {
        ASSERT_TRUE(client->cancel_request(id));
        (void) qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT);
    }
    ASSERT_EQ(server->held_runs, before) << "the case proves nothing: the server read the flight while it was sent";
    probe->release_incoming();
    ASSERT_TRUE(pump([&] { return client->closed.count > 0; })) << "the client was never told a close";
    std::cout << "[cancellations] a flight of " << flight << " requests, then their cancellations, in one batch: " << server->held_runs
              << " handler run(s); closes asked " << probe->closes_asked.size() << "; the client read code " << client->closed.code
              << std::endl;
    EXPECT_EQ(client->closed.code, http3_own_streams_test::excessive_load) << client->closed.phrase;
    EXPECT_EQ(server->held_runs, before + flight) << "every request of the flight was read before its cancellation";
    EXPECT_EQ(probe->closes_asked.size(), 1u) << "the close was asked again for the cancellations read after the cut";
    client->disconnect();
    server->close();
}

// An ALPN this server does not speak closes the connection; what the batch still holds of it -- the client's own streams
// and its request -- makes no engine and asks no second close, and the application hears neither its start nor its end.
TEST_F(Http3OwnStreams, AConnectionRefusedForItsAlpnMakesNoEngineAndIsClosedOnce) {
    // The client's handshake's last flight carries its own streams and its request; whether the server reads them in
    // the batch that starts the connection is the network's to decide -- most connections do, a loaded host splits
    // some. The case makes its connection again until one does (5 at most), and asserts the rule on every one.
    bool in_the_batch_of_its_start = false;
    for (int attempt = 0; attempt < 5 && !in_the_batch_of_its_start; ++attempt) {
        const auto port    = qb::http::test::ephemeral_udp_port();
        auto       backend = std::make_unique<http3_own_streams_test::CountedOpens>();
        auto      *probe   = backend.get();
        backend->told_alpn = "hq-interop";
        auto server        = http3_own_streams_test::server_on(port, 100, std::move(backend));
        ASSERT_TRUE(server);
        Outcome outcome;
        auto    client = http3_own_streams_test::client_of(port);
        client->set_auto_reconnect(false);
        ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port, "/ok"), outcome.taker()));
        ASSERT_TRUE(pump([&] { return client->closed.count > 0 && outcome.count > 0; })) << outcome.text();
        (void) pump([] { return false; }, 100ms);
        std::cout << "[alpn] stream data in the batch of its start " << probe->data_in_the_batch_of_their_start
                  << "; own streams asked (an engine made and bound) " << probe->unidirectional_asked << "; closes asked "
                  << probe->closes_asked.size() << " (first code " << (probe->closes_asked.empty() ? 0 : probe->closes_asked.front().second)
                  << "), engines " << qb::http3::ServerTestPeer::engines(*server) << ", told connected " << server->connected
                  << ", told closed " << server->closed.count << "; the client read code " << client->closed.code << "; " << outcome.text()
                  << " (connection " << attempt + 1 << ")" << std::endl;
        EXPECT_EQ(probe->unidirectional_asked, 0) << "an engine was made for the refused connection";
        EXPECT_EQ(probe->closes_asked.size(), 1u) << "a second close asked for the same connection";
        EXPECT_EQ(client->closed.code, general_protocol_error) << client->closed.phrase;
        EXPECT_EQ(qb::http3::ServerTestPeer::engines(*server), 0u);
        EXPECT_EQ(server->connected, 0);
        EXPECT_EQ(server->closed.count, 0) << "the application heard the end of a connection it never heard start";
        EXPECT_EQ(server->handled, 0);
        in_the_batch_of_its_start = probe->data_in_the_batch_of_their_start > 0;
        client->disconnect();
        server->close();
    }
    EXPECT_TRUE(in_the_batch_of_its_start) << "the case proves nothing: no connection had stream data in the batch of its start";
}

// Connection id 0 names the sole connected peer, by the endpoint's rule, wherever it is asked from. From the hook of
// another peer's close the closed connection's engine is still held: counted with the one left, 0 named neither, the
// server marked nothing, and its own reset was counted as the client's cancellation (Huly QB-1380).
TEST_F(Http3OwnStreams, AResetOfTheSolePeersStreamIsTheServersOwnFromTheHookOfAnotherPeersClose) {
    using namespace http3_own_streams_test;
    const auto port   = qb::http::test::ephemeral_udp_port();
    auto       server = server_on(port);
    ASSERT_TRUE(server);
    auto gone = client_of(port), left = client_of(port);
    gone->set_auto_reconnect(false);
    left->set_auto_reconnect(false);
    ASSERT_TRUE(served(*gone, port));
    ASSERT_TRUE(served(*left, port));
    ASSERT_EQ(server->connected_ids.size(), 2u);
    const auto id = server->connected_ids.at(1);
    Outcome    outcome;
    ASSERT_TRUE(left->push_request(get(port, "/held"), outcome.taker()));
    ASSERT_TRUE(pump([&] { return server->held_runs == 1; }));
    const auto stream = qb::http3::ClientTestPeer::one_request_stream(*left);
    ASSERT_TRUE(stream);
    std::size_t         engines = 0;
    std::optional<bool> marked;
    server->after_a_close = [&] {
        engines = ServerTestPeer::engines(*server);
        server->reset_stream(0, *stream, NGHTTP3_H3_REQUEST_CANCELLED);
        marked                = ServerTestPeer::given_up_here(*server, id, *stream);
        server->after_a_close = nullptr;
    };
    gone->disconnect();
    ASSERT_TRUE(pump([&] { return outcome.count > 0; })) << "the reset asked with 0 named no connection";
    ASSERT_EQ(engines, 2u) << "the case proves nothing: the closed connection's engine was gone already";
    EXPECT_EQ(marked, true) << "the server did not mark the stream it reset"; // whatever the age of the request says below
    ASSERT_TRUE(pump([&] { return !ServerTestPeer::has_session(*server, id, *stream); })) << "the stream's end never reached the server";
    EXPECT_EQ(ServerTestPeer::premature(*server, id), 0u) << "the server's own reset was counted as the client's cancellation";
    left->disconnect();
    server->close();
}

// Once this side asks a connection's close, nothing more of it is served -- by whichever member of the server asked it:
// close_http3_connection(), the same with 0 for the sole peer, the endpoint's own close_connection(). A request asks
// the close; a flight of requests read in the same batch after it runs no handler, and the close is asked once.
TEST_F(Http3OwnStreams, TheServersOwnCloseByAnyMemberServesNothingAfterIt) {
    for (char const *door : {"/close-h3", "/close-zero", "/close-endpoint", "/close-server"}) {
        SCOPED_TRACE(door);
        const auto port    = qb::http::test::ephemeral_udp_port();
        auto       backend = std::make_unique<http3_own_streams_test::CountedOpens>();
        auto      *probe   = backend.get();
        auto       server  = http3_own_streams_test::server_on(port, 100, std::move(backend));
        ASSERT_TRUE(server);
        auto client = http3_own_streams_test::client_of(port);
        client->set_auto_reconnect(false);
        ASSERT_TRUE(http3_own_streams_test::served(*client, port));
        probe->hold_incoming = true;
        ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port, door), [](qb::http::Response) {}));
        for (int turn = 0; turn < 3; ++turn)
            (void) qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT);
        constexpr int flight = 50;
        for (int i = 0; i < flight; ++i) {
            const auto id = client->push_request_with_id(http3_own_streams_test::get(port, "/held"), [](qb::http::Response) {});
            ASSERT_NE(id, 0u) << i;
            for (int turn = 0; turn < 3; ++turn)
                (void) qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT);
            ASSERT_TRUE(client->cancel_request(id)) << i; // its STOP_SENDING read in the batch too
            (void) qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT);
        }
        ASSERT_EQ(server->held_runs, 0) << "the case proves nothing: the server read the flight while it was sent";
        probe->release_incoming();
        ASSERT_TRUE(pump([&] { return client->closed.count > 0; })) << "the client was never told a close";
        EXPECT_EQ(server->stops_told, 0) << "the application heard a stop of a connection whose close was asked";
        std::cout << "[close asked] " << door << ": " << server->held_runs << " /held handler run(s) of " << flight
                  << " read after it; closes asked " << probe->closes_asked.size() << "; the client read code " << client->closed.code
                  << std::endl;
        EXPECT_EQ(server->held_runs, 0) << "a request read after the close was asked ran its handler";
        EXPECT_EQ(probe->closes_asked.size(), std::string_view{door} == "/close-server" ? 0u : 1u); // the listener's own close asks none
        EXPECT_EQ(client->closed.code, std::uint64_t{NGHTTP3_H3_NO_ERROR}) << client->closed.phrase;
        client->disconnect();
        server->close();
    }
}

// An answer handed after this side asked the connection's close never leaves: it is not told sent -- no
// POST_RESPONSE_SEND for bytes the closing connection drops.
TEST_F(Http3OwnStreams, AnAnswerHandedAfterTheCloseIsAskedIsNeverToldSent) {
    const auto port   = qb::http::test::ephemeral_udp_port();
    auto       server = http3_own_streams_test::server_on(port);
    ASSERT_TRUE(server);
    auto client = http3_own_streams_test::client_of(port);
    client->set_auto_reconnect(false);
    ASSERT_TRUE(http3_own_streams_test::served(*client, port));
    Outcome outcome;
    ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port, "/close-then-answer"), outcome.taker()));
    ASSERT_TRUE(pump([&] { return client->closed.count > 0 && outcome.count > 0; })) << outcome.text();
    (void) pump([] { return false; }, 50ms);
    std::cout << "[close asked] an answer handed after it: told sent " << server->sent_told << "; the client: " << outcome.text() << std::endl;
    EXPECT_EQ(server->sent_told, 0) << "an answer the closing connection dropped was told sent";
    EXPECT_NE(outcome.status, 200) << "the case proves nothing: the answer left";
    client->disconnect();
    server->close();
}

// A close the TRANSPORT decides -- of a connection a DATAGRAM is sent on, which its settings do not enable -- is known to
// the server when it is told, at the end of the batch: the requests that batch had read are dispatched (they were
// accepted before the server knew), the close is told once, and nothing is dispatched after it.
TEST_F(Http3OwnStreams, ACloseTheTransportDecidesIsKnownWhenItIsTold) {
    const auto port    = qb::http::test::ephemeral_udp_port();
    auto       backend = std::make_unique<http3_own_streams_test::CountedOpens>();
    auto      *probe   = backend.get();
    auto       server  = http3_own_streams_test::server_on(port, 100, std::move(backend));
    ASSERT_TRUE(server);
    auto client = http3_own_streams_test::client_of(port);
    client->set_auto_reconnect(false);
    ASSERT_TRUE(http3_own_streams_test::served(*client, port));
    probe->hold_incoming = true;
    ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port, "/close-by-transport"), [](qb::http::Response) {}));
    for (int turn = 0; turn < 3; ++turn)
        (void) qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT);
    constexpr int flight = 50;
    for (int i = 0; i < flight; ++i) {
        ASSERT_NE(client->push_request_with_id(http3_own_streams_test::get(port, "/held"), [](qb::http::Response) {}), 0u) << i;
        for (int turn = 0; turn < 3; ++turn)
            (void) qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT);
    }
    ASSERT_EQ(server->held_runs, 0) << "the case proves nothing: the server read the flight while it was sent";
    probe->release_incoming();
    ASSERT_TRUE(pump([&] { return client->closed.count > 0 && server->closed.count > 0; })) << "the close was not told";
    const auto runs_when_told = server->held_runs;
    (void) pump([] { return false; }, 100ms);
    std::cout << "[close decided by the transport] " << runs_when_told << " /held handler run(s) of " << flight
              << " read in its batch; closes asked by the module " << probe->closes_asked.size() << "; told closed " << server->closed.count
              << "; the client read code " << client->closed.code << std::endl;
    EXPECT_EQ(runs_when_told, flight) << "the batch's requests, accepted before the close was known";
    EXPECT_EQ(probe->closes_asked.size(), 0u) << "the close was the transport's own";
    EXPECT_EQ(server->closed.count, 1);
    EXPECT_EQ(server->held_runs, runs_when_told) << "a request dispatched after the close was told";
    client->disconnect();
    server->close();
}

// What the application resets or stops itself, through the endpoint's own members, is never the client's cancellation:
// the server's reset of a request it answers nothing, and its stop of one the client then cancels -- each more times
// than the limit -- never cut the client.
TEST_F(Http3OwnStreams, TheApplicationsOwnResetOrStopIsNeverTheClientsCancellation) {
    using http3_own_streams_test::limit;
    const auto port   = qb::http::test::ephemeral_udp_port();
    auto       server = http3_own_streams_test::server_on(port);
    ASSERT_TRUE(server);
    auto  client  = http3_own_streams_test::client_of(port);
    auto  backend = std::make_unique<http3_own_streams_test::CountedOpens>();
    auto *held    = backend.get();
    client->set_backend(std::move(backend));
    client->set_auto_reconnect(false);
    ASSERT_TRUE(http3_own_streams_test::served(*client, port));
    int reset = 0;
    for (int i = 0; i < 2 * limit && client->closed.count == 0; ++i) {
        Outcome outcome;
        ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port, "/app-reset"), outcome.taker()));
        ASSERT_TRUE(pump([&] { return outcome.count > 0 || client->closed.count > 0; }));
        reset += outcome.count;
    }
    // Each stop's request cancelled by the client while it holds what the server sent unread -- the server's stop among
    // it --: the request is still the client's to cancel.
    int stopped = 0;
    for (int i = 0; i < 2 * limit && client->closed.count == 0; ++i) {
        const auto before   = server->app_resets;
        held->hold_incoming = true;
        const auto id       = client->push_request_with_id(http3_own_streams_test::get(port, "/app-stop"), [](qb::http::Response) {});
        ASSERT_NE(id, 0u);
        ASSERT_TRUE(pump([&] { return server->app_resets > before || client->closed.count > 0; }));
        ASSERT_TRUE(client->cancel_request(id)) << i << ": the case proves nothing: the request was no longer the client's";
        ++stopped;
        for (int turn = 0; turn < 3; ++turn)
            (void) qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT);
        held->release_incoming();
    }
    std::cout << "[application's own] " << reset << " reset by the endpoint's reset_stream(), " << stopped
              << " stopped by its stop_stream() then cancelled by the client; the client told closed " << client->closed.count << " (code "
              << client->closed.code << ")" << std::endl;
    EXPECT_EQ(reset, 2 * limit);
    EXPECT_EQ(stopped, 2 * limit);
    EXPECT_EQ(client->closed.count, 0) << client->closed.phrase;
    EXPECT_TRUE(http3_own_streams_test::served(*client, port));
    client->disconnect();
    server->close();
}

TEST_F(Http3OwnStreams, ARefusedConnectionsRecordEndsWithItsGeneration) {
    for (const bool replaced : {false, true}) {
        SCOPED_TRACE(replaced ? "a backend replaced on the live server" : "the listener's close told alone");
        const auto port   = qb::http::test::ephemeral_udp_port();
        auto       server = http3_own_streams_test::server_on(port);
        ASSERT_TRUE(server);
        server->drops_peer_closes = true;
        Outcome refused;
        auto    violator = http3_own_streams_test::client_of(port, 1);
        violator->set_auto_reconnect(false);
        ASSERT_TRUE(violator->push_request(http3_own_streams_test::get(port), refused.taker()));
        ASSERT_TRUE(pump([&] { return refused.count > 0; })) << refused.text();
        static_cast<void>(pump([] { return false; }, 100ms));
        ASSERT_EQ(ServerTestPeer::refused(*server), 1u) << "the case proves nothing: no refused connection recorded";
        const auto former = server->connected_ids.at(0);
        if (replaced) {
            server->set_backend(qb::io::quic::make_native_backend());
            EXPECT_EQ(ServerTestPeer::refused(*server), 0u) << "the record outlived the replaced backend";
            server->close();
        } else {
            auto *watcher = static_cast<qb::io::async::quic::endpoint &>(*server)
                            .*qb::io::test::private_member<http3_own_streams_test::endpoint_io_event>::pointer;
            ASSERT_NE(watcher, nullptr);
            watcher->stop();
            watcher->feed_event(EV_ERROR | EV_READ | EV_WRITE);
            static_cast<void>(pump([] { return false; }, 100ms));
            EXPECT_EQ(ServerTestPeer::refused(*server), 0u) << "the record outlived the listener's close";
        }
        server->drops_peer_closes = false;
        server->connected_ids.clear();
        ASSERT_TRUE(
            server->listen(qb::io::uri(http3_own_streams_test::origin(port)), qb::http::test::ssl_cert_path(), qb::http::test::ssl_key_path()));
        Outcome served;
        auto    next = http3_own_streams_test::client_of(port);
        next->set_auto_reconnect(false);
        ASSERT_TRUE(next->push_request(http3_own_streams_test::get(port), served.taker()));
        ASSERT_TRUE(pump([&] { return served.count > 0; }, 8s)) << served.text();
        std::cout << "[own streams] a refused connection's generation ended (" << (replaced ? "replaced" : "listener's close")
                  << "): the next connection "
                  << (server->connected_ids.empty() ? std::string("none") : std::to_string(server->connected_ids.front())) << ", former "
                  << former << ": " << served.text() << std::endl;
        ASSERT_FALSE(server->connected_ids.empty());
        EXPECT_EQ(server->connected_ids.front(), former) << "the case proves nothing: the next connection does not reuse the id";
        EXPECT_EQ(served.status, 200) << served.text();
        violator->disconnect();
        next->disconnect();
        server->close();
        static_cast<void>(pump([] { return false; }, 50ms));
    }
}
