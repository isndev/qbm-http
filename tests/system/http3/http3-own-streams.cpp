/**
 * @file qbm/http/tests/system/http3/http3-own-streams.cpp
 * @brief An HTTP/3 endpoint's own streams -- its control stream and its two QPACK streams -- at a connection's start, a
 *        transport that fails under their first write, and a peer that closes one of them (Huly QB-1287).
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

    [[nodiscard]] std::string
    text() const {
        return std::to_string(count) + " answer(s), status " + std::to_string(status) + ", body \"" + body.substr(0, 200) + "\", failure "
               + (failure ? std::string(failure.category().name()) + ":" + std::to_string(failure.value()) : std::string("none"));
    }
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
    /// A client's `connected` -- and what follows it in its batch -- kept until this side has sent a datagram after it:
    /// its handshake's last flight (the Finished) has left by then, alone, before anything the connection's start writes.
    bool                                     hold_connected_until_a_send = false;
    bool                                     holding_from_connected      = false;
    std::vector<qb::io::quic::backend_event> held_from_connected;
    int                                      sent_while_connected_held = 0;
    int                                      connected_released        = 0;
    /// The connection closes this side asked of the transport: (connection, code).
    std::vector<std::pair<std::uint64_t, std::uint64_t>> closes_asked;
    /// The connections whose close the transport handed over in the batch of events that started them.
    int closed_in_the_batch_of_their_start = 0;
    /// Of those, the connections whose stream data -- a request -- came in that batch too.
    int data_and_close_in_the_batch_of_their_start = 0;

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
        for (auto const &start : handed) {
            if (start.type != qb::io::quic::backend_event::kind::connected)
                continue;
            const auto of_it = [&handed, &start](qb::io::quic::backend_event::kind const kind) {
                return std::any_of(handed.begin(), handed.end(),
                                   [&](auto const &event) { return event.type == kind && event.connection_id == start.connection_id; });
            };
            if (of_it(qb::io::quic::backend_event::kind::connection_closed)) {
                ++closed_in_the_batch_of_their_start;
                data_and_close_in_the_batch_of_their_start += static_cast<int>(of_it(qb::io::quic::backend_event::kind::stream_data));
            }
        }
        if (hold_connected_until_a_send && !holding_from_connected) {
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
            if (sent_while_connected_held > 0) { // the Finished has left: the start, and what came after it, now
                handed                      = std::move(held_from_connected);
                held_from_connected         = {};
                holding_from_connected      = false;
                hold_connected_until_a_send = false;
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
    int                        connected = 0;
    int                        handled   = 0; ///< the requests a route handler ran for
    CloseRead                  closed;
    std::vector<std::uint64_t> connected_ids; ///< what the transport told connected, the refused ones included
    bool                       drops_peer_closes = false;

    void
    on(qb::io::async::quic::event::connected const &) {
        ++connected;
    }
    void
    on(qb::io::async::quic::event::connection_closed const &ev) {
        closed.take(ev);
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
};
class HookSession : public qb::http3::use<HookSession>::session<HookServer> {
public:
    using Base = qb::http3::use<HookSession>::session<HookServer>;
    explicit HookSession(HookServer &server)
        : Base(server) {}
};
using HookCtx = qb::http::Context<HookSession>;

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
    server->router().get("/held", [](std::shared_ptr<HookCtx>) {}); // answered by no one: a request in flight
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
};
/// The client's own record: its connect attempts over its life, and whether it holds an HTTP/3 connection.
struct ClientTestPeer {
    static std::uint64_t
    attempts(Client const &client) {
        return client._connect_attempt;
    }
    static bool
    holds_a_connection(Client const &client) {
        return client._h3 != nullptr;
    }
    /// A connect() given its addresses, as its lookup gives them: @p candidates, dialled in order.
    static bool
    dial(Client &client, std::vector<qb::io::endpoint> candidates, ConnectionCallback callback) {
        return client.dial(std::move(candidates), callback, std::chrono::steady_clock::now());
    }
};
} // namespace qb::http3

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
// open refused, nothing opened). The client's start is told once its handshake's last flight has left in a datagram of
// its own: the server has its handshake confirmed, and its Handshake keys gone, before the close arrives, which it reads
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
        auto    client                       = http3_own_streams_test::client_of(port);
        auto    counted                      = std::make_unique<http3_own_streams_test::CountedOpens>();
        auto   *opens                        = counted.get();
        counted->hold_connected_until_a_send = true;
        client->set_backend(std::move(counted));
        client->set_auto_reconnect(false);
        ASSERT_TRUE(client->connect([&told](bool ok, std::string const &why) {
            ++told.count;
            told.ok  = ok;
            told.why = why;
        }));
        ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port),
                                         [&outcome](qb::http::Response response) { outcome.take(std::move(response)); }));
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
    ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port),
                                     [&outcome](qb::http::Response response) { outcome.take(std::move(response)); }));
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
    ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port),
                                     [&outcome](qb::http::Response response) { outcome.take(std::move(response)); }));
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
    push_from = [&](std::size_t const index) {
        ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port), [&, index](qb::http::Response response) {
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
    ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port),
                                     [&outcome](qb::http::Response response) { outcome.take(std::move(response)); }));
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
        ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port),
                                         [&outcome](qb::http::Response response) { outcome.take(std::move(response)); }));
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
    ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port),
                                     [&outcome](qb::http::Response response) { outcome.take(std::move(response)); }));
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
    auto    client                       = http3_own_streams_test::client_of(port);
    auto    counted                      = std::make_unique<http3_own_streams_test::CountedOpens>();
    counted->repeat_the_first            = true;
    counted->hold_connected_until_a_send = true; // the Finished first: the server reads the application close
    auto *opens                          = counted.get();
    client->set_backend(std::move(counted));
    client->set_auto_reconnect(false);
    ASSERT_TRUE(client->connect([&told](bool ok, std::string const &why) {
        ++told.count;
        told.ok  = ok;
        told.why = why;
    }));
    ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port),
                                     [&outcome](qb::http::Response response) { outcome.take(std::move(response)); }));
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
            ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port),
                                             [&outcome](qb::http::Response response) { outcome.take(std::move(response)); }));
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
            counted->hold_connected_until_a_send = true; // the Finished first: the server reads the application close
            auto *opens                          = counted.get();
            client->set_backend(std::move(counted));
            client->set_auto_reconnect(false);
            ASSERT_TRUE(client->connect([&told](bool ok, std::string const &why) {
                ++told.count;
                told.ok  = ok;
                told.why = why;
            }));
            ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port),
                                             [&outcome](qb::http::Response response) { outcome.take(std::move(response)); }));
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
    ASSERT_TRUE(
        first->push_request(http3_own_streams_test::get(port), [&before](qb::http::Response response) { before.take(std::move(response)); }));
    ASSERT_TRUE(pump([&] { return before.count > 0; }, 4s)) << before.text();
    ASSERT_TRUE(second->push_request(http3_own_streams_test::get(port),
                                     [&refused](qb::http::Response response) { refused.take(std::move(response)); }));
    ASSERT_TRUE(
        third->push_request(http3_own_streams_test::get(port), [&after](qb::http::Response response) { after.take(std::move(response)); }));
    ASSERT_TRUE(pump([&] { return refused.count > 0 && after.count > 0; }, 4s)) << refused.text() << " / " << after.text();
    ASSERT_TRUE(
        first->push_request(http3_own_streams_test::get(port), [&again](qb::http::Response response) { again.take(std::move(response)); }));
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
    ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port),
                                     [&outcome](qb::http::Response response) { outcome.take(std::move(response)); }));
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
            ASSERT_TRUE(other->push_request(http3_own_streams_test::get(port),
                                            [&before](qb::http::Response response) { before.take(std::move(response)); }));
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
            ASSERT_TRUE(other->push_request(http3_own_streams_test::get(port),
                                            [&after](qb::http::Response response) { after.take(std::move(response)); }));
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
    ASSERT_TRUE(
        other->push_request(http3_own_streams_test::get(port), [&before](qb::http::Response response) { before.take(std::move(response)); }));
    ASSERT_TRUE(pump([&] { return before.count > 0; })) << before.text();
    int gone = 0, told = 0;
    for (; gone < 5 && asked->data_and_close_in_the_batch_of_their_start == 0; ++gone) {
        Outcome outcome;
        {
            auto client = http3_own_streams_test::client_of(port);
            client->set_auto_reconnect(false);
            ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port),
                                             [&outcome](qb::http::Response response) { outcome.take(std::move(response)); }));
            ASSERT_TRUE(pump([&] { return client->is_connected() && client->get_active_request_count() == 1; }))
                << "the case proves nothing: the request never left";
        } // gone at once: its close follows its request
        static_cast<void>(pump([] { return false; }, 300ms)); // the server has read the close
        told += outcome.count;
    }
    ASSERT_TRUE(
        other->push_request(http3_own_streams_test::get(port), [&after](qb::http::Response response) { after.take(std::move(response)); }));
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
    ASSERT_TRUE(
        client->push_request(http3_own_streams_test::get(port), [&first](qb::http::Response response) { first.take(std::move(response)); }));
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
    ASSERT_TRUE(
        client->push_request(http3_own_streams_test::get(port), [&later](qb::http::Response response) { later.take(std::move(response)); }));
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
    ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port),
                                     [&outcome](qb::http::Response response) { outcome.take(std::move(response)); }));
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
            ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port, "/held"),
                                             [&outcome](qb::http::Response response) { outcome.take(std::move(response)); }));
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
            ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port, "/held"),
                                             [&outcome](qb::http::Response response) { outcome.take(std::move(response)); }));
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
    ASSERT_TRUE(
        client->push_request(http3_own_streams_test::get(port), [&served](qb::http::Response response) { served.take(std::move(response)); }));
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
            ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port, "/held"),
                                             [&outcome](qb::http::Response response) { outcome.take(std::move(response)); }));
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
            ASSERT_TRUE(client->push_request(http3_own_streams_test::get(port, "/held"),
                                             [&outcome](qb::http::Response response) { outcome.take(std::move(response)); }));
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
        ASSERT_TRUE(violator->push_request(http3_own_streams_test::get(port),
                                           [&refused](qb::http::Response response) { refused.take(std::move(response)); }));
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
        ASSERT_TRUE(next->push_request(http3_own_streams_test::get(port),
                                       [&served](qb::http::Response response) { served.take(std::move(response)); }));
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
