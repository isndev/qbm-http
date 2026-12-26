/**
 * @file qbm/http/tests/system/http3/http3-generation.cpp
 * @brief The end of a QUIC endpoint's generation of connections, as the HTTP/3 server and client meet it (Huly QB-1284).
 *
 * A QUIC endpoint ends its connections three ways: each connection's own close; its listener's own close, connection
 * 0, which ends every connection of the generation -- told after each peer's close when the endpoint could queue them,
 * ALONE when it could not (an allocation that fails while a failed transport queues them: qb-io's contract then says
 * every session is cleared by it) --; and a replaced backend, which ends them with no close told (`set_backend()` on a
 * live endpoint, or a start after a close: `dispatch(backend_replaced)`). After the two last, a `listen()` again counts
 * connection ids from 1.
 *
 * The server: at the listener's close and at a replaced backend, every session is cancelled as its own close cancels
 * it, every engine goes to the reap -- never freed under a read --, and the graceful shutdown forgets the connections,
 * its notice timer stopped. A new connection that reuses an id is served by a fresh engine; it met the former peer's,
 * its first request failed, and its close cancelled the former peer's request.
 *
 * The client: a backend replaced under its connection ends that connection; what it carried is told once, on the
 * client's turn, never from inside `set_backend()`.
 *
 * What a step reads: the server's steps run once a connection, or once a firing of the shutdown notice's timer, read
 * that connection's own entries -- a close, its sessions; the question whether a connection is closing, one mark; a
 * firing, the connections due at it and the next instant --, counted by the server and read through its test door.
 *
 * The one real way to connection 0's close told alone is an allocation failure inside qb-io: a derived server that drops
 * its peers' closes stands for it here, and the loop's kill is planted on the endpoint's watcher as qb-io's own tests
 * plant it (through qb's door to a private member, qb_test_private_member.h).
 *
 * Platforms: compiled wherever the module builds HTTP/3 (`QBM_HTTP_HAS_HTTP3`: Linux, macOS, Windows), and registered
 * `REQUIRES quic ssl live`. It holds no POSIX header, no errno value, no death test and no path: QUIC over UDP on the
 * loopback, the server's state read through its test door (`qb::http3::ServerTestPeer`, which this file defines).
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */

#include <chrono>
#include <cstdint>
#include <functional>
#include <iostream>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include <qb/io/async.h>
#include <qbm/http/http.h>

#include "../../shared/loopback_server.h"
#include "../../shared/ssl_test_resource.h"
#include "loop_budget.h"
#include "qb_test_private_member.h"

using namespace std::chrono_literals;

namespace http3_generation_test {
/// The tag of qb's door to a private member (qb_test_private_member.h): the endpoint's watcher, to plant the loop's kill
/// as `fd_kill()` makes it. The door is instantiated once, below, at global scope.
struct endpoint_io_event {
    using type = qb::io::async::event::io *qb::io::async::quic::endpoint::*;
};
} // namespace http3_generation_test
template struct qb::io::test::private_member_door<http3_generation_test::endpoint_io_event, &qb::io::async::quic::endpoint::_io_event>;

namespace qb::http3 {
/// The HTTP/3 server's per-connection state, read by the cases below.
struct ServerTestPeer {
    template <typename Derived, typename Session>
    static std::size_t
    engines(internal::server<Derived, Session> const &server) {
        return server._connections.size();
    }
    /// The engines of an ended generation the reap has not destroyed yet.
    template <typename Derived, typename Session>
    static std::size_t
    ended(internal::server<Derived, Session> const &server) {
        return server._ended_engines.size();
    }
    /// The sessions of every connection.
    template <typename Derived, typename Session>
    static std::size_t
    sessions(internal::server<Derived, Session> const &server) {
        std::size_t count = 0;
        for (auto const &[connection_id, own] : server._sessions)
            count += own.size();
        return count;
    }
    template <typename Derived, typename Session>
    static std::size_t
    shutting_down(internal::server<Derived, Session> const &server) {
        return server._shutdown_connections.size();
    }
    template <typename Derived, typename Session>
    static std::size_t
    noticed(internal::server<Derived, Session> const &server) {
        return server._noticed_connections.size();
    }
    template <typename Derived, typename Session>
    static bool
    notice_timer_armed(internal::server<Derived, Session> const &server) {
        return server._notice_timer && server._notice_timer->getTimeout() > qb::duration::zero();
    }

    // What a step reads (the cases of that section): the entries three steps read, counted by the server; the doors that
    // make the state they read -- engines with no transport, sessions with no stream, notices with no GOAWAY -- and the
    // steps themselves, called as the transport's events and the notice's timer call them.
    template <typename Derived, typename Session>
    static std::uint64_t
    sessions_read_at_close(internal::server<Derived, Session> const &server) {
        return server._step_reads.sessions_at_close;
    }
    template <typename Derived, typename Session>
    static std::uint64_t
    closing_entries_read(internal::server<Derived, Session> const &server) {
        return server._step_reads.closing_entries;
    }
    template <typename Derived, typename Session>
    static std::uint64_t
    notice_entries_read(internal::server<Derived, Session> const &server) {
        return server._step_reads.notice_entries;
    }
    /// The entries of the list the reap reads: the connections closed in the dispatch under way.
    template <typename Derived, typename Session>
    static std::size_t
    listed_for_reap(internal::server<Derived, Session> const &server) {
        return server._closed_connections.size();
    }
    /// The sessions of connection @p id.
    template <typename Derived, typename Session>
    static std::size_t
    sessions_of(internal::server<Derived, Session> const &server, std::uint64_t const id) {
        std::size_t count = 0;
        for (auto const &[connection_id, own] : server._sessions)
            if (connection_id == id)
                count += own.size();
        return count;
    }
    /// Whether the sessions map holds an entry for connection @p id, empty or not.
    template <typename Derived, typename Session>
    static bool
    sessions_entry(internal::server<Derived, Session> const &server, std::uint64_t const id) {
        return server._sessions.find(id) != server._sessions.end();
    }
    /// A session on stream @p stream of connection @p id, as a request read whole makes it.
    template <typename Derived, typename Session>
    static std::shared_ptr<Session>
    open_session(internal::server<Derived, Session> &server, std::uint64_t const id, std::uint64_t const stream) {
        return server.ensure_session(id, stream);
    }
    /// An engine for connection @p id, bound to no transport: what the server holds of an accepted connection.
    template <typename Derived, typename Session>
    static void
    add_engine(internal::server<Derived, Session> &server, std::uint64_t const id) {
        using engine = typename internal::server<Derived, Session>::h3_connection;
        server._connections.emplace(id, std::make_unique<engine>(server, id, engine::role::server));
    }
    /// The transport's close of connection @p id, dispatched as the endpoint dispatches it.
    template <typename Derived, typename Session>
    static void
    close(internal::server<Derived, Session> &server, std::uint64_t const id) {
        qb::io::async::quic::event::connection_closed closed;
        closed.connection_id = id;
        server.dispatch(closed);
    }
    /// The end of the dispatch: the reap of the connections it closed.
    template <typename Derived, typename Session>
    static void
    reap(internal::server<Derived, Session> &server) {
        server.reap_closed_connections();
    }
    /// The engine the server holds under connection @p id, as an address to compare; null with none.
    template <typename Derived, typename Session>
    static void const *
    engine_of(internal::server<Derived, Session> const &server, std::uint64_t const id) {
        const auto it = server._connections.find(id);
        return it == server._connections.end() ? nullptr : static_cast<void const *>(it->second.get());
    }
    /// The end of the generation, as the listener's close and a replaced backend end it.
    template <typename Derived, typename Session>
    static void
    end_generation(internal::server<Derived, Session> &server) {
        server.end_generation();
    }
    /// Connection @p id waits for its final GOAWAY, due at @p due: the timer is made first, as the server makes it.
    template <typename Derived, typename Session>
    static void
    notice(internal::server<Derived, Session> &server, std::uint64_t const id, qb::mono_time const due) {
        server.make_notice_timer();
        server._noticed_connections.emplace(id, due);
    }
    /// A firing of the notice's timer.
    template <typename Derived, typename Session>
    static void
    fire_notices(internal::server<Derived, Session> &server) {
        server.send_final_goaways();
    }
};
} // namespace qb::http3

namespace http3_generation_test {

using steady = std::chrono::steady_clock;

/// Runs the thread's loop -- the server's and the client's -- until @p done holds, @p budget of its own time at most
/// (loop_budget): a thread the host holds does not spend it.
inline bool
pump(std::function<bool()> const &done, std::chrono::milliseconds const budget = 30s) {
    qb::http::test::loop_budget time(budget);
    while (!done()) {
        if (!time.left())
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

/// What a client handed the application for one request.
struct Outcome {
    int             count  = 0;
    int             status = 0;
    std::string     body;
    std::error_code failure;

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

/// The native QUIC backend, a fresh one at each start (a native backend starts once), its smoothed round trip told as
/// `rtt` when set: the shutdown notice waits two of them.
class Fresh final : public qb::io::quic::backend {
    std::unique_ptr<qb::io::quic::backend> _native  = qb::io::quic::make_native_backend();
    bool                                   _started = false;

public:
    std::optional<qb::duration> rtt;

    void
    configure(qb::io::quic::settings const &config) override {
        if (std::exchange(_started, false))
            _native = qb::io::quic::make_native_backend();
        _native->configure(config);
    }
    void
    start_server(qb::io::endpoint const &local, std::vector<std::string> const &alpn, qb::io::quic::tls_config const &tls) override {
        _started = true;
        _native->start_server(local, alpn, tls);
    }
    void
    start_client(qb::io::endpoint const &local, qb::io::endpoint const &remote, std::vector<std::string> const &alpn,
                 qb::io::quic::tls_config const &tls) override {
        _started = true;
        _native->start_client(local, remote, alpn, tls);
    }
    void
    on_udp_datagram(qb::io::quic::packet_view packet) override {
        _native->on_udp_datagram(packet);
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
        return _native->drain_packets();
    }
    std::vector<qb::io::quic::backend_event>
    drain_events() override {
        return _native->drain_events();
    }
    std::uint64_t
    open_stream(qb::io::quic::stream_direction direction) override {
        return _native->open_stream(direction);
    }
    std::uint64_t
    open_stream(std::uint64_t id, qb::io::quic::stream_direction direction) override {
        return _native->open_stream(id, direction);
    }
    void
    send_stream_data(std::uint64_t id, std::uint64_t stream, std::span<const std::byte> bytes, bool fin) override {
        _native->send_stream_data(id, stream, bytes, fin);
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
        return rtt ? rtt : _native->smoothed_rtt(id);
    }
    bool
    set_accepting_connections(bool accepting) noexcept override {
        return _native->set_accepting_connections(accepting);
    }
    std::optional<std::uint64_t>
    do_local_streams_left(std::uint64_t id, qb::io::quic::stream_direction direction, qb::io::quic::backend_hook) const noexcept override {
        return _native->local_streams_left(id, direction);
    }
};

class GenSession;
using GenCtx = qb::http::Context<GenSession>;
/// A server whose application hooks write down, in order, what it is told of its connections; its route `/hold` keeps
/// its context unanswered (a request in flight, a session), `/replace` replaces the server's backend from inside the
/// handler; with `drops_peer_closes`, the closes of its peers never reach the server (the stand-in for an allocation
/// that fails while qb-io queues them): connection 0's close comes alone.
class GenServer : public qb::http3::use<GenServer>::server<GenSession> {
    using Base = qb::http3::use<GenServer>::server<GenSession>;

public:
    std::vector<std::string>             heard;
    std::vector<std::uint64_t>           connected_ids;
    std::vector<std::shared_ptr<GenCtx>> held;
    bool                                 drops_peer_closes = false;
    int                                  dropped           = 0;

    void
    on(qb::io::async::quic::event::connected const &ev) {
        heard.push_back("connected " + std::to_string(ev.connection_id));
        connected_ids.push_back(ev.connection_id);
    }
    void
    on(qb::io::async::quic::event::connection_closed const &ev) {
        heard.push_back("closed " + std::to_string(ev.connection_id));
    }
    [[nodiscard]] std::string
    hooks() const {
        std::string out;
        for (auto const &h : heard)
            out += "[" + h + "]";
        return out;
    }

protected:
    void
    dispatch(qb::io::async::quic::event::connection_closed const &ev) override {
        if (drops_peer_closes && ev.connection_id != 0) {
            ++dropped;
            return;
        }
        Base::dispatch(ev);
    }
};
class GenSession : public qb::http3::use<GenSession>::session<GenServer> {
public:
    using Base = qb::http3::use<GenSession>::session<GenServer>;
    explicit GenSession(GenServer &server)
        : Base(server) {}
};

[[nodiscard]] inline bool
listen(GenServer &server, std::uint16_t const port) {
    return server.listen(qb::io::uri(origin(port)), qb::http::test::ssl_cert_path(), qb::http::test::ssl_key_path());
}

/// A server on @p port, on a fresh-at-each-start backend when @p backend is given.
inline std::unique_ptr<GenServer>
server_on(std::uint16_t const port, std::unique_ptr<qb::io::quic::backend> backend = nullptr) {
    auto  server = std::make_unique<GenServer>();
    auto *self   = server.get();
    if (backend)
        server->set_backend(std::move(backend));
    server->router().get("/ok", [](std::shared_ptr<GenCtx> ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = "ok";
        ctx->complete();
    });
    server->router().get("/hold", [self](std::shared_ptr<GenCtx> ctx) { self->held.push_back(std::move(ctx)); });
    server->router().get("/replace", [self](std::shared_ptr<GenCtx> ctx) {
        self->held.push_back(std::move(ctx));
        self->set_backend(qb::io::quic::make_native_backend()); // from inside the handler: under the read of its stream
    });
    server->router().compile();
    if (!listen(*server, port))
        return nullptr;
    return server;
}

inline std::shared_ptr<qb::http3::Client>
client_of(std::uint16_t const port) {
    auto client = std::make_shared<qb::http3::Client>(origin(port));
    client->set_verify_peer(false);
    client->set_request_timeout(5s);
    client->set_auto_reconnect(false);
    return client;
}

inline void
push(qb::http3::Client &client, std::uint16_t const port, std::string const &path, Outcome &outcome) {
    ASSERT_TRUE(client.push_request(qb::http::Request{qb::io::uri(origin(port) + path)},
                                    [&outcome](qb::http::Response response) { outcome.take(std::move(response)); }));
}

/// The loop's kill of @p server's watcher, as `fd_kill()` makes it: stopped, then the three bits.
inline bool
plant_the_loops_kill(GenServer &server) {
    auto *watcher = static_cast<qb::io::async::quic::endpoint &>(server).*qb::io::test::private_member<endpoint_io_event>::pointer;
    if (!watcher)
        return false;
    watcher->stop();
    watcher->feed_event(EV_ERROR | EV_READ | EV_WRITE);
    return true;
}

/// After a generation's end: a new client on @p port, its connection reusing the former peer's id, is served by a fresh
/// engine -- twice on its one connection, nothing told closed in between.
inline void
a_new_client_is_served(GenServer &server, std::uint16_t const port, std::uint64_t const former_id) {
    server.heard.clear();
    server.connected_ids.clear();
    Outcome first, second;
    auto    client = client_of(port);
    push(*client, port, "/ok", first);
    ASSERT_TRUE(pump([&] { return first.count > 0; })) << first.text();
    static_cast<void>(pump([] { return false; }, 200ms)); // a close the server makes of it has come by now
    push(*client, port, "/ok", second);
    ASSERT_TRUE(pump([&] { return second.count > 0; })) << second.text();
    std::cout << "[generation] a new client: " << first.text() << " / " << second.text() << "; the server heard " << server.hooks()
              << std::endl;
    ASSERT_FALSE(server.connected_ids.empty()) << "the server never heard the new connection";
    EXPECT_EQ(server.connected_ids.front(), former_id) << "the case proves nothing: the new connection does not reuse the id";
    EXPECT_EQ(first.status, 200) << first.text();
    EXPECT_EQ(second.status, 200) << second.text();
    EXPECT_EQ(server.hooks(), "[connected " + std::to_string(former_id) + "]") << "the new connection was closed, or another came";
    client->disconnect();
    static_cast<void>(pump([] { return false; }, 50ms));
}

} // namespace http3_generation_test

using http3_generation_test::Outcome;
using http3_generation_test::pump;
using qb::http3::ServerTestPeer;

class Http3Generation : public ::testing::Test {
protected:
    void
    SetUp() override {
        ASSERT_TRUE(qb::http::test::certs_available());
        qb::io::async::init();
    }
};

// ------------------------------------------------------------------------------------------------------------ the server
// Connection 0's close told ALONE -- the stand-in drops the peers' closes, the loop's kill planted --, a peer connected
// with a request in flight, and a graceful shutdown in each of its states: before it, its notice under way (the peer's
// round trip told 1 s: the final GOAWAY waits 2 s), its final GOAWAY sent. At that close the generation ends: no engine,
// no session, nothing in the shutdown, its timer stopped, the peer's request cancelled THERE, once. listen() again: a
// new client reusing the id is served by a fresh engine, its connection never closed by the former one's state.
TEST_F(Http3Generation, TheListenersCloseToldAloneEndsItsGeneration) {
    enum class shutdown { none, noticed, final_goaway };
    for (const auto stage : {shutdown::none, shutdown::noticed, shutdown::final_goaway}) {
        SCOPED_TRACE("graceful shutdown: " + std::to_string(static_cast<int>(stage)));
        const auto port    = qb::http::test::ephemeral_udp_port();
        auto       backend = std::make_unique<http3_generation_test::Fresh>();
        auto      *fresh   = backend.get();
        if (stage == shutdown::noticed)
            fresh->rtt = 1s;
        auto server = http3_generation_test::server_on(port, std::move(backend));
        ASSERT_TRUE(server);
        Outcome held;
        auto    peer = http3_generation_test::client_of(port);
        http3_generation_test::push(*peer, port, "/hold", held);
        ASSERT_TRUE(pump([&] { return server->held.size() == 1; })) << "the request never reached its handler";
        const auto former = server->connected_ids.at(0);
        if (stage != shutdown::none) {
            server->graceful_shutdown();
            if (stage == shutdown::noticed) {
                ASSERT_EQ(ServerTestPeer::noticed(*server), 1u) << "the case proves nothing: no notice under way";
            } else {
                ASSERT_TRUE(pump([&] { return ServerTestPeer::shutting_down(*server) == 1; })) << "the final GOAWAY never went";
            }
        }
        server->heard.clear();
        server->drops_peer_closes = true;
        ASSERT_TRUE(http3_generation_test::plant_the_loops_kill(*server));
        static_cast<void>(pump([] { return false; }, 100ms));
        server->drops_peer_closes = false;
        std::cout << "[generation] connection 0 alone, stage " << static_cast<int>(stage) << ": dropped " << server->dropped
                  << " peer close(s); heard " << server->hooks() << "; engines " << ServerTestPeer::engines(*server) << ", sessions "
                  << ServerTestPeer::sessions(*server) << ", shutting down " << ServerTestPeer::shutting_down(*server) << ", noticed "
                  << ServerTestPeer::noticed(*server) << ", timer " << ServerTestPeer::notice_timer_armed(*server) << "; held cancelled "
                  << server->held.front()->is_cancelled() << std::endl;
        ASSERT_GT(server->dropped, 0) << "the case proves nothing: the peer's close was told";
        EXPECT_EQ(server->hooks(), "[closed 0]");
        EXPECT_EQ(ServerTestPeer::engines(*server), 0u);
        EXPECT_EQ(ServerTestPeer::sessions(*server), 0u);
        EXPECT_EQ(ServerTestPeer::shutting_down(*server), 0u);
        EXPECT_EQ(ServerTestPeer::noticed(*server), 0u);
        EXPECT_FALSE(ServerTestPeer::notice_timer_armed(*server));
        EXPECT_TRUE(server->held.front()->is_cancelled()) << "the former peer's request outlived its generation";
        ASSERT_TRUE(http3_generation_test::listen(*server, port));
        http3_generation_test::a_new_client_is_served(*server, port, former);
        if (stage == shutdown::noticed) { // the former notice's deadline passes with the new connection up
            static_cast<void>(pump([] { return false; }, 2500ms));
            EXPECT_EQ(server->hooks(), "[connected " + std::to_string(former) + "][closed " + std::to_string(former) + "]")
                << "the new connection was given the former one's final GOAWAY";
        }
        server->held.clear();
        peer->disconnect();
        server->close();
        static_cast<void>(pump([] { return false; }, 50ms));
    }
}

// A backend replaced on a LIVE server -- nothing told --, a peer connected with a request in flight: the generation ends
// at the replacement, the peer's request cancelled there, once. close() and listen() again: a new client reusing the id
// is served by a fresh engine; the former peer's context is not cancelled a second time.
TEST_F(Http3Generation, ABackendReplacedOnALiveServerEndsItsGeneration) {
    const auto port   = qb::http::test::ephemeral_udp_port();
    auto       server = http3_generation_test::server_on(port);
    ASSERT_TRUE(server);
    Outcome held;
    auto    peer = http3_generation_test::client_of(port);
    http3_generation_test::push(*peer, port, "/hold", held);
    ASSERT_TRUE(pump([&] { return server->held.size() == 1; })) << "the request never reached its handler";
    const auto former = server->connected_ids.at(0);
    server->heard.clear();
    server->set_backend(qb::io::quic::make_native_backend());
    std::cout << "[generation] a backend replaced: heard " << server->hooks() << "; engines " << ServerTestPeer::engines(*server)
              << ", sessions " << ServerTestPeer::sessions(*server) << "; held cancelled " << server->held.front()->is_cancelled() << std::endl;
    EXPECT_EQ(server->hooks(), "") << "a replaced backend tells no close";
    EXPECT_EQ(ServerTestPeer::sessions(*server), 0u);
    EXPECT_EQ(ServerTestPeer::engines(*server), 0u) << "the former engine is still found by its id";
    EXPECT_EQ(ServerTestPeer::ended(*server), 1u) << "the former engine was destroyed outside the reap";
    EXPECT_TRUE(server->held.front()->is_cancelled()) << "the former peer's request outlived its generation";
    server->close(); // a backend no start returned on: nothing drained, the former engine waits for the next reap
    ASSERT_TRUE(http3_generation_test::listen(*server, port));
    http3_generation_test::a_new_client_is_served(*server, port, former);
    EXPECT_EQ(ServerTestPeer::ended(*server), 0u) << "the reap of the next generation's first drain left the former engine";
    server->held.clear();
    peer->disconnect();
    server->close();
}

// The three real ends, pins: close(), the loop's kill, and close() + listen() from a handler (the restart's take-out),
// each with two peers and their requests in flight. The hooks, in order, are as before the generation's end existed;
// each request is cancelled once; a new client reusing an id is served by a fresh engine.
TEST_F(Http3Generation, TheThreeRealEndsTellEachPeerOnceAndServeTheNextGeneration) {
    enum class end { close, kill, restart_from_a_handler };
    for (const auto how : {end::close, end::kill, end::restart_from_a_handler}) {
        SCOPED_TRACE("end: " + std::to_string(static_cast<int>(how)));
        const auto port   = qb::http::test::ephemeral_udp_port();
        auto       server = http3_generation_test::server_on(port);
        ASSERT_TRUE(server);
        Outcome a_held, b_held, restart;
        auto    a = http3_generation_test::client_of(port);
        auto    b = http3_generation_test::client_of(port);
        http3_generation_test::push(*a, port, "/hold", a_held);
        ASSERT_TRUE(pump([&] { return server->held.size() == 1; }));
        http3_generation_test::push(*b, port, "/hold", b_held);
        ASSERT_TRUE(pump([&] { return server->held.size() == 2; }));
        const auto first = server->connected_ids.at(0), second = server->connected_ids.at(1);
        server->heard.clear();
        std::string expected;
        bool        relistened = false;
        if (how == end::close) {
            server->close();
            expected = "[closed 0][closed " + std::to_string(first) + "][closed " + std::to_string(second) + "]";
        } else if (how == end::kill) {
            ASSERT_TRUE(http3_generation_test::plant_the_loops_kill(*server));
            expected = "[closed " + std::to_string(first) + "][closed " + std::to_string(second) + "][closed 0]";
        } else {
            auto *self = server.get();
            server->router().get("/restart", [self, port, &relistened](std::shared_ptr<http3_generation_test::GenCtx> ctx) {
                self->held.push_back(std::move(ctx));
                self->close();
                relistened = http3_generation_test::listen(*self, port);
            });
            server->router().compile();
            http3_generation_test::push(*a, port, "/restart", restart);
            ASSERT_TRUE(pump([&] { return relistened; })) << "the handler never restarted the server";
            expected = "[closed " + std::to_string(first) + "][closed " + std::to_string(second) + "]";
        }
        static_cast<void>(pump([] { return false; }, 300ms));
        std::cout << "[generation] end " << static_cast<int>(how) << ": heard " << server->hooks() << "; engines "
                  << ServerTestPeer::engines(*server) << ", sessions " << ServerTestPeer::sessions(*server) << std::endl;
        EXPECT_EQ(server->hooks(), expected);
        EXPECT_EQ(ServerTestPeer::engines(*server), 0u);
        EXPECT_EQ(ServerTestPeer::sessions(*server), 0u);
        for (auto const &ctx : server->held)
            EXPECT_TRUE(ctx->is_cancelled());
        if (how != end::restart_from_a_handler) {
            ASSERT_TRUE(http3_generation_test::listen(*server, port));
        }
        http3_generation_test::a_new_client_is_served(*server, port, first);
        server->held.clear();
        a->disconnect();
        b->disconnect();
        server->close();
        static_cast<void>(pump([] { return false; }, 50ms));
    }
}

// The generation ended from INSIDE a session's handler -- set_backend() under the read of that request's stream --: the
// handler's own context is cancelled, its engine reaped once the read has returned (never freed under it), and after
// close() and listen() again a new client reusing the id is served.
TEST_F(Http3Generation, AGenerationEndedFromInsideAHandlerReapsAfterTheRead) {
    const auto port   = qb::http::test::ephemeral_udp_port();
    auto       server = http3_generation_test::server_on(port);
    ASSERT_TRUE(server);
    Outcome replaced;
    auto    peer = http3_generation_test::client_of(port);
    http3_generation_test::push(*peer, port, "/replace", replaced);
    ASSERT_TRUE(pump([&] { return server->held.size() == 1; })) << "the request never reached its handler";
    static_cast<void>(pump([] { return false; }, 100ms));
    const auto former = server->connected_ids.at(0);
    std::cout << "[generation] ended inside a handler: engines " << ServerTestPeer::engines(*server) << ", sessions "
              << ServerTestPeer::sessions(*server) << "; its context cancelled " << server->held.front()->is_cancelled() << std::endl;
    EXPECT_TRUE(server->held.front()->is_cancelled());
    EXPECT_EQ(ServerTestPeer::sessions(*server), 0u);
    EXPECT_EQ(ServerTestPeer::engines(*server), 0u);
    server->close();
    ASSERT_TRUE(http3_generation_test::listen(*server, port));
    http3_generation_test::a_new_client_is_served(*server, port, former);
    server->held.clear();
    peer->disconnect();
    server->close();
}

// ------------------------------------------------------------------------------------------------------------ the client
namespace qb::http3 {
/// The client's own record: its connect attempts, whether it holds an HTTP/3 connection, its queue.
struct ClientTestPeer {
    static std::uint64_t
    attempts(Client const &client) {
        return client._connect_attempt;
    }
    static bool
    holds_a_connection(Client const &client) {
        return client._h3 != nullptr;
    }
    static std::size_t
    queued(Client const &client) {
        return client._pending_requests.size();
    }
};
} // namespace qb::http3

using qb::http3::ClientTestPeer;

namespace http3_generation_test {
/// A connected client of @p port with one request in flight (`/hold`, its server holding it) and, with @p queued, one
/// more waiting behind it (the client's own limit of one stream).
struct Carried {
    std::shared_ptr<qb::http3::Client> client;
    Outcome                            in_flight, waiting;
};
inline void
carry(Carried &carried, GenServer &server, std::uint16_t const port, bool const queued, std::chrono::milliseconds const timeout) {
    carried.client = client_of(port);
    carried.client->set_request_timeout(timeout);
    carried.client->set_max_concurrent_streams(1);
    push(*carried.client, port, "/hold", carried.in_flight);
    ASSERT_TRUE(pump([&] { return server.held.size() == 1; })) << "the request never reached its handler";
    if (queued) {
        push(*carried.client, port, "/ok", carried.waiting);
        ASSERT_EQ(ClientTestPeer::queued(*carried.client), 1u) << "the case proves nothing: nothing queued";
    }
}
} // namespace http3_generation_test

// A backend replaced under a connected client, a request in flight and one queued, with a request timeout and with
// none, automatic reconnection off and on: nothing is told inside set_backend(); from there the client is not connected
// and holds no engine; on the client's turn the request in flight fails `connection_closed` (written: it may have been
// processed), the one queued `unavailable` (safe to send again), each once, long before any timeout. Before, both waited
// for their timeout -- 408 "while pending" -- or for ever.
TEST_F(Http3Generation, ABackendReplacedUnderAClientEndsItsConnectionOnItsTurn) {
    for (const bool reconnects : {false, true}) {
        for (const auto timeout : {std::chrono::milliseconds(2000), std::chrono::milliseconds(0)}) {
            SCOPED_TRACE(std::string(reconnects ? "automatic reconnection on" : "off") + ", timeout " + std::to_string(timeout.count())
                         + " ms");
            const auto port   = qb::http::test::ephemeral_udp_port();
            auto       server = http3_generation_test::server_on(port);
            ASSERT_TRUE(server);
            http3_generation_test::Carried carried;
            http3_generation_test::carry(carried, *server, port, true, timeout);
            auto &client = *carried.client;
            client.set_auto_reconnect(reconnects);
            const auto attempts = ClientTestPeer::attempts(client);
            const auto replaced = http3_generation_test::steady::now();
            client.set_backend(qb::io::quic::make_native_backend());
            EXPECT_EQ(carried.in_flight.count + carried.waiting.count, 0) << "told from inside set_backend()";
            EXPECT_FALSE(client.is_connected());
            EXPECT_FALSE(ClientTestPeer::holds_a_connection(client));
            ASSERT_TRUE(pump([&] { return carried.in_flight.count > 0 && carried.waiting.count > 0; }, 1s))
                << "not told by the end of the connection: " << carried.in_flight.text() << " / " << carried.waiting.text();
            const auto took = std::chrono::duration_cast<std::chrono::milliseconds>(http3_generation_test::steady::now() - replaced);
            static_cast<void>(pump([] { return false; }, 200ms));
            std::cout << "[generation] client, reconnects " << reconnects << ", timeout " << timeout.count() << ": in flight "
                      << carried.in_flight.text() << "; queued " << carried.waiting.text() << " after " << took.count() << " ms; attempts "
                      << ClientTestPeer::attempts(client) << std::endl;
            EXPECT_EQ(carried.in_flight.count, 1);
            EXPECT_EQ(carried.in_flight.failure, qb::http::client_errc::connection_closed) << carried.in_flight.text();
            EXPECT_EQ(carried.waiting.count, 1);
            EXPECT_EQ(carried.waiting.failure, qb::http::client_errc::unavailable) << carried.waiting.text();
            EXPECT_TRUE(qb::http::safe_to_send_again(carried.waiting.failure));
            EXPECT_EQ(ClientTestPeer::attempts(client), attempts) << "a reconnection ran with nothing to send";
            EXPECT_FALSE(client.is_connected());
            server->held.clear();
            client.disconnect();
            server->close();
            static_cast<void>(pump([] { return false; }, 50ms));
        }
    }
}

// A request pushed between the replacement and the client's turn is queued, never submitted into the former engine, and
// fails `unavailable` with the queue at the end -- one rule for the queue --; its callback pushes again, and that request
// is served by the next connection.
TEST_F(Http3Generation, ARequestPushedBeforeTheEndIsFailedWithTheQueueAndOnePushedFromItIsServed) {
    const auto port   = qb::http::test::ephemeral_udp_port();
    auto       server = http3_generation_test::server_on(port);
    ASSERT_TRUE(server);
    http3_generation_test::Carried carried;
    http3_generation_test::carry(carried, *server, port, false, 5000ms);
    auto   &client = *carried.client;
    auto    raw    = carried.client.get();
    Outcome pushed, again;
    client.set_backend(qb::io::quic::make_native_backend());
    ASSERT_TRUE(client.push_request(
        qb::http::Request{qb::io::uri(http3_generation_test::origin(port) + "/ok")}, [&, raw, port](qb::http::Response response) {
            pushed.take(std::move(response));
            static_cast<void>(raw->push_request(qb::http::Request{qb::io::uri(http3_generation_test::origin(port) + "/ok")},
                                                [&again](qb::http::Response r) { again.take(std::move(r)); }));
        }));
    EXPECT_EQ(ClientTestPeer::queued(client), 1u) << "the request pushed in the window is not queued";
    EXPECT_FALSE(ClientTestPeer::holds_a_connection(client)) << "the former engine is reachable";
    ASSERT_TRUE(pump([&] { return again.count > 0; })) << pushed.text() << " / " << again.text();
    std::cout << "[generation] pushed in the window: " << pushed.text() << "; pushed again from its failure: " << again.text() << std::endl;
    EXPECT_EQ(pushed.count, 1);
    EXPECT_EQ(pushed.failure, qb::http::client_errc::unavailable) << pushed.text();
    EXPECT_TRUE(qb::http::safe_to_send_again(pushed.failure));
    EXPECT_EQ(again.status, 200) << again.text();
    EXPECT_EQ(carried.in_flight.failure, qb::http::client_errc::connection_closed) << carried.in_flight.text();
    server->held.clear();
    client.disconnect();
    server->close();
}

// set_backend() from inside one of the client's own callbacks -- the answer of a request, under the read of its stream
// --: nothing is told under it, the other request in flight is told once on the client's turn.
TEST_F(Http3Generation, ABackendReplacedFromInsideAClientCallbackEndsTheConnectionOnce) {
    const auto port   = qb::http::test::ephemeral_udp_port();
    auto       server = http3_generation_test::server_on(port);
    ASSERT_TRUE(server);
    auto    client = http3_generation_test::client_of(port);
    auto   *raw    = client.get();
    Outcome held, answered;
    int     told_inside = -1;
    http3_generation_test::push(*client, port, "/hold", held);
    ASSERT_TRUE(pump([&] { return server->held.size() == 1; }));
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri(http3_generation_test::origin(port) + "/ok")},
                                     [&, raw](qb::http::Response response) {
                                         answered.take(std::move(response));
                                         raw->set_backend(qb::io::quic::make_native_backend());
                                         told_inside = held.count;
                                     }));
    ASSERT_TRUE(pump([&] { return answered.count > 0 && held.count > 0; })) << answered.text() << " / " << held.text();
    static_cast<void>(pump([] { return false; }, 200ms));
    std::cout << "[generation] replaced from a callback: answered " << answered.text() << "; held " << held.text() << "; told inside "
              << told_inside << std::endl;
    EXPECT_EQ(answered.status, 200) << answered.text();
    EXPECT_EQ(told_inside, 0) << "the request in flight was told inside set_backend()";
    EXPECT_EQ(held.count, 1);
    EXPECT_EQ(held.failure, qb::http::client_errc::connection_closed) << held.text();
    server->held.clear();
    client->disconnect();
    server->close();
}

// set_backend() followed at once by connect(): the connect is held until the end has run, then dials; the request in
// flight fails `connection_closed`, once, and the connect is told `true` by the next connection. Followed at once by
// disconnect(): the disconnect tells what the connection carried, once, and the end owed tells nothing more; a request
// pushed after the disconnect is served by a new connection, which the end owed never touches.
TEST_F(Http3Generation, ABackendReplacedThenConnectOrDisconnectAtOnce) {
    for (const bool disconnects : {false, true}) {
        SCOPED_TRACE(disconnects ? "disconnect() at once" : "connect() at once");
        const auto port   = qb::http::test::ephemeral_udp_port();
        auto       server = http3_generation_test::server_on(port);
        ASSERT_TRUE(server);
        http3_generation_test::Carried carried;
        http3_generation_test::carry(carried, *server, port, false, 5000ms);
        auto   &client = *carried.client;
        int     told   = 0;
        bool    ok     = false;
        Outcome after;
        client.set_backend(qb::io::quic::make_native_backend());
        if (disconnects) {
            client.disconnect();
            http3_generation_test::push(client, port, "/ok", after);
        } else {
            ASSERT_TRUE(client.connect([&told, &ok](bool connected, std::string const &) {
                ++told;
                ok = connected;
            }));
        }
        ASSERT_TRUE(pump([&] { return carried.in_flight.count > 0 && (disconnects ? after.count > 0 : told > 0); }))
            << carried.in_flight.text() << "; told " << told << "; after " << after.text();
        static_cast<void>(pump([] { return false; }, 300ms));
        std::cout << "[generation] replaced, then " << (disconnects ? "disconnect()" : "connect()") << ": in flight "
                  << carried.in_flight.text() << "; connect told " << told << " ok=" << ok << "; after " << after.text() << std::endl;
        EXPECT_EQ(carried.in_flight.count, 1) << "told twice";
        if (disconnects) {
            EXPECT_EQ(after.status, 200) << after.text();
            EXPECT_EQ(after.count, 1);
        } else {
            EXPECT_EQ(carried.in_flight.failure, qb::http::client_errc::connection_closed) << carried.in_flight.text();
            EXPECT_EQ(told, 1);
            EXPECT_TRUE(ok);
            EXPECT_TRUE(client.is_connected());
        }
        server->held.clear();
        client.disconnect();
        server->close();
        static_cast<void>(pump([] { return false; }, 50ms));
    }
}

// Two replacements before the client's turn: one end -- the request in flight told once, the connect asked during the
// window told once.
TEST_F(Http3Generation, TwoReplacementsBeforeTheTurnAreOneEnd) {
    const auto port   = qb::http::test::ephemeral_udp_port();
    auto       server = http3_generation_test::server_on(port);
    ASSERT_TRUE(server);
    http3_generation_test::Carried carried;
    http3_generation_test::carry(carried, *server, port, false, 5000ms);
    auto &client = *carried.client;
    int   told   = 0;
    client.set_backend(qb::io::quic::make_native_backend());
    ASSERT_TRUE(client.connect([&told](bool, std::string const &) { ++told; }));
    client.set_backend(qb::io::quic::make_native_backend());
    ASSERT_TRUE(pump([&] { return carried.in_flight.count > 0 && told > 0; }));
    static_cast<void>(pump([] { return false; }, 300ms));
    EXPECT_EQ(carried.in_flight.count, 1);
    EXPECT_EQ(carried.in_flight.failure, qb::http::client_errc::connection_closed) << carried.in_flight.text();
    EXPECT_EQ(told, 1);
    server->held.clear();
    client.disconnect();
    server->close();
}

// The client destroyed before its turn: its destructor tells what it carried, once, inside its destruction; the end
// owed finds no client.
TEST_F(Http3Generation, AClientDestroyedBeforeItsTurnTellsItsRequestsOnceInItsDestruction) {
    const auto port   = qb::http::test::ephemeral_udp_port();
    auto       server = http3_generation_test::server_on(port);
    ASSERT_TRUE(server);
    http3_generation_test::Carried carried;
    http3_generation_test::carry(carried, *server, port, true, 5000ms);
    carried.client->set_backend(qb::io::quic::make_native_backend());
    carried.client.reset();
    const int told_in_destruction = carried.in_flight.count + carried.waiting.count;
    static_cast<void>(pump([] { return false; }, 300ms));
    std::cout << "[generation] destroyed before its turn: told in its destruction " << told_in_destruction << "; in flight "
              << carried.in_flight.text() << "; queued " << carried.waiting.text() << std::endl;
    EXPECT_EQ(told_in_destruction, 2);
    EXPECT_EQ(carried.in_flight.count, 1);
    EXPECT_EQ(carried.waiting.count, 1);
    server->held.clear();
    server->close();
}

// The client's own restart -- connect() on its closed endpoint, after the server closed its connection -- starts a
// backend again: that ends nothing and tells nothing; the request that asked for the connect is served, once.
TEST_F(Http3Generation, TheClientsOwnRestartEndsNothing) {
    const auto port   = qb::http::test::ephemeral_udp_port();
    auto       server = http3_generation_test::server_on(port);
    ASSERT_TRUE(server);
    auto    client = http3_generation_test::client_of(port);
    Outcome first, second;
    http3_generation_test::push(*client, port, "/ok", first);
    ASSERT_TRUE(pump([&] { return first.count > 0; })) << first.text();
    server->close(); // the server closes the client's connection
    ASSERT_TRUE(pump([&] { return !client->is_connected(); })) << "the client never read the close";
    ASSERT_TRUE(http3_generation_test::listen(*server, port));
    http3_generation_test::push(*client, port, "/ok", second); // connect() on the closed endpoint: its own restart
    ASSERT_TRUE(pump([&] { return second.count > 0; })) << second.text();
    static_cast<void>(pump([] { return false; }, 300ms));
    EXPECT_EQ(first.status, 200) << first.text();
    EXPECT_EQ(second.status, 200) << second.text();
    EXPECT_EQ(second.count, 1);
    EXPECT_TRUE(client->is_connected());
    EXPECT_EQ(ClientTestPeer::attempts(*client), 2u);
    client->disconnect();
    server->close();
}

// ------------------------------------------------------------------------------------------------- what a step reads
// Three steps of the server, each run once a connection or once a firing, read their own entries: a connection's close,
// the sessions of that connection; the question whether a connection is already closing, one mark; a firing of the
// shutdown notice's timer, the connections due at it and the next instant. The server counts what each reads; the cases
// make the state they read through the door -- engines bound to no transport, requests routed with no stream, notices
// with no GOAWAY -- and call the steps as the transport's events and the timer call them. No clock is read.
namespace http3_generation_test {

/// A server with no listener whose route `/hold` keeps its context: a session that lives, as a request in flight makes.
inline std::unique_ptr<GenServer>
holding_server() {
    auto  server = std::make_unique<GenServer>();
    auto *self   = server.get();
    server->router().get("/hold", [self](std::shared_ptr<GenCtx> ctx) { self->held.push_back(std::move(ctx)); });
    server->router().compile();
    return server;
}

/// A request read whole on @p stream of connection @p id: its session made, its context held.
inline void
hold_request(GenServer &server, std::uint64_t const id, std::uint64_t const stream) {
    server.on_http3_request(id, stream, qb::http::Request{qb::io::uri("/hold")});
}

} // namespace http3_generation_test

// A connection's close reads its own sessions: four, whatever the other connections hold (12, then 96 sessions). Its
// requests read cancelled, the others' do not, and their sessions stay; its entry leaves the map -- kept, one per
// connection ever closed would stay until the generation's end.
TEST_F(Http3Generation, AConnectionsCloseReadsItsOwnSessionsWhateverTheOtherConnectionsHold) {
    for (std::size_t const others : {std::size_t{12}, std::size_t{96}}) {
        auto server = http3_generation_test::holding_server();
        for (std::uint64_t stream = 0; stream < 16; stream += 4)
            http3_generation_test::hold_request(*server, 1, stream);
        for (std::size_t i = 0; i < others; ++i)
            http3_generation_test::hold_request(*server, 2 + i / 4, 4 * (i % 4));
        ASSERT_EQ(server->held.size(), 4 + others) << "a request was not held";
        ASSERT_EQ(ServerTestPeer::sessions(*server), 4 + others);
        const auto before = ServerTestPeer::sessions_read_at_close(*server);
        ServerTestPeer::close(*server, 1);
        const auto read = ServerTestPeer::sessions_read_at_close(*server) - before;
        std::cout << "[steps] a connection's close with " << others << " sessions on the others read " << read << " session(s)" << std::endl;
        EXPECT_EQ(read, 4u) << "with " << others << " sessions on the other connections";
        EXPECT_EQ(ServerTestPeer::sessions_of(*server, 1), 0u);
        EXPECT_FALSE(ServerTestPeer::sessions_entry(*server, 1)) << "the closed connection's entry stayed in the sessions map";
        EXPECT_EQ(ServerTestPeer::sessions(*server), others) << "the other connections' sessions are theirs";
        for (std::size_t i = 0; i < server->held.size(); ++i)
            EXPECT_EQ(server->held[i]->is_cancelled(), i < 4) << "request " << i << " (the first four on the closed connection)";
        server->held.clear();
    }
}

// Connections that close in one dispatch ask, each, whether it is already closing: one mark read a question, its
// engine's, 8 then 64 connections -- the closed ones were a list read from its start, its whole length when the answer
// was no. A close told twice lists its connection once; the reap then destroys every engine.
TEST_F(Http3Generation, ConnectionsClosingInOneDispatchReadOneEntryEachToKnowTheyAreClosing) {
    for (std::uint64_t const count : {std::uint64_t{8}, std::uint64_t{64}}) {
        auto server = http3_generation_test::holding_server();
        for (std::uint64_t id = 1; id <= count; ++id)
            ServerTestPeer::add_engine(*server, id);
        ASSERT_EQ(ServerTestPeer::engines(*server), count);
        const auto before = ServerTestPeer::closing_entries_read(*server);
        for (std::uint64_t id = 1; id <= count; ++id)
            ServerTestPeer::close(*server, id);
        const auto read = ServerTestPeer::closing_entries_read(*server) - before;
        std::cout << "[steps] " << count << " closes in one dispatch read " << read << " entr(ies) to know they were closing" << std::endl;
        EXPECT_EQ(read, count);
        ServerTestPeer::close(*server, 1); // told twice: still closing, listed once
        EXPECT_EQ(ServerTestPeer::listed_for_reap(*server), count) << "a connection told closed twice was listed twice";
        ServerTestPeer::reap(*server);
        EXPECT_EQ(ServerTestPeer::engines(*server), 0u);
    }
}

// A firing of the notice's timer reads the connections due at it and the next instant: the same count with one
// connection due among 8 and among 64 waiting. The due one is taken out, the others wait, the timer is armed for them.
TEST_F(Http3Generation, ANoticeFiringReadsTheConnectionsDueAtItWhateverTheOthersWaiting) {
    std::vector<std::uint64_t> reads;
    for (std::uint64_t const waiting : {std::uint64_t{8}, std::uint64_t{64}}) {
        auto       server = http3_generation_test::holding_server();
        const auto now    = qb::mono_now();
        ServerTestPeer::notice(*server, 1, now - 1ms); // due
        for (std::uint64_t id = 2; id <= waiting; ++id)
            ServerTestPeer::notice(*server, id, now + 1h);
        const auto before = ServerTestPeer::notice_entries_read(*server);
        ServerTestPeer::fire_notices(*server);
        reads.push_back(ServerTestPeer::notice_entries_read(*server) - before);
        std::cout << "[steps] a firing with one connection due among " << waiting << " read " << reads.back() << " entr(ies)" << std::endl;
        EXPECT_EQ(ServerTestPeer::noticed(*server), waiting - 1) << "the due connection was not taken";
        EXPECT_TRUE(ServerTestPeer::notice_timer_armed(*server)) << "the timer was not armed for the connections still waiting";
    }
    EXPECT_EQ(reads.front(), reads.back()) << "a firing read more with more connections waiting";
    EXPECT_LE(reads.front(), 3u);
}

// A connection's close takes it out of the notice: the firing that follows reads, and takes, the two connections still
// due, and nothing of the closed one; the timer then stops -- no connection waits.
TEST_F(Http3Generation, AConnectionsCloseTakesItOutOfTheNotice) {
    auto       server = http3_generation_test::holding_server();
    const auto now    = qb::mono_now();
    for (std::uint64_t id = 1; id <= 3; ++id)
        ServerTestPeer::notice(*server, id, now - 1ms);
    ServerTestPeer::close(*server, 2);
    EXPECT_EQ(ServerTestPeer::noticed(*server), 2u) << "the closed connection still waits for its final GOAWAY";
    const auto before = ServerTestPeer::notice_entries_read(*server);
    ServerTestPeer::fire_notices(*server);
    EXPECT_EQ(ServerTestPeer::notice_entries_read(*server) - before, 2u) << "the firing read the closed connection's entry";
    EXPECT_EQ(ServerTestPeer::noticed(*server), 0u);
    EXPECT_FALSE(ServerTestPeer::notice_timer_armed(*server)) << "the timer is armed while no connection waits";
}

// The reap destroys the engine it listed, by its mark: connection 1 closes -- listed, its engine marked --, the
// generation ends -- that engine leaves the map for the ended engines --, and a new generation's engine takes id 1
// before the reap. The new engine never closed: it outlives the reap, under its id; the ended one is destroyed.
TEST_F(Http3Generation, TheReapDestroysTheEngineItListedNotANewGenerationsUnderItsId) {
    auto server = http3_generation_test::holding_server();
    ServerTestPeer::add_engine(*server, 1);
    void const *const listed = ServerTestPeer::engine_of(*server, 1);
    ServerTestPeer::close(*server, 1);
    ASSERT_EQ(ServerTestPeer::listed_for_reap(*server), 1u) << "the case proves nothing: the close was not listed";
    ServerTestPeer::end_generation(*server);
    ASSERT_EQ(ServerTestPeer::ended(*server), 1u) << "the case proves nothing: the generation's end did not take the engine";
    ServerTestPeer::add_engine(*server, 1);
    void const *const fresh = ServerTestPeer::engine_of(*server, 1);
    ASSERT_NE(fresh, nullptr);
    ASSERT_NE(fresh, listed) << "the case proves nothing: the new engine is the listed one";
    ServerTestPeer::reap(*server);
    std::cout << "[reap] a new generation's engine under the listed id: engines " << ServerTestPeer::engines(*server)
              << " after the reap, ended " << ServerTestPeer::ended(*server) << std::endl;
    EXPECT_EQ(ServerTestPeer::engines(*server), 1u) << "the reap destroyed the new generation's engine under the listed id";
    EXPECT_EQ(ServerTestPeer::engine_of(*server, 1), fresh);
    EXPECT_EQ(ServerTestPeer::ended(*server), 0u) << "the ended engine outlived the reap";
}
