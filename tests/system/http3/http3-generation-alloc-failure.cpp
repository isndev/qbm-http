/**
 * @file qbm/http/tests/system/http3/http3-generation-alloc-failure.cpp
 * @brief An HTTP/3 server whose generation's end cannot allocate -- under a replaced backend, under the listener's own
 *        close told alone -- does none of it: the generation stays whole, and the end is owed to the next entry
 *        (Huly QB-1284).
 *
 * `end_generation()` ends every connection of a generation: their sessions cancelled, the graceful shutdown's records
 * cleared, their engines out of the server's map. Its allocations -- the cancellation's reason and the room for the
 * ended engines -- came after the first effects: one that failed left the generation half ended, the sessions
 * cancelled and the engines still in the map, a new connection reusing an id to meet a former engine, and nothing
 * left to end it. They now come first: one that fails leaves the generation whole and the end owed, paid by the next
 * end -- the start a listen() makes after a close -- or by a connection's lookup, should one come without a start.
 *
 * This binary replaces the global allocation functions -- every form, qb's qb_test_global_allocation.h -- with ones
 * that fail the n-th allocation of the thread that arms it,
 * once; a server derived for the cases arms it around the generation's end alone -- its dispatch(backend_replaced), and
 * its dispatch of connection 0's close told alone (the peers' closes dropped, the loop's kill planted on the endpoint's
 * watcher as qb-io's own tests plant it). For the first allocation and for the second, under each caller: the
 * generation stays whole -- its engine, its session, the request it holds not cancelled --, then listen() again, whose
 * start ends it -- the request cancelled, no engine left --, and a new client reusing the id is served by a fresh
 * engine. And a backend handed over that tells a connection with no start in between, reusing the former peer's id,
 * the end having failed under its hand-over: the connection's lookup pays the end, and the connection meets a fresh
 * engine.
 *
 * And a connection refused at its start -- its ALPN is not HTTP/3's, or there is no memory for its engine -- with no
 * memory even to record it refused: it is closed, and what the batch still holds of it, and of any connection first met
 * in that batch, makes no engine; nothing of it is told to the application, its close neither. The next batch's
 * connection is served.
 *
 * Platforms: compiled wherever the module builds HTTP/3 (`QBM_HTTP_HAS_HTTP3`: Linux, macOS, Windows), registered
 * `REQUIRES quic ssl live`, and, as the module's other allocation-failure binaries, off clang's sanitizer runtimes that
 * define every new/delete form strong. MSVC's debug STL allocates a container proxy in operations the standard makes
 * noexcept: a failure injected there terminates in the library, so the cases skip there; MSVC's release builds run
 * them.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <functional>
#include <iostream>
#include <limits>
#include <memory>
#include <new>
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
#include "qb_test_global_allocation.h" // qb's tests/shared: the twenty global allocation forms, replaced
#include "qb_test_private_member.h"

using namespace std::chrono_literals;

namespace http3_generation_alloc_failure_test {

/// 0: every allocation of this thread succeeds. k > 0: its k-th allocation from now throws std::bad_alloc, once.
thread_local std::size_t t_fail_in = 0;
/// The allocations that fail right after it, one after the other (http3-answer-alloc-failure.cpp).
thread_local std::size_t t_fail_more = 0;
/// The armed allocation was reached, and failed.
thread_local bool t_fired = false;

inline void
arm(std::size_t const nth) noexcept {
    t_fired   = false;
    t_fail_in = nth;
}

/// Disarms, and tells whether the armed allocation failed.
inline bool
disarm() noexcept {
    t_fail_in = 0;
    return t_fired;
}

/// Whether the allocation this thread is about to make is made: false for the armed one.
inline bool
admits() noexcept {
    if (t_fail_in != 0 && --t_fail_in == 0) {
        t_fired = true;
        if (t_fail_more != 0) {
            --t_fail_more;
            t_fail_in = 1;
        }
        return false;
    }
    return true;
}

} // namespace http3_generation_alloc_failure_test

namespace http3_generation_alloc_failure_test {
/// The tag of qb's door to a private member (qb_test_private_member.h): the endpoint's watcher, to plant the loop's kill
/// as `fd_kill()` makes it. The door is instantiated once, below, at global scope.
struct endpoint_io_event {
    using type = qb::io::async::event::io *qb::io::async::quic::endpoint::*;
};
} // namespace http3_generation_alloc_failure_test
template struct qb::io::test::private_member_door<http3_generation_alloc_failure_test::endpoint_io_event,
                                                  &qb::io::async::quic::endpoint::_io_event>;

namespace qb::http3 {
/// The HTTP/3 server's per-connection state, read by the cases below.
struct ServerTestPeer {
    /// The engine the server holds for @p id, or nullptr.
    template <typename Derived, typename Session>
    static void const *
    engine_of(internal::server<Derived, Session> const &server, std::uint64_t const id) {
        auto it = server._connections.find(id);
        return it == server._connections.end() ? nullptr : it->second.get();
    }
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
};
} // namespace qb::http3

namespace http3_generation_alloc_failure_test {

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
class Fresh : public qb::io::quic::backend {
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

/// A backend that, once `armed`, tells the server one `connected` of its own at its next drain -- a connection told
/// with no start in between, as a backend handed over already started tells one.
class Teller final : public Fresh {
public:
    bool          armed = false;
    std::uint64_t id    = 0;
    std::vector<qb::io::quic::backend_event>
    drain_events() override {
        auto events = Fresh::drain_events();
        if (std::exchange(armed, false)) {
            qb::io::quic::backend_event told;
            told.type          = qb::io::quic::backend_event::kind::connected;
            told.connection_id = id;
            told.text          = "h3";
            events.push_back(std::move(told));
        }
        return events;
    }
};

/// A backend that tells the server the batch a case scripts, and answers nothing of the network: the streams it opens and
/// the closes it is asked are written down, each connection's close told once, in the pass after.
class Scripted final : public Fresh {
    std::vector<std::uint64_t> _to_tell; ///< the connections whose close is to be told

public:
    std::vector<qb::io::quic::backend_event>             batch;
    std::vector<std::pair<std::uint64_t, std::uint64_t>> closes; ///< the connection and the code of each close asked
    int                                                  opened = 0;

    Scripted() {
        _to_tell.reserve(16); // a close is asked with no memory left
        closes.reserve(16);
    }
    void
    tell_connected(std::uint64_t const id, char const *const alpn) {
        auto &told         = batch.emplace_back();
        told.type          = qb::io::quic::backend_event::kind::connected;
        told.connection_id = id;
        told.text          = alpn;
    }
    /// The client's control stream: its type, then an empty SETTINGS.
    void
    tell_control_stream(std::uint64_t const id) {
        auto &told         = batch.emplace_back();
        told.type          = qb::io::quic::backend_event::kind::stream_data;
        told.connection_id = id;
        told.stream_id     = 2;
        told.payload       = {std::byte{0x00}, std::byte{0x04}, std::byte{0x00}};
    }
    std::vector<qb::io::quic::backend_event>
    drain_events() override {
        auto events = std::exchange(batch, {});
        for (auto const id : _to_tell) {
            auto &told         = events.emplace_back();
            told.type          = qb::io::quic::backend_event::kind::connection_closed;
            told.connection_id = id;
        }
        _to_tell.clear();
        return events;
    }
    void
    on_udp_datagram(qb::io::quic::packet_view) override {}
    std::vector<qb::io::quic::packet>
    drain_packets() override {
        return {};
    }
    std::uint64_t
    open_stream(std::uint64_t, qb::io::quic::stream_direction) override {
        return 3 + 4 * static_cast<std::uint64_t>(opened++);
    }
    void
    send_stream_data(std::uint64_t, std::uint64_t, std::span<const std::byte>, bool) override {}
    void
    extend_stream_credit(std::uint64_t, std::uint64_t, std::uint64_t) override {}
    void
    send_datagram(std::uint64_t, std::span<const std::byte>) override {}
    void
    close_connection(std::uint64_t const id, std::uint64_t const code, std::string_view) override {
        if (std::none_of(closes.begin(), closes.end(), [id](auto const &asked) { return asked.first == id; }))
            _to_tell.push_back(id);
        closes.emplace_back(id, code);
    }
    std::optional<std::uint64_t>
    do_local_streams_left(std::uint64_t, qb::io::quic::stream_direction, qb::io::quic::backend_hook) const noexcept override {
        return 100;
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
    /// When non-zero: the n-th allocation of the next generation's end fails -- under dispatch(backend_replaced) or under the
    /// listener's own close --, once; `reached` says it did.
    std::size_t fail_at = 0;
    bool        reached = false;
    /// The connection whose `connected` the server reads with no memory at all.
    std::uint64_t starved = 0;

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
    dispatch(qb::io::async::quic::event::connected const &ev) override {
        struct no_memory {
            bool &reached;
            bool  on;
            ~no_memory() {
                if (on)
                    reached = disarm();
                t_fail_more = 0;
            }
        } const refused{reached, starved != 0 && ev.connection_id == starved};
        if (refused.on) {
            t_fail_more = std::numeric_limits<std::size_t>::max();
            arm(1);
        }
        Base::dispatch(ev);
    }
    void
    dispatch(qb::io::async::quic::event::connection_closed const &ev) override {
        if (drops_peer_closes && ev.connection_id != 0) {
            ++dropped;
            return;
        }
        const bool armed = ev.connection_id == 0 && std::exchange(fail_at, 0) != 0;
        if (armed)
            arm(armed_nth);
        Base::dispatch(ev);
        if (armed)
            reached = disarm();
    }
    void
    dispatch(qb::io::async::quic::backend_replaced const &event) noexcept override {
        const bool armed = std::exchange(fail_at, 0) != 0;
        if (armed)
            arm(armed_nth);
        Base::dispatch(event);
        if (armed)
            reached = disarm();
    }

public:
    std::size_t armed_nth = 0; ///< fail_at's value, kept for the arm
    void
    fail_next_end_at(std::size_t const nth) noexcept {
        fail_at   = nth;
        armed_nth = nth;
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
    std::cout << "[generation alloc] a new client: " << first.text() << " / " << second.text() << "; the server heard " << server.hooks()
              << std::endl;
    ASSERT_FALSE(server.connected_ids.empty()) << "the server never heard the new connection";
    EXPECT_EQ(server.connected_ids.front(), former_id) << "the case proves nothing: the new connection does not reuse the id";
    EXPECT_EQ(first.status, 200) << first.text();
    EXPECT_EQ(second.status, 200) << second.text();
    EXPECT_EQ(server.hooks(), "[connected " + std::to_string(former_id) + "]") << "the new connection was closed, or another came";
    client->disconnect();
    static_cast<void>(pump([] { return false; }, 50ms));
}

} // namespace http3_generation_alloc_failure_test

// Every allocation of the whole program, whichever of the twenty forms makes it -- the aligned ones included -- is shown
// to admits() first (qb_test_global_allocation.h, in qb's tests/shared).
bool
qb::test::global_allocation::admit(std::size_t) noexcept {
    return http3_generation_alloc_failure_test::admits();
}

using http3_generation_alloc_failure_test::Outcome;
using http3_generation_alloc_failure_test::pump;
using qb::http3::ServerTestPeer;

class Http3GenerationAllocFailure : public ::testing::Test {
protected:
    void
    SetUp() override {
#if defined(_ITERATOR_DEBUG_LEVEL) && _ITERATOR_DEBUG_LEVEL > 0
        GTEST_SKIP() << "MSVC's debug STL allocates a container proxy in noexcept moves: an injected failure there terminates in the library";
#endif
        ASSERT_TRUE(qb::http::test::certs_available());
        qb::io::async::init();
    }
};

namespace http3_generation_alloc_failure_test {
/// The end asks for memory once, before its first effect. That one refused, the generation is held whole -- through close()
/// too, for a server still `live`: its backend never started, nothing is told --, and listen() pays the end. A later one is
/// the answer of a request the end cancelled, which has nowhere to go: refused, the end is done whole all the same. Either
/// way a new client reusing the id is served by a fresh engine.
inline void
whole_then_paid(GenServer &server, std::uint16_t const port, std::uint64_t const former, char const *const caller, std::size_t const nth,
                bool const live) {
    std::cout << "[generation alloc] " << caller << ", allocation " << nth << " failed: reached " << server.reached << "; engines "
              << ServerTestPeer::engines(server) << ", sessions " << ServerTestPeer::sessions(server) << ", held cancelled "
              << server.held.front()->is_cancelled() << std::endl;
    ASSERT_TRUE(server.reached) << "the case proves nothing: the end made no such allocation";
    const bool owed = nth == 1;
    EXPECT_EQ(ServerTestPeer::engines(server), owed ? 1u : 0u) << "the end was left half done: the engine";
    EXPECT_EQ(ServerTestPeer::sessions(server), owed ? 1u : 0u) << "the end was left half done: the session";
    EXPECT_EQ(server.held.front()->is_cancelled(), !owed) << "the end was left half done: the request";
    if (live) {
        server.close(); // a live server restarts through its close -- which tells nothing: no start returned on its backend
        EXPECT_EQ(server.held.front()->is_cancelled(), !owed) << "the generation did not stay as it was until the next entry";
    }
    ASSERT_TRUE(listen(server, port));
    EXPECT_TRUE(server.held.front()->is_cancelled()) << "the start of the next generation did not pay the owed end";
    EXPECT_EQ(ServerTestPeer::engines(server), 0u) << "the former engine is still found by its id";
    a_new_client_is_served(server, port, former);
}
} // namespace http3_generation_alloc_failure_test

// A backend replaced on a live server, the first or the second allocation from its end's start failing.
TEST_F(Http3GenerationAllocFailure, AReplacedBackendsEndThatCannotAllocateLeavesTheGenerationWholeAndOwed) {
    for (std::size_t nth : {1u, 2u}) {
        SCOPED_TRACE("allocation " + std::to_string(nth));
        const auto port = qb::http::test::ephemeral_udp_port();
        auto server     = http3_generation_alloc_failure_test::server_on(port, std::make_unique<http3_generation_alloc_failure_test::Fresh>());
        ASSERT_TRUE(server);
        Outcome held;
        auto    peer = http3_generation_alloc_failure_test::client_of(port);
        http3_generation_alloc_failure_test::push(*peer, port, "/hold", held);
        ASSERT_TRUE(pump([&] { return server->held.size() == 1; })) << "the request never reached its handler";
        const auto former = server->connected_ids.at(0);
        server->fail_next_end_at(nth);
        server->set_backend(std::make_unique<http3_generation_alloc_failure_test::Fresh>());
        http3_generation_alloc_failure_test::whole_then_paid(*server, port, former, "a replaced backend", nth, true);
        server->held.clear();
        peer->disconnect();
        server->close();
        static_cast<void>(pump([] { return false; }, 50ms));
    }
}

// Connection 0's close told alone, the first or the second allocation from the end's start failing.
TEST_F(Http3GenerationAllocFailure, TheListenersCloseToldAloneThatCannotAllocateLeavesTheGenerationWholeAndOwed) {
    for (std::size_t nth : {1u, 2u}) {
        SCOPED_TRACE("allocation " + std::to_string(nth));
        const auto port = qb::http::test::ephemeral_udp_port();
        auto server     = http3_generation_alloc_failure_test::server_on(port, std::make_unique<http3_generation_alloc_failure_test::Fresh>());
        ASSERT_TRUE(server);
        Outcome held;
        auto    peer = http3_generation_alloc_failure_test::client_of(port);
        http3_generation_alloc_failure_test::push(*peer, port, "/hold", held);
        ASSERT_TRUE(pump([&] { return server->held.size() == 1; })) << "the request never reached its handler";
        const auto former         = server->connected_ids.at(0);
        server->drops_peer_closes = true;
        server->fail_next_end_at(nth);
        ASSERT_TRUE(http3_generation_alloc_failure_test::plant_the_loops_kill(*server));
        static_cast<void>(pump([] { return false; }, 100ms));
        server->drops_peer_closes = false;
        ASSERT_GT(server->dropped, 0) << "the case proves nothing: the peer's close was told";
        http3_generation_alloc_failure_test::whole_then_paid(*server, port, former, "the listener's close alone", nth, false);
        server->held.clear();
        peer->disconnect();
        server->close();
        static_cast<void>(pump([] { return false; }, 50ms));
    }
}

// A backend replaced on a live server while the end cannot allocate, and that backend then tells a connection with no
// start in between -- what one handed over already started does --, reusing the former peer's id: the owed end is paid
// at the connection's lookup, and the connection meets a fresh engine, the former request cancelled. Not paid, it met
// the former peer's engine.
TEST_F(Http3GenerationAllocFailure, AConnectionToldWithoutAStartAfterAFailedEndMeetsAFreshEngine) {
    const auto port   = qb::http::test::ephemeral_udp_port();
    auto       server = http3_generation_alloc_failure_test::server_on(port, std::make_unique<http3_generation_alloc_failure_test::Fresh>());
    ASSERT_TRUE(server);
    Outcome held, nudge;
    auto    peer = http3_generation_alloc_failure_test::client_of(port);
    http3_generation_alloc_failure_test::push(*peer, port, "/hold", held);
    ASSERT_TRUE(pump([&] { return server->held.size() == 1; })) << "the request never reached its handler";
    const auto  former = server->connected_ids.at(0);
    void const *engine = ServerTestPeer::engine_of(*server, former);
    ASSERT_NE(engine, nullptr);
    auto  teller = std::make_unique<http3_generation_alloc_failure_test::Teller>();
    auto *raw    = teller.get();
    raw->id      = former;
    server->fail_next_end_at(1);
    server->set_backend(std::move(teller));
    ASSERT_TRUE(server->reached) << "the case proves nothing: the end made no such allocation";
    ASSERT_FALSE(server->held.front()->is_cancelled()) << "the end was done: nothing owed";
    raw->armed = true;
    http3_generation_alloc_failure_test::push(*peer, port, "/ok", nudge); // a datagram for the server's socket: a drain
    const bool told = pump([&] { return !raw->armed; }, 3s);
    static_cast<void>(pump([] { return false; }, 100ms));
    std::cout << "[generation alloc] a connection told without a start: told " << told << "; former request cancelled "
              << server->held.front()->is_cancelled() << "; engine for id " << former << " fresh "
              << (ServerTestPeer::engine_of(*server, former) != engine) << std::endl;
    ASSERT_TRUE(told) << "the case proves nothing: the backend told no connection";
    EXPECT_TRUE(server->held.front()->is_cancelled()) << "the connection's lookup did not pay the owed end";
    EXPECT_NE(ServerTestPeer::engine_of(*server, former), engine) << "the connection met the former peer's engine";
    server->held.clear();
    peer->disconnect();
    server->close();
    static_cast<void>(pump([] { return false; }, 50ms));
}

// A connection refused at its start with no memory at all, not even to record the refusal. Over a server that let the
// refusal's own allocation out, the connection was not closed, and its next event made it an engine.
TEST_F(Http3GenerationAllocFailure, AConnectionRefusedWithoutTheMemoryToRecordItIsClosedAndMakesNoEngine) {
    for (char const *const alpn : {"hq-interop", "h3"}) {
        for (bool const more_of_it : {true, false}) {
            SCOPED_TRACE(std::string(alpn) + (more_of_it ? ", its control stream in the batch" : ", nothing more of it in the batch"));
            auto  backend = std::make_unique<http3_generation_alloc_failure_test::Scripted>();
            auto *probe   = backend.get();
            auto  server  = http3_generation_alloc_failure_test::server_on(qb::http::test::ephemeral_udp_port(), std::move(backend));
            ASSERT_TRUE(server);
            constexpr std::uint64_t refused = 7, beside = 8, next = 9;
            probe->tell_connected(refused, alpn);
            if (more_of_it) {
                probe->tell_control_stream(refused);
                probe->tell_connected(beside, "h3");
                probe->tell_control_stream(beside);
            }
            server->starved = refused;
            try {
                server->send_datagram(refused, std::string_view{"a call of the endpoint: its drain"});
            } catch (std::bad_alloc const &) { // what the refused allocation let out, from the outermost call
            }
            ASSERT_TRUE(server->reached) << "the case proves nothing: no allocation was refused";
            std::cout << "[refused, unrecorded] " << alpn << ": streams opened " << probe->opened << ", closes asked " << probe->closes.size()
                      << ", engines " << ServerTestPeer::engines(*server) << ", the application heard " << server->hooks() << std::endl;
            EXPECT_EQ(probe->opened, 0) << "an engine was made and bound";
            EXPECT_EQ(ServerTestPeer::engines(*server), 0u);
            EXPECT_EQ(server->hooks(), "") << "the application heard of a connection that never was";
            ASSERT_FALSE(probe->closes.empty()) << "the refused connection was not closed";
            EXPECT_EQ(probe->closes.front(), std::make_pair(refused, std::uint64_t{alpn == std::string_view{"h3"} ? 0x0102u : 0x0101u}));
            for (auto const id : {refused, beside}) {
                const bool closed =
                    std::any_of(probe->closes.begin(), probe->closes.end(), [id](auto const &asked) { return asked.first == id; });
                EXPECT_EQ(closed, id == refused || more_of_it) << "connection " << id;
            }
            const auto asked = probe->closes.size();
            probe->tell_connected(next, "h3");
            probe->tell_control_stream(next);
            server->send_datagram(next, std::string_view{"another"});
            EXPECT_EQ(server->hooks(), "[connected 9]") << "the next batch's connection is served";
            EXPECT_EQ(ServerTestPeer::engines(*server), 1u);
            EXPECT_EQ(probe->opened, 3);
            EXPECT_EQ(probe->closes.size(), asked);
            server->close();
        }
    }
}
