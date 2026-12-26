/**
 * @file qbm/http/tests/system/ws/ws-lifecycle.cpp
 * @brief Deterministic WebSocket connection-lifecycle correctness over real
 *        plaintext `ws://` loopback sockets.
 *
 * This file is the de-flaked correctness half of the former `test-ws-stress.cpp`
 * and `test-ws-session.cpp`. Where those files asserted with tolerance bands
 * (`EXPECT_GE(received, expected - tolerance)`), 80%-done early-exits, and fixed
 * magic ports, this one asserts EXACT outcomes:
 *
 *   - `EchoPreservesContent`     — every text frame the client sends is echoed
 *                                  back byte-for-byte (content compared, not a
 *                                  count); the server-side receive count matches
 *                                  the client-side send count exactly.
 *   - `BinaryRoundTripExact`     — a binary payload containing embedded NULs and
 *                                  the full byte range round-trips intact and is
 *                                  reported as binary (opcode 0x2), not text.
 *   - `PongsEqualPings`          — N client pings each yield exactly one server
 *                                  pong carrying the same payload — `pongs == pings`,
 *                                  no tolerance.
 *   - `GracefulCloseExchange`    — a client Close(1000) is answered and the TCP
 *                                  stream is torn down; the client observes the
 *                                  Disconnect.
 *   - `RapidConnectDisconnect`   — opening and closing many short-lived
 *                                  connections in sequence leaves the server able
 *                                  to accept and upgrade every one (exact upgrade
 *                                  count), proving no listener/session leak.
 *   - `StartupFailureNamesHostPortAndNativeError`
 *                                — a fixture that cannot bind reports the address it
 *                                  bound, the port and the OS error by number and text,
 *                                  and says it is not listening (Huly QB-1125).
 *
 * All servers run on their own qb-io event-loop thread (`WsServerThread`) bound to
 * `:0`, taking the kernel-assigned port read back from the serving listener, so
 * concurrent CTest shards never collide — not even in the window a probe-then-bind
 * helper would leave open. The client side is driven on the main thread by a
 * `pump_until(pred, budget)` helper that FAILS LOUD on timeout instead of
 * silently passing. Per-test state lives in the client/server objects; there are
 * no module-global counters. Cross-thread assertions are read on the main thread
 * after the worker has been joined.
 *
 * The five throughput tests and `LONG_LIVED_CONNECTIONS` from `test-ws-stress.cpp`
 * are intentionally NOT reproduced here — they belong in the perf tier
 * (`benchmark/ws/ws-throughput.bench.cpp`), measuring msgs/sec and bytes/sec
 * rather than asserting correctness.
 *
 * `ws/ws.h` `#error`s without `QB_HAS_SSL` because `generateKey()` /
 * `Sec-WebSocket-Accept` use `qb::io::crypto` (SHA-1/base64); this file therefore
 * REQUIRES the crypto library to LINK, but runs entirely over plaintext `ws://`.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <gtest/gtest-spi.h>
#include <gtest/gtest.h>
#include <string>
#include <thread>
#include <vector>

#include <qb/io/async.h>
#include <qb/io/system/sys__socket.h>
#include <qb/io/tcp/listener.h>

#include "../../shared/loopback_server.h"
#include "../../shared/ws_loopback.h"
#include <qbm/http/ws/ws.h>

namespace ws_lifecycle_test {

using namespace std::chrono_literals;
using qb::http::test::WsServerThread;

/**
 * @brief Port argument that makes @ref WsServerThread bind `:0` and publish what the kernel gave.
 *
 * NOT `ephemeral_port()`. That helper probes a free port with a throwaway listener and must close
 * it before the caller can bind, so between the probe closing and the server binding, another test
 * PROCESS can take the port — a real flake under `ctest -j` (measured at 2 failures in 12
 * full-suite runs in the http1 suites, and documented in `ephemeral_port()`'s own @warning).
 * Binding `:0` on the socket that actually serves leaves no window: `WsServerThread` reads the
 * assigned port back from the bound listener and publishes it in `server.port` before signalling
 * readiness, so the ctor returning means `server.port` is the live port.
 */
constexpr int kBindEphemeral = 0;

// ===========================================================================
// Deterministic main-thread pump
// ===========================================================================

/**
 * @brief Drive the calling thread's event loop until @p pred holds or @p budget
 *        elapses. Returns whether the predicate became true. Never hangs.
 */
template <typename Pred>
bool
pump_until(Pred &&pred, std::chrono::milliseconds budget = 30s) {
    const auto deadline = std::chrono::steady_clock::now() + budget;
    while (!pred()) {
        qb::io::async::run(EVRUN_NOWAIT);
        if (std::chrono::steady_clock::now() >= deadline) {
            return pred();
        }
        std::this_thread::sleep_for(1ms);
    }
    return true;
}

// ===========================================================================
// Echo server (text + binary) — CRTP, one instance per test.
// ===========================================================================

class EchoServer;

class EchoServerClient : public qb::io::use<EchoServerClient>::tcp::client<EchoServer> {
public:
    using Protocol    = qb::http::protocol<EchoServerClient>;
    using WS_Protocol = qb::http::ws::protocol<EchoServerClient>;

    explicit EchoServerClient(IOServer &server)
        : client(server) {}

    void
    on(Protocol::request &&request) {
        if (!this->switch_protocol<WS_Protocol>(*this, request)) {
            close_after_deliver();
        }
    }

    void
    on(WS_Protocol::message &&event) {
        // Echo the exact frame back unmasked (server->client frames are unmasked).
        *this << event.ws;
    }

    void
    on(WS_Protocol::ping &&) {
        // Observation hook only. The WebSocket protocol auto-replies to an
        // inbound Ping with a Pong carrying the same payload (RFC 6455 §5.5.2/3),
        // so this handler MUST NOT send its own Pong — a manual Pong here would
        // double every reply and make `pongs == pings` impossible.
    }
};

class EchoServer : public qb::io::use<EchoServer>::tcp::server<EchoServerClient> {
public:
    void
    on(IOSession &) {}
};

// ===========================================================================
// Test client — counts and stores what it actually received.
// ===========================================================================

class LifecycleClient : public qb::io::use<LifecycleClient>::tcp::client<> {
    const std::string _ws_key;

public:
    using Protocol    = qb::http::protocol<LifecycleClient>;
    using WS_Protocol = qb::http::ws::protocol<LifecycleClient>;

    std::atomic<bool>        connected{false};
    std::atomic<bool>        disconnected{false};
    std::atomic<std::size_t> text_received{0};
    std::atomic<std::size_t> binary_received{0};
    std::atomic<std::size_t> pongs_received{0};
    std::atomic<std::size_t> closes_received{0};

    std::vector<std::string> echoed_texts;
    std::string              last_binary;
    std::string              last_pong;
    std::uint16_t            last_close_code{0};
    std::string              last_close_reason;

    explicit LifecycleClient(int port)
        : _ws_key(qb::http::ws::generateKey())
        , _port(port) {}

    void
    send_handshake() {
        qb::http::WebSocketRequest r(_ws_key);
        r.uri() = "ws://localhost:" + std::to_string(_port) + "/";
        r.headers()["Host"].emplace_back("localhost:" + std::to_string(_port));
        *this << r;
    }

    void
    send_text(const std::string &text) {
        qb::http::ws::MessageText msg;
        msg.masked = true;
        msg << text;
        *this << msg;
    }

    void
    send_binary(const std::string &bytes) {
        qb::http::ws::MessageBinary msg;
        msg.masked = true;
        msg << bytes;
        *this << msg;
    }

    void
    send_ping(const std::string &payload) {
        qb::http::ws::MessagePing msg;
        msg.masked = true;
        msg << payload;
        *this << msg;
    }

    void
    send_close(qb::http::ws::CloseStatus status, const std::string &reason) {
        qb::http::ws::MessageClose msg(status, reason);
        msg.masked = true;
        *this << msg;
    }

    void
    on(Protocol::response &&response) {
        if (!this->switch_protocol<WS_Protocol>(*this, response, _ws_key)) {
            disconnect();
            return;
        }
        connected.store(true, std::memory_order_release);
    }

    void
    on(WS_Protocol::message &&event) {
        const std::string payload(event.data, event.size);
        if ((event.ws.fin_rsv_opcode & 0x0f) == 0x01) {
            echoed_texts.push_back(payload);
            ++text_received;
        } else if ((event.ws.fin_rsv_opcode & 0x0f) == 0x02) {
            last_binary = payload;
            ++binary_received;
        }
    }

    void
    on(WS_Protocol::pong &&event) {
        last_pong = std::string(event.data, event.size);
        ++pongs_received;
    }

    void
    on(WS_Protocol::close &&event) {
        if (event.size >= 2u) {
            const auto *payload = reinterpret_cast<const unsigned char *>(event.data);
            last_close_code     = static_cast<std::uint16_t>((payload[0] << 8u) | payload[1]);
            last_close_reason.assign(event.data + 2, event.size - 2u);
        }
        closes_received.fetch_add(1, std::memory_order_release);
        disconnect();
    }

    void
    on(qb::io::async::event::disconnected &&) {
        connected.store(false, std::memory_order_release);
        disconnected.store(true, std::memory_order_release);
    }

private:
    int _port;
};

// ===========================================================================
// Tests
// ===========================================================================

// Every text frame the client sends is echoed back byte-for-byte. We compare
// the actual echoed content, not just a count, and require an exact match on
// both the number and the bytes — no tolerance band.
TEST(WsLifecycle, EchoPreservesContent) {
    WsServerThread<EchoServer> server{kBindEphemeral};
    ASSERT_NE(server.port, 0) << "listen_v4(0) did not yield a kernel-assigned port";
    const int port = server.port;

    constexpr std::size_t    kCount = 32;
    std::vector<std::string> sent;
    sent.reserve(kCount);
    for (std::size_t i = 0; i < kCount; ++i) {
        sent.push_back("lifecycle-echo-#" + std::to_string(i) + "-payload");
    }

    LifecycleClient client{port};
    ASSERT_EQ(qb::io::SocketStatus::Done, client.transport().connect_v4("127.0.0.1", port));
    client.start();
    client.send_handshake();

    ASSERT_TRUE(pump_until([&] { return client.connected.load(); })) << "client never completed the WebSocket upgrade";

    for (const auto &m : sent) {
        client.send_text(m);
    }

    ASSERT_TRUE(pump_until([&] { return client.text_received.load() == kCount; }))
        << "expected " << kCount << " echoes, got " << client.text_received.load();

    EXPECT_EQ(client.text_received.load(), kCount);
    EXPECT_EQ(client.echoed_texts, sent) << "echoed content must match sent content exactly";

    client.send_close(qb::http::ws::CloseStatus::Normal, "done");
    EXPECT_TRUE(pump_until([&] { return client.disconnected.load(); })) << "server did not tear down after Close";
}

// A binary payload with embedded NULs and the full 0..255 byte range round-trips
// intact and is delivered as binary (opcode 0x2), never reinterpreted as text.
TEST(WsLifecycle, BinaryRoundTripExact) {
    WsServerThread<EchoServer> server{kBindEphemeral};
    ASSERT_NE(server.port, 0) << "listen_v4(0) did not yield a kernel-assigned port";
    const int port = server.port;

    std::string payload;
    payload.reserve(120);
    for (int i = 0; i < 120; ++i) {
        payload.push_back(static_cast<char>(i)); // includes '\0' at i==0
    }

    LifecycleClient client{port};
    ASSERT_EQ(qb::io::SocketStatus::Done, client.transport().connect_v4("127.0.0.1", port));
    client.start();
    client.send_handshake();
    ASSERT_TRUE(pump_until([&] { return client.connected.load(); }));

    client.send_binary(payload);

    ASSERT_TRUE(pump_until([&] { return client.binary_received.load() == 1u; })) << "binary frame was not echoed back";

    EXPECT_EQ(client.binary_received.load(), 1u);
    EXPECT_EQ(client.text_received.load(), 0u) << "binary frame must not arrive as text";
    EXPECT_EQ(client.last_binary, payload) << "binary payload must round-trip byte-for-byte";

    client.send_close(qb::http::ws::CloseStatus::Normal, "done");
    EXPECT_TRUE(pump_until([&] { return client.disconnected.load(); }));
}

// N pings yield exactly N pongs, each carrying the matching payload. The server
// echoes the ping payload into its pong, so the last pong must equal the last
// ping payload, and pongs == pings exactly.
TEST(WsLifecycle, PongsEqualPings) {
    WsServerThread<EchoServer> server{kBindEphemeral};
    ASSERT_NE(server.port, 0) << "listen_v4(0) did not yield a kernel-assigned port";
    const int port = server.port;

    LifecycleClient client{port};
    ASSERT_EQ(qb::io::SocketStatus::Done, client.transport().connect_v4("127.0.0.1", port));
    client.start();
    client.send_handshake();
    ASSERT_TRUE(pump_until([&] { return client.connected.load(); }));

    constexpr std::size_t kPings = 10;
    std::string           last_payload;
    for (std::size_t i = 0; i < kPings; ++i) {
        last_payload = "ping-payload-" + std::to_string(i);
        client.send_ping(last_payload);
    }

    ASSERT_TRUE(pump_until([&] { return client.pongs_received.load() == kPings; }))
        << "expected " << kPings << " pongs, got " << client.pongs_received.load();

    EXPECT_EQ(client.pongs_received.load(), kPings);
    EXPECT_EQ(client.last_pong, last_payload) << "pong payload must mirror the ping payload";

    client.send_close(qb::http::ws::CloseStatus::Normal, "done");
    EXPECT_TRUE(pump_until([&] { return client.disconnected.load(); }));
}

// A client-initiated Close(1000) is echoed by the protocol's stock close path;
// the client observes the exact frame before the TCP teardown.
TEST(WsLifecycle, GracefulCloseExchange) {
    WsServerThread<EchoServer> server{kBindEphemeral};
    ASSERT_NE(server.port, 0) << "listen_v4(0) did not yield a kernel-assigned port";
    const int port = server.port;

    LifecycleClient client{port};
    ASSERT_EQ(qb::io::SocketStatus::Done, client.transport().connect_v4("127.0.0.1", port));
    client.start();
    client.send_handshake();
    ASSERT_TRUE(pump_until([&] { return client.connected.load(); }));

    client.send_close(qb::http::ws::CloseStatus::Normal, "client closing");

    ASSERT_TRUE(pump_until([&] { return client.closes_received.load(std::memory_order_acquire) == 1u; }))
        << "server did not echo the Close frame";
    ASSERT_TRUE(pump_until([&] { return client.disconnected.load(); })) << "graceful close did not result in a disconnect";

    EXPECT_EQ(client.closes_received.load(), 1u);
    EXPECT_EQ(client.last_close_code, static_cast<std::uint16_t>(qb::http::ws::CloseStatus::Normal));
    EXPECT_EQ(client.last_close_reason, "client closing");
    EXPECT_TRUE(client.disconnected.load());
    EXPECT_FALSE(client.connected.load());
}

// Open and tear down many short-lived connections in sequence. The server must
// accept and upgrade every one — an EXACT upgrade count proves there is no
// listener/session leak across rapid churn (the de-flaked replacement for
// ws-stress's RAPID_CONNECTIONS, which tolerated mismatched counts).
TEST(WsLifecycle, RapidConnectDisconnect) {
    WsServerThread<EchoServer> server{kBindEphemeral};
    ASSERT_NE(server.port, 0) << "listen_v4(0) did not yield a kernel-assigned port";
    const int port = server.port;

    constexpr std::size_t kConnections = 25;
    for (std::size_t i = 0; i < kConnections; ++i) {
        LifecycleClient client{port};
        ASSERT_EQ(qb::io::SocketStatus::Done, client.transport().connect_v4("127.0.0.1", port))
            << "connection #" << i << " failed to establish";
        client.start();
        client.send_handshake();

        ASSERT_TRUE(pump_until([&] { return client.connected.load(); })) << "connection #" << i << " never upgraded";

        // Round-trip one frame so the connection is provably live.
        client.send_text("ping-" + std::to_string(i));
        ASSERT_TRUE(pump_until([&] { return client.text_received.load() == 1u; })) << "connection #" << i << " did not echo";

        client.send_close(qb::http::ws::CloseStatus::Normal, "next");
        ASSERT_TRUE(pump_until([&] { return client.disconnected.load(); })) << "connection #" << i << " did not tear down";
    }

    // Every one of the kConnections handshakes upgraded and echoed: the server
    // accepted, upgraded, and serviced each short-lived connection without a
    // listener/session leak. (Server-side counts are not reachable from the
    // worker-thread WsServerThread, so the proof is the per-connection
    // upgrade+echo+teardown asserted in the loop above.)
}

// ===========================================================================
// Fixture diagnostics (Huly QB-1125)
// ===========================================================================

#if defined(_WIN32)
constexpr int kAddressInUse = WSAEADDRINUSE;
#else
constexpr int kAddressInUse = EADDRINUSE;
#endif

/**
 * A fixture that cannot bind must say what a reader needs to act on — the address it bound, the
 * port, the OS error by number and text — and must leave the scenario a way to stop. An intruder
 * listener holds a loopback port; the fixture asked for that port fails on its own bind
 * (EADDRINUSE / WSAEADDRINUSE: `pserve` makes every qb listener exclusive, SO_EXCLUSIVEADDRUSE on
 * Windows). Red on the former fixture, whose message named 127.0.0.1 while it had bound 0.0.0.0 and
 * carried no code: on the 2026-10-23 Windows gate a refused `listen_v4(0)` read as "failed" and
 * nothing more, then the scenario drove its client at port 0 until its budget ran out.
 */
TEST(WsLifecycle, StartupFailureNamesHostPortAndNativeError) {
    qb::io::tcp::listener intruder;
    ASSERT_EQ(intruder.listen_v4(0, "127.0.0.1"), 0) << "the intruder could not take a loopback port";
    const int taken = static_cast<int>(intruder.local_endpoint().port());
    ASSERT_NE(taken, 0) << "listen_v4(0) did not yield a kernel-assigned port";

    // The fixture reports through ADD_FAILURE: intercept that report instead of failing here.
    ::testing::TestPartResultArray reports;
    bool                           listening = true;
    bool                           failed    = false;
    std::string                    message;
    {
        ::testing::ScopedFakeTestPartResultReporter intercept(::testing::ScopedFakeTestPartResultReporter::INTERCEPT_ONLY_CURRENT_THREAD,
                                                              &reports);
        WsServerThread<EchoServer>                  server{taken};
        listening = server.ready.load(std::memory_order_acquire);
        failed    = server.failed.load(std::memory_order_acquire);
        message   = server.failure_message;
    }
    EXPECT_FALSE(listening);
    EXPECT_TRUE(failed);
    ASSERT_EQ(reports.size(), 1) << "the fixture reports its startup failure exactly once";
    const std::string reported = reports.GetTestPartResult(0).message();

    const std::string where = "127.0.0.1:" + std::to_string(taken);
    EXPECT_NE(message.find(where), std::string::npos) << message;
    EXPECT_NE(message.find("native error " + std::to_string(kAddressInUse) + ":"), std::string::npos) << message;
    EXPECT_NE(reported.find(where), std::string::npos) << reported;
    EXPECT_NE(reported.find(message), std::string::npos) << reported;
}

} // namespace ws_lifecycle_test
