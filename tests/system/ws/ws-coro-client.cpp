/**
 * @file qbm/http/tests/system/ws/ws-coro-client.cpp
 * @brief End-to-end system tests for `qb::http::ws::coro_client`.
 *
 * These tests stand up a tiny echo / close / disconnect server built on the
 * classical CRTP API (`qb::io::use<...>::tcp::client<...>`) on its own event
 * loop (via the shared `WsServerThread`), then exercise the coroutine client
 * against it over plaintext `ws://` loopback:
 *
 *   - `ConnectsAndExchangesText`     — connect ➜ send text ➜ receive echo.
 *   - `HandlesBinaryPayload`         — binary round-trip, verifies `is_text`.
 *   - `EchoesLargePayloadOver64KiB`  — a >64 KiB data frame (8-byte length
 *                                      form) round-trips intact.
 *   - `ReassemblesFragmentedMessage` — a server-sent fragmented data message
 *                                      (text + continuation) is delivered as a
 *                                      single reassembled `Message` frame.
 *   - `PingFromServerSurfacesAsPing` — a server ping surfaces as `Kind::Ping`
 *                                      with payload preserved.
 *   - `ClientPingElicitsPong`        — a client `MessagePing` is answered by the
 *                                      server's pong and surfaces as `Kind::Pong`.
 *   - `CloseTransportsStatusCode`    — a server Close with a custom code / reason
 *                                      surfaces through `receive()`.
 *   - `ReceiveUnblocksOnDisconnect` / `...WithPendingCapZero` / `...OnProtocolError`
 *                                      — a parked `receive()` never hangs.
 *   - `CloseAsyncCompletesAfterPeerEcho` — the close handshake resolves.
 *   - `EchoesPeerCloseFrame`         — a peer-initiated Close is echoed exactly
 *                                      once (asserted `== 1`, not `<= 1`).
 *
 * Runs plaintext `ws://`; REQUIRES the SSL/crypto library only to LINK
 * (`ws/ws.h` uses `qb::io::crypto` for `Sec-WebSocket-Accept`). Harness comes
 * from `shared/ws_loopback.h`; ports are ephemeral.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstring>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include <qbm/http/ws.h>

#include "../../shared/ws_loopback.h"

namespace {

using namespace std::chrono_literals;
using qb::http::test::WsServerThread;

// ---------------------------------------------------------------------------
// Echo server: reflects every data message and observes pings. The protocol
// itself answers each ping with one same-payload pong.
// ---------------------------------------------------------------------------

class EchoServer;

class EchoClient : public qb::io::use<EchoClient>::tcp::client<EchoServer> {
public:
    using Protocol    = qb::http::protocol<EchoClient>;
    using WS_Protocol = qb::http::ws::protocol<EchoClient>;

    explicit EchoClient(IOServer &s)
        : client(s) {}

    void
    on(Protocol::request &&req) {
        if (!this->switch_protocol<WS_Protocol>(*this, req)) {
            this->disconnect();
        }
    }

    void
    on(WS_Protocol::message &&event) {
        *this << event.ws;
    }

    void
    on(WS_Protocol::ping &&) {}
};

class EchoServer : public qb::io::use<EchoServer>::tcp::server<EchoClient> {
public:
    void
    on(IOSession &) {}
};

// ---------------------------------------------------------------------------
// Server that, right after the handshake, sends a server ping (so the client's
// `on(ping)` path is exercised independently of the echo flow).
// ---------------------------------------------------------------------------

class PingingServer;

class PingingClient : public qb::io::use<PingingClient>::tcp::client<PingingServer> {
public:
    using Protocol    = qb::http::protocol<PingingClient>;
    using WS_Protocol = qb::http::ws::protocol<PingingClient>;

    explicit PingingClient(IOServer &s)
        : client(s) {}

    void
    on(Protocol::request &&req) {
        if (!this->switch_protocol<WS_Protocol>(*this, req)) {
            this->disconnect();
            return;
        }
        qb::http::ws::MessagePing ping;
        ping << std::string("ping-payload");
        *this << ping;
    }

    void
    on(WS_Protocol::message &&) {}
};

class PingingServer : public qb::io::use<PingingServer>::tcp::server<PingingClient> {
public:
    void
    on(IOSession &) {}
};

// ---------------------------------------------------------------------------
// Server that sends a FRAGMENTED text message right after the handshake:
// frame 1 = text/!FIN "Hello, ", frame 2 = continuation/FIN "World!". The
// client framer must reassemble these into a single Message("Hello, World!").
// Frames are server→client and therefore unmasked.
// ---------------------------------------------------------------------------

class FragmentServer;

class FragmentClient : public qb::io::use<FragmentClient>::tcp::client<FragmentServer> {
public:
    using Protocol    = qb::http::protocol<FragmentClient>;
    using WS_Protocol = qb::http::ws::protocol<FragmentClient>;

    explicit FragmentClient(IOServer &s)
        : client(s) {}

    void
    on(Protocol::request &&req) {
        if (!this->switch_protocol<WS_Protocol>(*this, req)) {
            this->disconnect();
            return;
        }
        send_unmasked_frame(0x01u, "Hello, "); // text, FIN clear
        send_unmasked_frame(0x80u, "World!");  // continuation (opcode 0), FIN set
    }

    void
    on(WS_Protocol::message &&) {}

private:
    // first_byte already encodes FIN|RSV|opcode. Payloads here are <126 bytes,
    // so the 7-bit length form (no mask bit, server→client) is used.
    void
    send_unmasked_frame(std::uint8_t first_byte, std::string_view payload) {
        // Written straight into the output pipe instead of through a reserve() +
        // push_back() staging vector, and that is deliberate — do not "simplify" it
        // back. GCC 14 at -O3 inlines reserve() and the two push_back()s into one
        // chain, mis-tracks the _M_realloc_append guard's pointer, and emits
        //     error: 'void operator delete(void*, std::size_t)' called on pointer
        //            '<unknown>' with nonzero offset [-Werror=free-nonheap-object]
        // naming the push_back at what used to be this function's fourth line. It is
        // a false positive (reserve() guarantees the two push_backs never reallocate),
        // but QB_TESTS_WERROR defaults to QB_CI so it is fatal on every runner and
        // invisible on the maintainer's clang. allocate_back() already returns writable
        // storage of exactly the requested size, so the staging vector bought nothing.
        const std::size_t n   = payload.size() + 2u;
        char *const       out = this->out().allocate_back(n);
        out[0]                = static_cast<char>(first_byte);
        out[1]                = static_cast<char>(payload.size()); // mask bit clear
        std::memcpy(out + 2, payload.data(), payload.size());
        this->ready_to_write();
    }
};

class FragmentServer : public qb::io::use<FragmentServer>::tcp::server<FragmentClient> {
public:
    void
    on(IOSession &) {}
};

// ---------------------------------------------------------------------------
// Server that closes the connection with a custom status right after the
// handshake.
// ---------------------------------------------------------------------------

class ClosingServer;

class ClosingClient : public qb::io::use<ClosingClient>::tcp::client<ClosingServer> {
public:
    using Protocol    = qb::http::protocol<ClosingClient>;
    using WS_Protocol = qb::http::ws::protocol<ClosingClient>;

    explicit ClosingClient(IOServer &s)
        : client(s) {}

    void
    on(Protocol::request &&req) {
        if (!this->switch_protocol<WS_Protocol>(*this, req)) {
            this->disconnect();
            return;
        }
        qb::http::ws::MessageClose msg(qb::http::ws::CloseStatus::PolicyViolation, "bye from server");
        *this << msg;
    }

    void
    on(WS_Protocol::message &&) {}
};

class ClosingServer : public qb::io::use<ClosingServer>::tcp::server<ClosingClient> {
public:
    void
    on(IOSession &) {}
};

// ---------------------------------------------------------------------------
// Server that immediately drops the TCP connection after the handshake.
// ---------------------------------------------------------------------------

class DisconnectingServer;

class DisconnectingClient : public qb::io::use<DisconnectingClient>::tcp::client<DisconnectingServer> {
public:
    using Protocol    = qb::http::protocol<DisconnectingClient>;
    using WS_Protocol = qb::http::ws::protocol<DisconnectingClient>;

    explicit DisconnectingClient(IOServer &s)
        : client(s) {}

    void
    on(Protocol::request &&req) {
        if (!this->switch_protocol<WS_Protocol>(*this, req)) {
            this->disconnect();
            return;
        }
        this->disconnect();
    }

    void
    on(WS_Protocol::message &&) {}
};

class DisconnectingServer : public qb::io::use<DisconnectingServer>::tcp::server<DisconnectingClient> {
public:
    void
    on(IOSession &) {}
};

// ---------------------------------------------------------------------------
// Server that sends a deliberately MASKED server→client frame — illegal per
// RFC 6455 §5.1 — to trip the client's protocol-error path.
// ---------------------------------------------------------------------------

class InvalidFrameServer;

class InvalidFrameClient : public qb::io::use<InvalidFrameClient>::tcp::client<InvalidFrameServer> {
public:
    using Protocol    = qb::http::protocol<InvalidFrameClient>;
    using WS_Protocol = qb::http::ws::protocol<InvalidFrameClient>;

    explicit InvalidFrameClient(IOServer &s)
        : client(s) {}

    void
    on(Protocol::request &&req) {
        if (!this->switch_protocol<WS_Protocol>(*this, req)) {
            this->disconnect();
            return;
        }
        // Server-to-client frames must never be masked. This frame is
        // deliberately invalid and should trip the client's protocol-error path.
        constexpr std::array<char, 7> frame{static_cast<char>(0x81u),      static_cast<char>(0x80u | 1u), static_cast<char>(0x12u),
                                            static_cast<char>(0x34u),      static_cast<char>(0x56u),      static_cast<char>(0x78u),
                                            static_cast<char>('x' ^ 0x12u)};
        std::memcpy(this->out().allocate_back(frame.size()), frame.data(), frame.size());
        this->ready_to_write();
    }

    void
    on(WS_Protocol::message &&) {}
};

class InvalidFrameServer : public qb::io::use<InvalidFrameServer>::tcp::server<InvalidFrameClient> {
public:
    void
    on(IOSession &) {}
};

// ---------------------------------------------------------------------------
// Server that initiates a Close and counts how many times the peer echoes it.
// The counter is an atomic OWNED BY THE TEST (on the main thread's stack) and
// handed to the server via the WsServerThread config callback — no module
// globals, and the read happens on the main thread AFTER the server thread has
// joined (so the write is fully synchronized by the join).
// ---------------------------------------------------------------------------

class CloseEchoServer;

class CloseEchoClient
    : public qb::io::use<CloseEchoClient>::tcp::client<CloseEchoServer>
    , public qb::io::use<CloseEchoClient>::timeout {
public:
    using Protocol    = qb::http::protocol<CloseEchoClient>;
    using WS_Protocol = qb::http::ws::protocol<CloseEchoClient>;

    explicit CloseEchoClient(IOServer &s)
        : client(s) {}

    void
    on(Protocol::request &&req) {
        if (!this->switch_protocol<WS_Protocol>(*this, req)) {
            this->disconnect();
            return;
        }
        qb::http::ws::MessageClose msg(qb::http::ws::CloseStatus::GoingAway, "server-closing");
        *this << msg;
        this->setTimeout(5s);
    }

    void on(WS_Protocol::close &&);

    void
    on(qb::io::async::event::timeout const &) {
        this->disconnect();
    }

    void
    on(WS_Protocol::message &&) {}
};

class CloseEchoServer : public qb::io::use<CloseEchoServer>::tcp::server<CloseEchoClient> {
public:
    std::atomic<std::size_t> *close_echoes{nullptr};

    void
    on(IOSession &) {}
};

inline void
CloseEchoClient::on(WS_Protocol::close &&) {
    if (this->server().close_echoes != nullptr) {
        this->server().close_echoes->fetch_add(1u, std::memory_order_relaxed);
    }
    this->disconnect();
}

// ---------------------------------------------------------------------------
// Test fixture.
// ---------------------------------------------------------------------------

class WsCoroClient : public ::testing::Test {
protected:
    void
    SetUp() override {
        qb::io::async::init();
    }
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

TEST_F(WsCoroClient, ConnectsAndExchangesText) {
    WsServerThread<EchoServer> server{0};
    const std::string          url = "ws://localhost:" + std::to_string(server.port) + "/";

    auto task = [&]() -> qb::io::async::task<std::string> {
        qb::http::ws::coro_client ws;
        auto                      res = co_await ws.connect(std::string_view{url});
        EXPECT_TRUE(res.ok) << "connect failed";
        if (!res.ok)
            co_return std::string{};

        qb::http::ws::MessageText msg;
        msg << "hello-coro";
        ws << msg;

        auto frame = co_await ws.receive();
        EXPECT_EQ(frame.kind, qb::http::ws::IncomingFrame::Kind::Message);
        EXPECT_TRUE(frame.is_text);
        co_return frame.payload;
    };

    EXPECT_EQ(qb::http::ws::run_sync(task()), "hello-coro");
}

TEST_F(WsCoroClient, HandlesBinaryPayload) {
    WsServerThread<EchoServer> server{0};
    const std::string          url = "ws://localhost:" + std::to_string(server.port) + "/";

    auto task = [&]() -> qb::io::async::task<std::string> {
        qb::http::ws::coro_client ws;
        const auto                c = co_await ws.connect(std::string_view{url});
        EXPECT_TRUE(c.ok);
        if (!c.ok)
            co_return std::string{};

        qb::http::ws::MessageBinary msg;
        const std::string           payload("\x00\x01\x02binary", 9);
        msg << payload;
        ws << msg;

        auto frame = co_await ws.receive();
        EXPECT_EQ(frame.kind, qb::http::ws::IncomingFrame::Kind::Message);
        EXPECT_FALSE(frame.is_text);
        co_return frame.payload;
    };

    const auto got = qb::http::ws::run_sync(task());
    EXPECT_EQ(got.size(), 9u);
    EXPECT_EQ(got, std::string("\x00\x01\x02binary", 9));
}

TEST_F(WsCoroClient, EchoesLargePayloadOver64KiB) {
    WsServerThread<EchoServer> server{0};
    const std::string          url = "ws://localhost:" + std::to_string(server.port) + "/";

    // 100 KiB exceeds 0xFFFF, forcing the 8-byte length form on the wire.
    const std::string big(100u * 1024u, '\x5A');

    auto task = [&]() -> qb::io::async::task<std::string> {
        qb::http::ws::coro_client ws;
        const auto                c = co_await ws.connect(std::string_view{url});
        EXPECT_TRUE(c.ok);
        if (!c.ok)
            co_return std::string{};

        qb::http::ws::MessageBinary msg;
        msg << big;
        ws << msg;

        auto frame = co_await ws.receive();
        EXPECT_EQ(frame.kind, qb::http::ws::IncomingFrame::Kind::Message);
        co_return frame.payload;
    };

    const auto got = qb::http::ws::run_sync(task());
    EXPECT_EQ(got.size(), big.size());
    EXPECT_EQ(got, big);
}

TEST_F(WsCoroClient, ReassemblesFragmentedMessage) {
    WsServerThread<FragmentServer> server{0};
    const std::string              url = "ws://localhost:" + std::to_string(server.port) + "/";

    auto task = [&]() -> qb::io::async::task<qb::http::ws::IncomingFrame> {
        qb::http::ws::coro_client ws;
        const auto                c = co_await ws.connect(std::string_view{url});
        EXPECT_TRUE(c.ok);
        if (!c.ok)
            co_return qb::http::ws::IncomingFrame{};
        co_return co_await ws.receive();
    };

    const auto frame = qb::http::ws::run_sync(task());
    EXPECT_EQ(frame.kind, qb::http::ws::IncomingFrame::Kind::Message);
    EXPECT_TRUE(frame.is_text);
    EXPECT_EQ(frame.payload, "Hello, World!");
}

TEST_F(WsCoroClient, PingFromServerSurfacesAsPing) {
    WsServerThread<PingingServer> server{0};
    const std::string             url = "ws://localhost:" + std::to_string(server.port) + "/";

    auto task = [&]() -> qb::io::async::task<qb::http::ws::IncomingFrame> {
        qb::http::ws::coro_client ws;
        const auto                c = co_await ws.connect(std::string_view{url});
        EXPECT_TRUE(c.ok);
        if (!c.ok)
            co_return qb::http::ws::IncomingFrame{};
        co_return co_await ws.receive();
    };

    const auto frame = qb::http::ws::run_sync(task());
    EXPECT_EQ(frame.kind, qb::http::ws::IncomingFrame::Kind::Ping);
    EXPECT_EQ(frame.payload, "ping-payload");
}

TEST_F(WsCoroClient, ClientPingElicitsPong) {
    WsServerThread<EchoServer> server{0};
    const std::string          url = "ws://localhost:" + std::to_string(server.port) + "/";

    auto task = [&]() -> qb::io::async::task<qb::http::ws::IncomingFrame> {
        qb::http::ws::coro_client ws;
        const auto                c = co_await ws.connect(std::string_view{url});
        EXPECT_TRUE(c.ok);
        if (!c.ok)
            co_return qb::http::ws::IncomingFrame{};

        qb::http::ws::MessagePing ping;
        ping << std::string("are-you-there");
        ws << ping;

        co_return co_await ws.receive();
    };

    const auto frame = qb::http::ws::run_sync(task());
    EXPECT_EQ(frame.kind, qb::http::ws::IncomingFrame::Kind::Pong);
    EXPECT_EQ(frame.payload, "are-you-there");
}

TEST_F(WsCoroClient, CloseTransportsStatusCode) {
    WsServerThread<ClosingServer> server{0};
    const std::string             url = "ws://localhost:" + std::to_string(server.port) + "/";

    auto task = [&]() -> qb::io::async::task<qb::http::ws::IncomingFrame> {
        qb::http::ws::coro_client ws;
        const auto                c = co_await ws.connect(std::string_view{url});
        EXPECT_TRUE(c.ok);
        if (!c.ok)
            co_return qb::http::ws::IncomingFrame{};
        co_return co_await ws.receive();
    };

    const auto frame = qb::http::ws::run_sync(task());
    EXPECT_EQ(frame.kind, qb::http::ws::IncomingFrame::Kind::Close);
    EXPECT_EQ(frame.close_code, static_cast<std::uint16_t>(qb::http::ws::CloseStatus::PolicyViolation));
    EXPECT_EQ(frame.close_reason, "bye from server");
}

TEST_F(WsCoroClient, ReceiveUnblocksOnDisconnect) {
    WsServerThread<DisconnectingServer> server{0};
    const std::string                   url = "ws://localhost:" + std::to_string(server.port) + "/";

    // The server disconnects the TCP stream as soon as the upgrade is accepted,
    // without sending any frame. Either `connect()` fails (101 missed) or
    // `receive()` returns `Kind::Disconnected` — both prove no awaiter hangs.
    auto task = [&]() -> qb::io::async::task<qb::http::ws::IncomingFrame::Kind> {
        qb::http::ws::coro_client ws;
        const auto                c = co_await ws.connect(std::string_view{url});
        if (!c.ok)
            co_return qb::http::ws::IncomingFrame::Kind::Disconnected;
        auto frame = co_await ws.receive();
        co_return frame.kind;
    };

    EXPECT_EQ(qb::http::ws::run_sync(task()), qb::http::ws::IncomingFrame::Kind::Disconnected);
}

TEST_F(WsCoroClient, ReceiveAfterDisconnectWithPendingCapZeroDoesNotHang) {
    WsServerThread<DisconnectingServer> server{0};
    const std::string                   url = "ws://localhost:" + std::to_string(server.port) + "/";

    auto task = [&]() -> qb::io::async::task<qb::http::ws::IncomingFrame::Kind> {
        qb::http::ws::coro_client ws;
        ws.set_pending_cap(0);
        (void) co_await ws.connect(std::string_view{url});
        auto frame = co_await ws.receive();
        co_return frame.kind;
    };

    EXPECT_EQ(qb::http::ws::run_sync(task()), qb::http::ws::IncomingFrame::Kind::Disconnected);
}

TEST_F(WsCoroClient, ReceiveUnblocksOnProtocolError) {
    WsServerThread<InvalidFrameServer> server{0};
    const std::string                  url = "ws://localhost:" + std::to_string(server.port) + "/";

    auto task = [&]() -> qb::io::async::task<qb::http::ws::IncomingFrame::Kind> {
        qb::http::ws::coro_client ws;
        const auto                c = co_await ws.connect(std::string_view{url});
        EXPECT_TRUE(c.ok);
        if (!c.ok)
            co_return qb::http::ws::IncomingFrame::Kind::Disconnected;
        auto frame = co_await ws.receive();
        co_return frame.kind;
    };

    EXPECT_EQ(qb::http::ws::run_sync(task()), qb::http::ws::IncomingFrame::Kind::Disconnected);
}

TEST_F(WsCoroClient, CloseAsyncCompletesAfterPeerEcho) {
    WsServerThread<EchoServer> server{0};
    const std::string          url = "ws://localhost:" + std::to_string(server.port) + "/";

    auto task = [&]() -> qb::io::async::task<bool> {
        qb::http::ws::coro_client ws;
        const auto                c = co_await ws.connect(std::string_view{url});
        EXPECT_TRUE(c.ok);
        if (!c.ok)
            co_return false;
        auto res = co_await ws.close_async(qb::http::ws::CloseStatus::Normal, "all-good");
        co_return res.ok;
    };

    EXPECT_TRUE(qb::http::ws::run_sync(task()));
}

TEST_F(WsCoroClient, EchoesPeerCloseFrame) {
    // Per-test counter on the main thread's stack; the server thread writes
    // through the pointer, and we read it live (it is atomic). The bounded poll
    // below fails loud if the echo is never observed.
    std::atomic<std::size_t> echoes{0};

    WsServerThread<CloseEchoServer> server{0, [&echoes](CloseEchoServer &s) { s.close_echoes = &echoes; }};
    const std::string               url = "ws://localhost:" + std::to_string(server.port) + "/";

    // The coro_client echoes a server-initiated Close. We keep the client object
    // alive on the I/O thread until the server has observed that echo (driving the
    // loop ourselves). This server hangs up on the first echo: that there is no
    // second one, WsCoroClientClose.ThePeersCloseIsEchoedOnce tells.
    qb::http::ws::coro_client ws;

    auto connect_and_receive = [&]() -> qb::io::async::task<qb::http::ws::IncomingFrame::Kind> {
        const auto c = co_await ws.connect(std::string_view{url});
        EXPECT_TRUE(c.ok);
        if (!c.ok)
            co_return qb::http::ws::IncomingFrame::Kind::Disconnected;
        co_return (co_await ws.receive()).kind;
    };

    const auto kind = qb::http::ws::run_sync(connect_and_receive());
    EXPECT_TRUE(kind == qb::http::ws::IncomingFrame::Kind::Close || kind == qb::http::ws::IncomingFrame::Kind::Disconnected);

    // Pump the client loop while polling the server-observed echo count with a
    // hard budget. The client's outbound Close echo was queued during receive();
    // these pumps flush it and let the server parse it.
    const auto deadline = std::chrono::steady_clock::now() + 30s;
    while (echoes.load(std::memory_order_relaxed) == 0u && std::chrono::steady_clock::now() < deadline) {
        qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT);
        std::this_thread::sleep_for(2ms);
    }

    EXPECT_EQ(echoes.load(std::memory_order_relaxed), 1u) << "a peer-initiated Close must be echoed";
}

} // namespace

// ---------------------------------------------------------------------------
// close_async() says whether the close was CLEAN (RFC 6455 §7.1.4: the closing handshake completed -- the peer's Close
// frame received -- before the transport ended), in `CloseResult::clean` (Huly QB-1284). `ok` keeps its meaning --
// the connection is closed, no protocol error --: 3.3.0 told a reset before the peer's Close, and a FIN with no Close
// frame, `ok` alone, as it told a clean close. A raw peer on its own thread answers the handshake, reads the client's
// Close frame, then echoes it and closes, resets, closes with no Close frame, or holds the connection.
// ---------------------------------------------------------------------------
namespace ws_coro_close_clean_test {

using steady = std::chrono::steady_clock;

/// The peer's answer to the client's Close -- or, for the last two, its own end right after the handshake, unprompted:
/// its Close frame then a FIN, or a FIN alone.
enum class Answer {
    echo_then_fin,
    reset,
    fin_without_close,
    hold,
    close_first_then_fin,
    fin_first,
    close_first_then_reset_unread,
    echo_then_hold,                ///< the client's Close read and answered, the connection then held open
    close_first_then_fin_read_all, ///< its own Close, then a FIN, then everything the client wrote read (Huly QB-1284)
    close_first_then_read_all_held ///< its own Close, then everything the client wrote read, the connection held open
};

/// The peer: one connection, its handshake answered (101), then the client's Close frame read and @p answer given.
class ClosingPeer {
public:
    explicit ClosingPeer(Answer const answer)
        : _answer(answer) {
        if (_listener.listen_v4(0, "127.0.0.1") != 0 || _listener.set_nonblocking(true) != 0)
            return;
        port    = _listener.local_endpoint().port();
        _thread = std::thread([this] { serve(); });
    }

    ~ClosingPeer() {
        release = true;
        if (_thread.joinable())
            _thread.join();
    }

    ClosingPeer(ClosingPeer const &)            = delete;
    ClosingPeer &operator=(ClosingPeer const &) = delete;

    std::uint16_t            port = 0;
    std::atomic<bool>        close_read{false}; ///< the client's Close frame arrived before the peer answered it
    std::atomic<bool>        release{false};
    std::atomic<bool>        go{false};          ///< close_first_then_reset_unread: the client's output is past what the sockets hold
    std::atomic<bool>        close_heard{false}; ///< close_first_then_reset_unread: the client read the peer's Close frame
    std::atomic<std::size_t> received{0};        ///< close_first_then_fin_read_all: what the peer read after the upgrade
    std::atomic<bool>        read_all{false};    ///< close_first_then_fin_read_all: the peer read to the end of the stream

private:
    void
    serve() {
        const auto deadline = steady::now() + 60s;
        while (!release && steady::now() < deadline) {
            qb::io::tcp::socket socket = _listener.accept();
            if (!socket.is_open()) {
                std::this_thread::sleep_for(1ms);
                continue;
            }
            static_cast<void>(socket.set_nonblocking(true));
            std::string in = read_until(socket, deadline, [](std::string const &bytes) { return bytes.find("\r\n\r\n") != std::string::npos; });
            std::string lower(in);
            for (auto &c : lower)
                c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            auto at = lower.find("sec-websocket-key:");
            if (at == std::string::npos)
                return;
            at += 18;
            while (at < in.size() && (in[at] == ' ' || in[at] == '\t'))
                ++at;
            const auto        key      = in.substr(at, in.find("\r\n", at) - at);
            const std::string accepted = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                                         "Sec-WebSocket-Accept: "
                                         + qb::protocol::detail::compute_accept_key(key) + "\r\n\r\n";
            write_all(socket, accepted, deadline);
            if (_answer == Answer::close_first_then_reset_unread) {
                // Reads nothing more: what the client writes stays in the sockets. Once the test says the client's output
                // is past what they hold, its Close frame; once the client read it, a reset (Huly QB-1284).
                while (!go && !release && steady::now() < deadline)
                    std::this_thread::sleep_for(1ms);
                static constexpr char close_frame[] = {static_cast<char>(0x88), 0x02, 0x03, static_cast<char>(0xE8)}; // 1000
                write_all(socket, std::string_view(close_frame, sizeof(close_frame)), deadline);
                while (!close_heard && !release && steady::now() < deadline)
                    std::this_thread::sleep_for(1ms);
                struct linger hard{};
                hard.l_onoff  = 1;
                hard.l_linger = 0;
                static_cast<void>(socket.set_optval(SOL_SOCKET, SO_LINGER, hard));
                socket.close(QB_SD_NONE);
                return;
            }
            if (_answer == Answer::close_first_then_fin_read_all || _answer == Answer::close_first_then_read_all_held) {
                // Reads nothing until the test says the client's output is past what the sockets hold; then its own Close
                // frame; once the client read it, a FIN (no reset) -- or none, the connection held --, and then everything
                // the client wrote, read to its end (or until released).
                while (!go && !release && steady::now() < deadline)
                    std::this_thread::sleep_for(1ms);
                static constexpr char close_frame[] = {static_cast<char>(0x88), 0x02, 0x03, static_cast<char>(0xE8)}; // 1000
                write_all(socket, std::string_view(close_frame, sizeof(close_frame)), deadline);
                while (!close_heard && !release && steady::now() < deadline)
                    std::this_thread::sleep_for(1ms);
                if (_answer == Answer::close_first_then_fin_read_all)
                    static_cast<void>(::shutdown(socket.native_handle(), QB_SD_SEND)); // a FIN: no reset
                std::size_t total = in.size() - (in.find("\r\n\r\n") + 4);
                while (!release && steady::now() < deadline) {
                    char       buffer[65536];
                    const auto n = ::recv(socket.native_handle(), buffer, static_cast<int>(sizeof(buffer)), 0); // Winsock's length: an int
                    if (n > 0) {
                        total += static_cast<std::size_t>(n);
                        received = total;
                    } else if (n == 0 || !qb::io::socket::not_recv_error(qb::io::socket::get_last_errno()))
                        break;
                    else
                        std::this_thread::sleep_for(1ms);
                }
                received = total;
                read_all = true;
                return;
            }
            if (_answer == Answer::close_first_then_fin || _answer == Answer::fin_first) {
                if (_answer == Answer::close_first_then_fin) {
                    static constexpr char close_frame[] = {static_cast<char>(0x88), 0x02, 0x03, static_cast<char>(0xE8)}; // 1000
                    write_all(socket, std::string_view(close_frame, sizeof(close_frame)), deadline);
                }
                static_cast<void>(socket.disconnect());
                return;
            }
            // The client's first frame is its Close: FIN and opcode 8, masked.
            in         = read_until(socket, deadline, [](std::string const &bytes) { return bytes.size() >= 2; });
            close_read = in.size() >= 2 && (static_cast<unsigned char>(in[0]) & 0x0Fu) == 0x8u;
            switch (_answer) {
                case Answer::echo_then_fin: {
                    static constexpr char close_frame[] = {static_cast<char>(0x88), 0x02, 0x03, static_cast<char>(0xE8)}; // 1000
                    write_all(socket, std::string_view(close_frame, sizeof(close_frame)), deadline);
                    static_cast<void>(socket.disconnect());
                    break;
                }
                case Answer::reset: {
                    struct linger hard{};
                    hard.l_onoff  = 1;
                    hard.l_linger = 0;
                    static_cast<void>(socket.set_optval(SOL_SOCKET, SO_LINGER, hard));
                    socket.close(QB_SD_NONE);
                    break;
                }
                case Answer::fin_without_close:
                    static_cast<void>(socket.disconnect());
                    break;
                case Answer::hold:
                    while (!release && steady::now() < deadline)
                        std::this_thread::sleep_for(1ms);
                    static_cast<void>(socket.disconnect());
                    break;
                case Answer::echo_then_hold: {
                    static constexpr char close_frame[] = {static_cast<char>(0x88), 0x02, 0x03, static_cast<char>(0xE8)}; // 1000
                    write_all(socket, std::string_view(close_frame, sizeof(close_frame)), deadline);
                    while (!release && steady::now() < deadline)
                        std::this_thread::sleep_for(1ms);
                    static_cast<void>(socket.disconnect());
                    break;
                }
                case Answer::close_first_then_fin:
                case Answer::fin_first:
                case Answer::close_first_then_fin_read_all:
                case Answer::close_first_then_read_all_held:
                case Answer::close_first_then_reset_unread:
                    break; // answered above
            }
            return;
        }
    }

    template <typename Done>
    [[nodiscard]] std::string
    read_until(qb::io::tcp::socket &socket, steady::time_point deadline, Done &&done) {
        std::string bytes;
        while (!done(bytes) && !release && steady::now() < deadline) {
            char      buffer[512];
            const int n = socket.read(buffer, sizeof(buffer));
            if (n > 0)
                bytes.append(buffer, static_cast<std::size_t>(n));
            else
                std::this_thread::sleep_for(1ms);
        }
        return bytes;
    }

    void
    write_all(qb::io::tcp::socket &socket, std::string_view bytes, steady::time_point deadline) {
        for (std::size_t sent = 0; sent < bytes.size() && steady::now() < deadline;) {
            const int n = socket.write(bytes.data() + sent, bytes.size() - sent);
            if (n > 0)
                sent += static_cast<std::size_t>(n);
            else
                std::this_thread::sleep_for(1ms);
        }
    }

    Answer const          _answer;
    qb::io::tcp::listener _listener;
    std::thread           _thread; // last: started once every member it reads is built
};

/// What close_async() answered for the peer's @p answer -- after a disconnect() of the client's own when the peer
/// holds, once close_async() has waited 300 ms unanswered past the instant the peer read the Close.
struct Closed {
    bool                      connected   = false;
    bool                      answered    = false; ///< close_async() completed
    bool                      before_hold = false; ///< it completed before the client's own disconnect()
    bool                      close_read  = false; ///< the peer read the client's Close frame
    qb::http::ws::CloseResult result{};
};

inline Closed
close_against(Answer const answer) {
    Closed                    closed;
    ClosingPeer               peer{answer};
    qb::http::ws::coro_client ws;
    const std::string         url     = "ws://127.0.0.1:" + std::to_string(peer.port) + "/";
    auto                      connect = [&]() -> qb::io::async::task<bool> {
        co_return (co_await ws.connect(std::string_view{url})).ok;
    };
    closed.connected = qb::http::ws::run_sync(connect());
    if (!closed.connected)
        return closed;
    auto close = [&]() -> qb::io::async::task<void> {
        closed.result   = co_await ws.close_async(qb::http::ws::CloseStatus::Normal, "bye");
        closed.answered = true;
    };
    auto task = close();
    task.handle().resume();
    // The loop's own time: a turn counts for the time it took, 5 ms at most, so a host that stops spends none of a budget.
    const auto pump = [&](std::chrono::milliseconds budget, auto done) {
        steady::duration spent{};
        for (auto last = steady::now(); !done() && spent < budget;) {
            qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT);
            std::this_thread::sleep_for(1ms);
            const auto now = steady::now();
            spent += std::min<steady::duration>(now - std::exchange(last, now), 5ms);
        }
    };
    const auto answered = [&] {
        return closed.answered;
    };
    if (answer == Answer::hold) {
        pump(30s, [&] { return closed.answered || peer.close_read; });
        pump(300ms, answered);
    } else {
        pump(30s, answered);
    }
    closed.before_hold = closed.answered;
    if (!closed.answered) {
        ws.disconnect();
        pump(30s, answered);
    }
    closed.close_read = peer.close_read;
    peer.release      = true;
    return closed;
}

} // namespace ws_coro_close_clean_test

TEST(WsCoroClientClose, APeerThatEchoesTheCloseThenEndsTheTransportClosesCleanly) {
    const auto closed = ws_coro_close_clean_test::close_against(ws_coro_close_clean_test::Answer::echo_then_fin);
    ASSERT_TRUE(closed.connected);
    ASSERT_TRUE(closed.close_read) << "the case proves nothing: the client's Close never reached the peer";
    ASSERT_TRUE(closed.answered);
    EXPECT_TRUE(closed.result.ok);
    EXPECT_TRUE(closed.result.clean) << "a close whose handshake completed was not told clean";
}

TEST(WsCoroClientClose, APeerThatResetsBeforeItsCloseFrameDoesNotCloseCleanly) {
    const auto closed = ws_coro_close_clean_test::close_against(ws_coro_close_clean_test::Answer::reset);
    ASSERT_TRUE(closed.connected);
    ASSERT_TRUE(closed.close_read) << "the case proves nothing: the client's Close never reached the peer";
    ASSERT_TRUE(closed.answered);
    EXPECT_TRUE(closed.result.ok) << "ok keeps its meaning: the connection is closed";
    EXPECT_FALSE(closed.result.clean) << "a reset before the peer's Close frame was told a clean close";
}

TEST(WsCoroClientClose, APeerThatEndsTheTransportWithNoCloseFrameDoesNotCloseCleanly) {
    const auto closed = ws_coro_close_clean_test::close_against(ws_coro_close_clean_test::Answer::fin_without_close);
    ASSERT_TRUE(closed.connected);
    ASSERT_TRUE(closed.close_read) << "the case proves nothing: the client's Close never reached the peer";
    ASSERT_TRUE(closed.answered);
    EXPECT_TRUE(closed.result.ok);
    EXPECT_FALSE(closed.result.clean) << "a FIN with no Close frame was told a clean close";
}

// No answer, no completion: close_async() waits for the peer -- it has no deadline of its own (measured: unanswered
// after 300 ms) -- and the client's own disconnect() completes it, not clean.
TEST(WsCoroClientClose, ACloseThePeerNeverAnswersWaitsUntilTheClientsDisconnectWhichIsNoCleanClose) {
    const auto closed = ws_coro_close_clean_test::close_against(ws_coro_close_clean_test::Answer::hold);
    ASSERT_TRUE(closed.connected);
    ASSERT_TRUE(closed.close_read) << "the case proves nothing: the client's Close never reached the peer";
    EXPECT_FALSE(closed.before_hold) << "close_async() completed while the peer said nothing";
    ASSERT_TRUE(closed.answered) << "the client's disconnect() did not complete close_async()";
    EXPECT_TRUE(closed.result.ok);
    EXPECT_FALSE(closed.result.clean);
}

namespace ws_coro_close_clean_test {

/// Pumps the thread's loop until @p done holds, thirty seconds at most.
template <typename Done>
inline bool
pump_until(Done &&done) {
    for (const auto until = steady::now() + 30s; !done(); qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT)) {
        if (steady::now() >= until)
            return false;
        std::this_thread::sleep_for(1ms);
    }
    return true;
}

/// Connects @p ws to @p peer, then reads frames until the connection is gone (the peer's own end, unprompted).
inline bool
connect_until_gone(qb::http::ws::coro_client<> &ws, ClosingPeer const &peer) {
    const std::string url  = "ws://127.0.0.1:" + std::to_string(peer.port) + "/";
    bool              gone = false;
    auto              read = [&]() -> qb::io::async::task<bool> {
        if (!(co_await ws.connect(std::string_view{url})).ok)
            co_return false;
        for (;;) {
            auto frame = co_await ws.receive();
            if (frame.kind == qb::http::ws::IncomingFrame::Kind::Disconnected)
                break;
        }
        gone = true;
        co_return true;
    };
    return qb::http::ws::run_sync(read()) && gone;
}

/// Writes 1 MiB messages until this side's output KEEPS @p need octets the socket refused, @p at_most messages at most:
/// what a loopback pair takes varies by platform -- Windows took a non-blocking send of 32 MiB whole, so a size proves
/// nothing -- and so does what it takes LATER: with a few octets kept, the system's buffers grew and took this side's
/// Close before the peer's reset (macOS, 2 runs in 20). The octets kept are observed, never assumed (Huly QB-1284).
/// Returns the octets of the messages written and of this side's output kept, and whether @p need were: when they were
/// not, the caller's premise does not hold on this system, and the caller skips by name with these numbers.
struct Filled {
    std::size_t written = 0;     ///< the octets of the messages written
    std::size_t kept    = 0;     ///< this side's output when the writing stopped
    std::size_t need    = 0;     ///< what the caller's premise needs kept
    bool        enough  = false; ///< `kept` reached `need`

    /// The skip's words: what the case could not establish, and the numbers.
    [[nodiscard]] std::string
    why_not(std::string_view const premise) const {
        return std::string(premise) + ": this system kept " + std::to_string(kept) + " octets of the " + std::to_string(written)
               + " written, under the " + std::to_string(need) + " the case needs";
    }
};
inline qb::io::async::task<Filled>
fill_until_kept(qb::http::ws::coro_client<> &ws, std::size_t const need = 8u << 20u, int const at_most = 48) {
    Filled filled;
    filled.need = need;
    for (int i = 0; i != at_most && !filled.enough; ++i) {
        qb::http::ws::MessageBinary chunk;
        chunk << std::string(1u << 20u, 'x');
        ws << chunk;
        filled.written += 1u << 20u;
        co_await qb::io::async::sleep(std::chrono::milliseconds(5)); // the loop hands the socket what it takes
        filled.kept   = ws.out().size();
        filled.enough = ws.has_pending_write() && filled.kept >= need;
    }
    co_return filled;
}

/// close_async() asked once the connection is gone: it answers at once.
inline std::optional<qb::http::ws::CloseResult>
close_now(qb::http::ws::coro_client<> &ws) {
    std::optional<qb::http::ws::CloseResult> result;
    auto                                     close = [&]() -> qb::io::async::task<void> {
        result = co_await ws.close_async(qb::http::ws::CloseStatus::Normal, "bye");
    };
    auto task = close();
    task.handle().resume();
    static_cast<void>(pump_until([&] { return result.has_value(); }));
    return result;
}

} // namespace ws_coro_close_clean_test

// close_async() asked after the transport ended tells what that end was (Huly QB-1284): clean after the peer's own Close
// frame, not clean after a FIN with none.
TEST(WsCoroClientClose, ACloseAskedAfterThePeersCloseAndFinIsClean) {
    ws_coro_close_clean_test::ClosingPeer peer{ws_coro_close_clean_test::Answer::close_first_then_fin};
    qb::http::ws::coro_client<>           ws;
    ASSERT_TRUE(ws_coro_close_clean_test::connect_until_gone(ws, peer));
    const auto result = ws_coro_close_clean_test::close_now(ws);
    ASSERT_TRUE(result.has_value()) << "close_async() after the end never answered";
    EXPECT_TRUE(result->ok);
    EXPECT_TRUE(result->clean) << "the peer's Close frame was received before the end: a clean close";
}

TEST(WsCoroClientClose, ACloseAskedAfterAFinWithNoCloseFrameIsNotClean) {
    ws_coro_close_clean_test::ClosingPeer peer{ws_coro_close_clean_test::Answer::fin_first};
    qb::http::ws::coro_client<>           ws;
    ASSERT_TRUE(ws_coro_close_clean_test::connect_until_gone(ws, peer));
    const auto result = ws_coro_close_clean_test::close_now(ws);
    ASSERT_TRUE(result.has_value()) << "close_async() after the end never answered";
    EXPECT_TRUE(result->ok);
    EXPECT_FALSE(result->clean) << "no Close frame came: no clean close";
}

// A connection made again starts with no Close received: the next close is judged on its own end.
TEST(WsCoroClientClose, AReconnectedClientJudgesItsNextCloseOnItsOwnEnd) {
    ws_coro_close_clean_test::ClosingPeer first{ws_coro_close_clean_test::Answer::close_first_then_fin};
    ws_coro_close_clean_test::ClosingPeer second{ws_coro_close_clean_test::Answer::reset};
    qb::http::ws::coro_client<>           ws;
    ASSERT_TRUE(ws_coro_close_clean_test::connect_until_gone(ws, first)) << "the first connection";
    const std::string url       = "ws://127.0.0.1:" + std::to_string(second.port) + "/";
    auto              reconnect = [&]() -> qb::io::async::task<bool> {
        co_return (co_await ws.connect(std::string_view{url})).ok;
    };
    ASSERT_TRUE(qb::http::ws::run_sync(reconnect())) << "the second connection";
    std::optional<qb::http::ws::CloseResult> result;
    auto                                     close = [&]() -> qb::io::async::task<void> {
        result = co_await ws.close_async(qb::http::ws::CloseStatus::Normal, "bye");
    };
    auto task = close();
    task.handle().resume();
    ASSERT_TRUE(ws_coro_close_clean_test::pump_until([&] { return result.has_value(); })) << "the close never answered";
    ASSERT_TRUE(second.close_read) << "the case proves nothing: the client's Close never reached the second peer";
    EXPECT_TRUE(result->ok);
    EXPECT_FALSE(result->clean) << "the second peer reset before its Close frame: the first connection's Close was kept";
}

// The peer's Close received, and this side's echo NEVER written: queued behind bytes the peer never read and the sockets
// refused, when the peer resets. RFC 6455 §7.1.4: the connection is closed cleanly once BOTH endpoints sent and received a
// Close frame -- this side's half did not leave, so the close is not clean (Huly QB-1284).
TEST(WsCoroClientClose, APeersCloseWhoseEchoIsNeverWrittenIsNoCleanClose) {
    ws_coro_close_clean_test::ClosingPeer peer{ws_coro_close_clean_test::Answer::close_first_then_reset_unread};
    qb::http::ws::coro_client<>           ws;
    const std::string                     url  = "ws://127.0.0.1:" + std::to_string(peer.port) + "/";
    bool                                  gone = false, closed_frame = false;
    std::size_t                           unwritten_at_the_end = 0;
    ws_coro_close_clean_test::Filled      filled;
    auto                                  read = [&]() -> qb::io::async::task<bool> {
        if (!(co_await ws.connect(std::string_view{url})).ok)
            co_return false;
        // Octets the sockets refused, kept -- observed, never assumed from a size (fill_until_kept()): the echo is queued
        // behind them on every system.
        filled = co_await ws_coro_close_clean_test::fill_until_kept(ws);
        if (!filled.enough)
            co_return false;
        peer.go = true;
        for (;;) {
            auto frame = co_await ws.receive();
            if (frame.kind == qb::http::ws::IncomingFrame::Kind::Close) {
                closed_frame     = true;
                peer.close_heard = true; // the echo is queued behind the message: now the reset
            }
            if (frame.kind == qb::http::ws::IncomingFrame::Kind::Disconnected) {
                unwritten_at_the_end = ws.out().size(); // what this side still held when the transport ended
                break;
            }
        }
        gone = true;
        co_return true;
    };
    const bool ran = qb::http::ws::run_sync(read());
    if (filled.written != 0 && !filled.enough) {
        peer.release = true; // its thread ends now: the destructor joins it at once
        GTEST_SKIP() << filled.why_not("an echo queued behind octets the sockets refused cannot be made");
    }
    ASSERT_TRUE(ran && gone) << "the connection never ended";
    ASSERT_TRUE(closed_frame) << "the case proves nothing: the peer's Close frame never arrived";
    ASSERT_GT(unwritten_at_the_end, 0u)
        << "the case proves nothing: this side's output had drained, its echo with it, when the transport ended";
    const auto result = ws_coro_close_clean_test::close_now(ws);
    ASSERT_TRUE(result.has_value()) << "close_async() after the end never answered";
    EXPECT_TRUE(result->ok) << "ok keeps its meaning: the connection is closed";
    EXPECT_FALSE(result->clean) << "the echo of the peer's Close never left: no closing handshake, no clean close";
}

// close_async() asked FIRST -- this side's Close queued behind messages the peer never reads, written until the socket
// refused some (fill_until_kept()) --, then the peer's own Close arrives, then the peer resets: this side's Close never
// left. It was answered `clean` at the peer's Close with 30 MiB unwritten (a 32 MiB message, measured on macOS), and `not
// clean` when asked again after the end: one closing, two answers. The waiter now stays until
// this side's Close has left; the transport ends first: not clean, and the later call agrees (Huly QB-1284).
TEST(WsCoroClientClose, ACloseAskedBeforeThePeersOwnCloseAndNeverWrittenIsNoCleanClose) {
    ws_coro_close_clean_test::ClosingPeer    peer{ws_coro_close_clean_test::Answer::close_first_then_reset_unread};
    std::optional<qb::http::ws::CloseResult> result; // what the client's completions write: before the client
    bool                                     gone                         = false;
    std::size_t                              unwritten_at_the_peers_close = 0;
    ws_coro_close_clean_test::Filled         filled;
    qb::http::ws::coro_client<>              ws;
    const std::string                        url     = "ws://127.0.0.1:" + std::to_string(peer.port) + "/";
    auto                                     closing = [&]() -> qb::io::async::task<void> {
        result = co_await ws.close_async();
    };
    qb::io::async::task<void> close_task;
    auto                      run = [&]() -> qb::io::async::task<bool> {
        if (!(co_await ws.connect(std::string_view{url})).ok)
            co_return false;
        filled = co_await ws_coro_close_clean_test::fill_until_kept(ws); // octets the socket refused, kept
        if (!filled.enough)
            co_return false;
        peer.go    = true;      // the peer sends its own Close frame now
        close_task = closing(); // started: this side's Close queued, its completion waits
        close_task.handle().resume();
        for (;;) {
            auto frame = co_await ws.receive();
            if (frame.kind == qb::http::ws::IncomingFrame::Kind::Close) {
                unwritten_at_the_peers_close = ws.out().size();
                peer.close_heard             = true; // the client read the peer's Close: now the reset
            }
            if (frame.kind == qb::http::ws::IncomingFrame::Kind::Disconnected)
                break;
        }
        gone = true;
        co_return true;
    };
    const bool ran = qb::http::ws::run_sync(run());
    if (filled.written != 0 && !filled.enough) {
        peer.release = true; // its thread ends now: the destructor joins it at once
        GTEST_SKIP() << filled.why_not("this side's Close cannot be queued behind octets the sockets refused");
    }
    ASSERT_TRUE(ran && gone) << "the connection never ended";
    for (int turn = 0; turn != 64 && !result.has_value(); ++turn) {
        qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT);
        qb::io::async::coro_scheduler().run_ready();
    }
    ASSERT_TRUE(result.has_value());
    ASSERT_GT(unwritten_at_the_peers_close, 0u) << "the case proves nothing: this side's Close had been written";
    const auto after = ws_coro_close_clean_test::close_now(ws);
    EXPECT_TRUE(result->ok);
    EXPECT_FALSE(result->clean) << "this side's Close never left: no closing handshake, no clean close";
    ASSERT_TRUE(after.has_value());
    EXPECT_EQ(after->clean, result->clean) << "two answers for one closing differ";
}

// close_async() asked first -- this side's Close queued behind octets the socket refused --, the peer's own Close
// arrives, then the APPLICATION ends the transport: disconnect(), an end with no error code. This side's Close never
// left: the waiter is told `ok` and not `clean`, and a later call agrees. It was told `clean`: unwritten output made an
// end not clean only when that end carried an error (Huly QB-1284).
TEST(WsCoroClientClose, ACloseAskedBeforeThePeersOwnCloseThenTheClientsDisconnectIsNoCleanClose) {
    ws_coro_close_clean_test::ClosingPeer    peer{ws_coro_close_clean_test::Answer::close_first_then_reset_unread};
    std::optional<qb::http::ws::CloseResult> result; // what the client's completions write: before the client
    bool                                     gone                       = false;
    bool                                     told_before_the_disconnect = false;
    std::size_t                              unwritten_at_the_end       = 0;
    ws_coro_close_clean_test::Filled         filled;
    qb::http::ws::coro_client<>              ws;
    const std::string                        url     = "ws://127.0.0.1:" + std::to_string(peer.port) + "/";
    auto                                     closing = [&]() -> qb::io::async::task<void> {
        result = co_await ws.close_async();
    };
    qb::io::async::task<void> close_task;
    auto                      run = [&]() -> qb::io::async::task<bool> {
        if (!(co_await ws.connect(std::string_view{url})).ok)
            co_return false;
        filled = co_await ws_coro_close_clean_test::fill_until_kept(ws); // octets the socket refused, kept
        if (!filled.enough)
            co_return false;
        peer.go    = true;      // the peer sends its own Close frame now
        close_task = closing(); // this side's Close queued behind what the socket refused
        close_task.handle().resume();
        for (;;) {
            auto frame = co_await ws.receive();
            if (frame.kind == qb::http::ws::IncomingFrame::Kind::Close) {
                told_before_the_disconnect = result.has_value();
                ws.disconnect(); // the application's own end of the transport, this side's Close still queued
            }
            if (frame.kind == qb::http::ws::IncomingFrame::Kind::Disconnected) {
                unwritten_at_the_end = ws.out().size(); // read where the close is judged: at the transport's end
                break;
            }
        }
        gone = true;
        co_return true;
    };
    const bool ran = qb::http::ws::run_sync(run());
    if (filled.written != 0 && !filled.enough) {
        peer.release = true; // its thread ends now: the destructor joins it at once
        GTEST_SKIP() << filled.why_not("this side's Close cannot be queued behind octets the sockets refused");
    }
    ASSERT_TRUE(ran && gone) << "the connection never ended";
    for (int turn = 0; turn != 64 && !result.has_value(); ++turn) {
        qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT);
        qb::io::async::coro_scheduler().run_ready();
    }
    ASSERT_TRUE(result.has_value()) << "the close never completed";
    ASSERT_GT(unwritten_at_the_end, 0u) << "the case proves nothing: this side's Close had been written when the transport ended";
    EXPECT_FALSE(told_before_the_disconnect) << "told at the peer's Close with this side's own still queued";
    EXPECT_TRUE(result->ok);
    EXPECT_FALSE(result->clean) << "this side's Close never left -- the client's own disconnect() ended the transport first";
    const auto after = ws_coro_close_clean_test::close_now(ws);
    ASSERT_TRUE(after.has_value());
    EXPECT_EQ(after->clean, result->clean) << "two answers for one closing differ";
    peer.release = true;
}

// No close_async() waiting: the peer's Close arrives while this side's output keeps octets the socket refused -- its echo
// is queued behind them --, the application calls disconnect() at the Close frame, then asks close_async(): not
// `clean`, the echo never left (Huly QB-1284).
TEST(WsCoroClientClose, APeersCloseWhoseEchoTheClientsOwnDisconnectDropsIsNoCleanClose) {
    ws_coro_close_clean_test::ClosingPeer peer{ws_coro_close_clean_test::Answer::close_first_then_reset_unread};
    bool                                  gone                 = false;
    std::size_t                           unwritten_at_the_end = 0;
    ws_coro_close_clean_test::Filled      filled;
    qb::http::ws::coro_client<>           ws;
    const std::string                     url = "ws://127.0.0.1:" + std::to_string(peer.port) + "/";
    auto                                  run = [&]() -> qb::io::async::task<bool> {
        if (!(co_await ws.connect(std::string_view{url})).ok)
            co_return false;
        filled = co_await ws_coro_close_clean_test::fill_until_kept(ws);
        if (!filled.enough)
            co_return false;
        peer.go = true;
        for (;;) {
            auto frame = co_await ws.receive();
            if (frame.kind == qb::http::ws::IncomingFrame::Kind::Close)
                ws.disconnect(); // the echo is queued behind what the socket refused
            if (frame.kind == qb::http::ws::IncomingFrame::Kind::Disconnected) {
                unwritten_at_the_end = ws.out().size(); // read where the close is judged: at the transport's end
                break;
            }
        }
        gone = true;
        co_return true;
    };
    const bool ran = qb::http::ws::run_sync(run());
    if (filled.written != 0 && !filled.enough) {
        peer.release = true; // its thread ends now: the destructor joins it at once
        GTEST_SKIP() << filled.why_not("an echo queued behind octets the sockets refused cannot be made");
    }
    ASSERT_TRUE(ran && gone) << "the connection never ended";
    ASSERT_GT(unwritten_at_the_end, 0u) << "the case proves nothing: nothing was queued when the transport ended";
    const auto result = ws_coro_close_clean_test::close_now(ws);
    ASSERT_TRUE(result.has_value()) << "close_async() after the end never answered";
    EXPECT_TRUE(result->ok);
    EXPECT_FALSE(result->clean) << "the echo of the peer's Close never left: no closing handshake, no clean close";
    peer.release = true;
}

// The same order -- this side's Close queued behind what the socket refused, the peer's own Close --, the peer then
// reading everything and holding the connection: this side's Close leaves, and the close completes -- both Close
// frames, `clean`.
TEST(WsCoroClientClose, ACloseAskedBeforeThePeersOwnCloseIsCleanOnceItHasLeft) {
    ws_coro_close_clean_test::ClosingPeer    peer{ws_coro_close_clean_test::Answer::close_first_then_read_all_held};
    ws_coro_close_clean_test::Filled         filled;
    std::optional<qb::http::ws::CloseResult> result; // what the client's completions write: before the client
    bool                                     closed_frame = false;
    qb::http::ws::coro_client<>              ws;
    const std::string                        url     = "ws://127.0.0.1:" + std::to_string(peer.port) + "/";
    auto                                     closing = [&]() -> qb::io::async::task<void> {
        result = co_await ws.close_async();
    };
    qb::io::async::task<void> close_task;
    auto                      run = [&]() -> qb::io::async::task<bool> {
        if (!(co_await ws.connect(std::string_view{url})).ok)
            co_return false;
        filled = co_await ws_coro_close_clean_test::fill_until_kept(ws); // octets the socket refused, kept
        if (!filled.enough)
            co_return false;
        peer.go    = true;
        close_task = closing(); // started: this side's Close queued behind the message
        close_task.handle().resume();
        for (;;) {
            auto frame = co_await ws.receive();
            if (frame.kind == qb::http::ws::IncomingFrame::Kind::Close) {
                closed_frame     = true;
                peer.close_heard = true; // the peer reads everything now, and holds the connection
                break;
            }
            if (frame.kind == qb::http::ws::IncomingFrame::Kind::Disconnected)
                break;
        }
        co_return closed_frame;
    };
    const bool ran = qb::http::ws::run_sync(run());
    if (filled.written != 0 && !filled.enough) {
        peer.release = true; // its thread ends now: the destructor joins it at once
        GTEST_SKIP() << filled.why_not("this side's Close cannot be queued behind octets the sockets refused");
    }
    ASSERT_TRUE(ran) << "the peer's Close never arrived";
    EXPECT_FALSE(result.has_value()) << "told at the peer's Close with this side's own still queued";
    for (const auto until = ws_coro_close_clean_test::steady::now() + 30s;
         !result.has_value() && ws_coro_close_clean_test::steady::now() < until;) {
        qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT);
        qb::io::async::coro_scheduler().run_ready();
    }
    ASSERT_TRUE(result.has_value()) << "the close never completed while the peer read everything and held the connection";
    EXPECT_TRUE(ws.out().size() == 0) << "completed with this side's output not drained";
    EXPECT_TRUE(result->ok);
    EXPECT_TRUE(result->clean) << "this side's Close left: both Close frames";
    for (const auto until = ws_coro_close_clean_test::steady::now() + 30s;
         peer.received.load() <= filled.written && ws_coro_close_clean_test::steady::now() < until;)
        std::this_thread::sleep_for(1ms); // what the kernel holds reaches the peer
    peer.release = true;
    ws.disconnect();
    for (int turn = 0; turn != 64; ++turn) {
        qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT);
        qb::io::async::coro_scheduler().run_ready();
    }
    EXPECT_GT(peer.received.load(), filled.written) << "the case proves nothing: the peer did not read this side's Close";
}

// The common path is not slowed: this side's Close written, the peer's answer finds nothing queued and completes the
// close at once -- `clean` while the peer still holds the connection open.
TEST(WsCoroClientClose, ACloseThePeersAnswerFindsWrittenCompletesAtOnce) {
    const auto closed = ws_coro_close_clean_test::close_against(ws_coro_close_clean_test::Answer::echo_then_hold);
    ASSERT_TRUE(closed.connected);
    ASSERT_TRUE(closed.close_read) << "the case proves nothing: the client's Close never reached the peer";
    ASSERT_TRUE(closed.before_hold) << "the close waited past the peer's answer, the connection still open";
    EXPECT_TRUE(closed.result.ok);
    EXPECT_TRUE(closed.result.clean);
}

// The peer's Close is answered by one Close and no more (RFC 6455 §5.5.1): a raw peer reads all this side wrote after
// the upgrade, to its end -- one masked frame of a two-octet status, eight octets.
TEST(WsCoroClientClose, ThePeersCloseIsEchoedOnce) {
    namespace test = ws_coro_close_clean_test;
    test::ClosingPeer peer{test::Answer::close_first_then_read_all_held};
    peer.go = true; // its Close follows its 101
    qb::http::ws::coro_client ws;
    const std::string         url  = "ws://127.0.0.1:" + std::to_string(peer.port) + "/";
    auto                      hear = [&]() -> qb::io::async::task<bool> {
        if (!(co_await ws.connect(std::string_view{url})).ok)
            co_return false;
        co_return (co_await ws.receive()).kind == qb::http::ws::IncomingFrame::Kind::Close;
    };
    ASSERT_TRUE(qb::http::ws::run_sync(hear())) << "the peer's Close never arrived";
    peer.close_heard = true; // the peer reads from here
    ASSERT_TRUE(test::pump_until([&] { return peer.received != 0u; })) << "the peer's Close was not echoed";
    ws.disconnect(); // the end of what this side wrote
    ASSERT_TRUE(test::pump_until([&] { return peer.read_all.load(); }));
    EXPECT_EQ(peer.received.load(), 8u) << "the peer's Close was not echoed exactly once";
}
