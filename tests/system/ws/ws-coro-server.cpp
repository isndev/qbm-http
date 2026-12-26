/**
 * @file qbm/http/tests/system/ws/ws-coro-server.cpp
 * @brief End-to-end system tests for the server-side coroutine session API
 *        (`qb::http::ws::coro_session`).
 *
 * Each case brings up a server whose session type is written as a single
 * coroutine (`run()` returns `qb::io::async::task<void>`) on its own event loop
 * (via the shared `WsServerThread`), then drives it with a standalone
 * `qb::http::ws::coro_client` over plaintext `ws://` loopback:
 *
 *   - `CoroEchoRoundTrip`        — session echoes text via `next_frame()`.
 *   - `CoroBinaryIsDistinguished` — binary frames report `is_text == false`.
 *   - `CoroHandshakeHookAdvertisesSubprotocol` — a hook selects a subprotocol
 *                                  and the client sees it via
 *                                  `negotiated_subprotocol()`.
 *   - `CoroNegotiatedSubprotocolEmptyWhenNoOffer` — no offer ⇒ empty.
 *   - `CoroHandshakeHookRejectsUpgrade` — the client `connect()` reports
 *                                  `ok == false` on a hook refusal.
 *   - `CoroHandshakeHookRejectsWithHttpResponse` — the refusal delivers the
 *                                  configured `403` body before closing.
 *   - `CoroSessionClosesGracefully` — `co_await close_async()` queues a Close
 *                                  the client observes with the exact code/reason.
 *
 * Runs plaintext `ws://`; REQUIRES the SSL/crypto library only to LINK
 * (`ws/ws.h` uses `qb::io::crypto` for `Sec-WebSocket-Accept`). Harness and the
 * raw-socket helper come from `shared/ws_loopback.h`; ports are ephemeral.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstddef>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

#include <gtest/gtest.h>

#include <qbm/http/ws/coro.h>

#include "../../shared/ws_loopback.h"

namespace ws_coro_server_test {

using namespace std::chrono_literals;
using qb::http::test::read_http_response;
using qb::http::test::WsServerThread;

// ---------------------------------------------------------------------------
// Echo session: `run()` reflects every text / binary message back to the peer
// and exits on Close or Disconnect.
// ---------------------------------------------------------------------------

class EchoCoroServer;

class EchoCoroSession : public qb::http::ws::coro_session<EchoCoroSession, EchoCoroServer> {
public:
    using base = qb::http::ws::coro_session<EchoCoroSession, EchoCoroServer>;
    using base::base;

    qb::io::async::task<void>
    run() {
        while (true) {
            auto frame = co_await this->next_frame();
            if (frame.kind == qb::http::ws::IncomingFrame::Kind::Disconnected || frame.kind == qb::http::ws::IncomingFrame::Kind::Close) {
                co_return;
            }
            if (frame.kind == qb::http::ws::IncomingFrame::Kind::Message) {
                if (frame.is_text) {
                    qb::http::ws::MessageText reply;
                    reply << frame.payload;
                    *this << reply;
                } else {
                    qb::http::ws::MessageBinary reply;
                    reply << frame.payload;
                    *this << reply;
                }
            }
        }
    }
};

class EchoCoroServer : public qb::io::use<EchoCoroServer>::tcp::server<EchoCoroSession> {
public:
    void
    on(IOSession &) {}
};

// ---------------------------------------------------------------------------
// Server whose handshake hook picks "chat.v2" if offered and advertises it.
// ---------------------------------------------------------------------------

class SubprotoCoroServer;

class SubprotoCoroSession : public qb::http::ws::coro_session<SubprotoCoroSession, SubprotoCoroServer> {
public:
    using base = qb::http::ws::coro_session<SubprotoCoroSession, SubprotoCoroServer>;

    SubprotoCoroSession(SubprotoCoroServer &s)
        : base(s) {
        set_handshake_hook([](SubprotoCoroSession &, qb::http::Request &req, qb::http::Response &res) {
            const std::string &offered = req.header("Sec-WebSocket-Protocol");
            if (!offered.empty()) {
                std::string_view sv{offered};
                std::string      chosen;
                std::size_t      start = 0;
                for (std::size_t i = 0; i <= sv.size(); ++i) {
                    if (i == sv.size() || sv[i] == ',') {
                        std::string_view tok = sv.substr(start, i - start);
                        while (!tok.empty() && tok.front() == ' ')
                            tok.remove_prefix(1);
                        while (!tok.empty() && tok.back() == ' ')
                            tok.remove_suffix(1);
                        if (tok == "chat.v2") {
                            chosen = std::string(tok);
                            break;
                        }
                        start = i + 1;
                    }
                }
                if (!chosen.empty()) {
                    res.headers()["Sec-WebSocket-Protocol"].emplace_back(std::move(chosen));
                }
            }
            return true;
        });
    }

    qb::io::async::task<void>
    run() {
        auto frame = co_await this->next_frame();
        if (frame.kind == qb::http::ws::IncomingFrame::Kind::Message) {
            qb::http::ws::MessageText reply;
            reply << "ok:" << frame.payload;
            *this << reply;
        }
        while (true) {
            auto f = co_await this->next_frame();
            if (f.kind == qb::http::ws::IncomingFrame::Kind::Disconnected || f.kind == qb::http::ws::IncomingFrame::Kind::Close) {
                co_return;
            }
        }
    }
};

class SubprotoCoroServer : public qb::io::use<SubprotoCoroServer>::tcp::server<SubprotoCoroSession> {
public:
    void
    on(IOSession &) {}
};

// ---------------------------------------------------------------------------
// Server whose handshake hook refuses the upgrade with a 403 response.
// ---------------------------------------------------------------------------

class RejectingCoroServer;

class RejectingCoroSession : public qb::http::ws::coro_session<RejectingCoroSession, RejectingCoroServer> {
public:
    using base = qb::http::ws::coro_session<RejectingCoroSession, RejectingCoroServer>;

    RejectingCoroSession(RejectingCoroServer &s)
        : base(s) {
        set_handshake_hook([](RejectingCoroSession &, qb::http::Request &, qb::http::Response &res) {
            res.status() = qb::http::status::FORBIDDEN;
            res.body()   = "not allowed";
            return false;
        });
    }

    qb::io::async::task<void>
    run() {
        co_return; // Never reached — handshake is rejected.
    }
};

class RejectingCoroServer : public qb::io::use<RejectingCoroServer>::tcp::server<RejectingCoroSession> {
public:
    void
    on(IOSession &) {}
};

// ---------------------------------------------------------------------------
// Servers whose handshake hook refuses WITHOUT choosing an error status: it
// returns false on the scratch response as constructed (whose status is 200),
// it throws, it marks the refusal 101 or 200, or it redirects (a 3xx the base
// must keep). Huly QB-610.
// ---------------------------------------------------------------------------

enum class Refusal { LeavesStatus, Throws, ThrowsAnInt, HasNoMemory, Claims101, Claims200, Redirects };

template <Refusal R>
class RefusingCoroServer;

template <Refusal R>
class RefusingCoroSession : public qb::http::ws::coro_session<RefusingCoroSession<R>, RefusingCoroServer<R>> {
public:
    using base = qb::http::ws::coro_session<RefusingCoroSession<R>, RefusingCoroServer<R>>;

    explicit RefusingCoroSession(RefusingCoroServer<R> &s)
        : base(s) {
        this->set_handshake_hook([](RefusingCoroSession &, qb::http::Request &, qb::http::Response &res) -> bool {
            if constexpr (R == Refusal::Throws) {
                throw std::runtime_error("handshake hook failure");
            } else if constexpr (R == Refusal::ThrowsAnInt) {
                throw 1;
            } else if constexpr (R == Refusal::HasNoMemory) {
                throw std::bad_alloc();
            } else if constexpr (R == Refusal::Claims101) {
                res.status() = qb::http::status::SWITCHING_PROTOCOLS;
            } else if constexpr (R == Refusal::Claims200) {
                res.status() = qb::http::status::OK;
            } else if constexpr (R == Refusal::Redirects) {
                res.status() = qb::http::status::TEMPORARY_REDIRECT;
                res.set_header("Location", "/elsewhere");
            }
            return false;
        });
    }

    qb::io::async::task<void>
    run() {
        co_return; // Never reached — handshake is rejected.
    }
};

template <Refusal R>
class RefusingCoroServer : public qb::io::use<RefusingCoroServer<R>>::tcp::template server<RefusingCoroSession<R>> {};

// ---------------------------------------------------------------------------
// Servers whose handshake hook is replaced where the program's code runs for it: from inside its own call, or from the
// end of the hook another one replaces. Huly QB-1284.
// ---------------------------------------------------------------------------

enum class Replaced { UnderItsCall, ByAnEnd, Never };

template <Replaced R>
class ReplacedHookServer;

template <Replaced R>
class ReplacedHookSession : public qb::http::ws::coro_session<ReplacedHookSession<R>, ReplacedHookServer<R>> {
    // A hook that refuses the upgrade with @p status, and says why with what its closure holds.
    auto
    refuses(qb::http::Status status, std::function<void()> first = {}) {
        return [status, first = std::move(first), why = std::string(200, 'x')](ReplacedHookSession &, qb::http::Request &,
                                                                               qb::http::Response &res) {
            if (first)
                first();
            res.status() = status;
            res.body()   = why;
            return false;
        };
    }

    struct SetsAnother {
        ReplacedHookSession &session;
        ~SetsAnother() {
            session.set_handshake_hook(session.refuses(qb::http::status::FORBIDDEN));
        }
    };

    struct Refuses {
        std::string why;
        bool
        operator()(ReplacedHookSession &, qb::http::Request &, qb::http::Response &res) const {
            res.status() = qb::http::status::FORBIDDEN;
            res.body()   = why;
            return false;
        }
    } _own;

public:
    using base = qb::http::ws::coro_session<ReplacedHookSession<R>, ReplacedHookServer<R>>;

    explicit ReplacedHookSession(ReplacedHookServer<R> &s)
        : base(s) {
        if constexpr (R == Replaced::UnderItsCall) {
            this->set_handshake_hook(refuses(qb::http::status::FORBIDDEN, [this] {
                this->set_handshake_hook(refuses(qb::http::status::CONFLICT)); // for a next upgrade: this one goes on
            }));
        } else if constexpr (R == Replaced::Never) { // the session's own object, shared
            this->set_handshake_hook(std::ref(_own));
            _own.why = std::string(200, 'x');
        } else {
            this->set_handshake_hook([held = std::make_shared<SetsAnother>(*this)](ReplacedHookSession &, qb::http::Request &,
                                                                                   qb::http::Response &) { return true; });
            this->set_handshake_hook(refuses(qb::http::status::CONFLICT)); // the end of the first sets the one that stays
        }
    }

    qb::io::async::task<void>
    run() {
        co_return; // Never reached — handshake is rejected.
    }
};

template <Replaced R>
class ReplacedHookServer : public qb::io::use<ReplacedHookServer<R>>::tcp::template server<ReplacedHookSession<R>> {};

// The raw response of a @p Server to one upgrade request.
template <typename Server>
std::string
upgrade_response() {
    WsServerThread<Server> server{0};
    qb::io::tcp::socket    sock;
    if (sock.connect(qb::io::uri{"tcp://localhost:" + std::to_string(server.port)}) != 0) {
        ADD_FAILURE() << "could not connect to the refusing server";
        return {};
    }
    (void) sock.set_nonblocking(true);
    const std::string request = "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    sock.write(request.data(), request.size());
    std::string response = read_http_response(sock);
    sock.close();
    return response;
}

template <Refusal R>
std::string
refused_upgrade_response() {
    return upgrade_response<RefusingCoroServer<R>>();
}

// ---------------------------------------------------------------------------
// Server that, after the first message, initiates a graceful close via the
// coroutine API (`co_await close_async(status, reason)`).
// ---------------------------------------------------------------------------

class ClosingCoroServer;

class ClosingCoroSession : public qb::http::ws::coro_session<ClosingCoroSession, ClosingCoroServer> {
public:
    using base = qb::http::ws::coro_session<ClosingCoroSession, ClosingCoroServer>;
    using base::base;

    qb::io::async::task<void>
    run() {
        auto frame = co_await this->next_frame();
        if (frame.kind != qb::http::ws::IncomingFrame::Kind::Message) {
            co_return;
        }
        auto res = co_await this->close_async(qb::http::ws::CloseStatus::GoingAway, "session over");
        (void) res;
    }
};

class ClosingCoroServer : public qb::io::use<ClosingCoroServer>::tcp::server<ClosingCoroSession> {
public:
    void
    on(IOSession &) {}
};

// ---------------------------------------------------------------------------
// Test fixture.
// ---------------------------------------------------------------------------

class WsCoroServer : public ::testing::Test {
protected:
    void
    SetUp() override {
        qb::io::async::init();
    }

    void
    TearDown() override {
        if (qb::io::async::listener::current.has_coro_scheduler()) {
            qb::io::async::run_for(5ms);
            qb::io::async::listener::current.reset_coro_scheduler();
        }
        qb::io::async::listener::current.clear();
    }
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

TEST_F(WsCoroServer, CoroEchoRoundTrip) {
    WsServerThread<EchoCoroServer> server{0};
    const std::string              url = "ws://localhost:" + std::to_string(server.port) + "/";

    auto scenario = [&]() -> qb::io::async::task<std::string> {
        qb::http::ws::coro_client ws;
        auto                      c = co_await ws.connect(std::string_view{url});
        EXPECT_TRUE(c.ok);
        if (!c.ok)
            co_return std::string{};

        qb::http::ws::MessageText msg;
        msg << "echo-me";
        ws << msg;

        auto frame = co_await ws.receive();
        EXPECT_EQ(frame.kind, qb::http::ws::IncomingFrame::Kind::Message);
        EXPECT_TRUE(frame.is_text);
        co_return frame.payload;
    };

    EXPECT_EQ(qb::http::ws::run_sync(scenario()), "echo-me");
}

TEST_F(WsCoroServer, CoroBinaryIsDistinguished) {
    WsServerThread<EchoCoroServer> server{0};
    const std::string              url = "ws://localhost:" + std::to_string(server.port) + "/";

    auto scenario = [&]() -> qb::io::async::task<bool> {
        qb::http::ws::coro_client ws;
        auto                      c = co_await ws.connect(std::string_view{url});
        EXPECT_TRUE(c.ok);
        if (!c.ok)
            co_return false;

        qb::http::ws::MessageBinary msg;
        const std::string           payload("\x00\x01\x02\x03bin", 7);
        msg << payload;
        ws << msg;

        auto frame = co_await ws.receive();
        EXPECT_EQ(frame.kind, qb::http::ws::IncomingFrame::Kind::Message);
        EXPECT_FALSE(frame.is_text);
        EXPECT_EQ(frame.payload, payload);
        co_return frame.payload == payload && !frame.is_text;
    };

    EXPECT_TRUE(qb::http::ws::run_sync(scenario()));
}

TEST_F(WsCoroServer, CoroHandshakeHookAdvertisesSubprotocol) {
    WsServerThread<SubprotoCoroServer> server{0};
    const std::string                  url = "ws://localhost:" + std::to_string(server.port) + "/";

    struct Outcome {
        std::string echoed;
        std::string negotiated;
    };

    auto scenario = [&]() -> qb::io::async::task<Outcome> {
        qb::http::ws::coro_client ws;
        ws.set_subprotocols({"chat.v1", "chat.v2"});

        auto c = co_await ws.connect(std::string_view{url});
        EXPECT_TRUE(c.ok);
        if (!c.ok)
            co_return Outcome{};

        qb::http::ws::MessageText msg;
        msg << "hello";
        ws << msg;

        auto frame = co_await ws.receive();
        EXPECT_EQ(frame.kind, qb::http::ws::IncomingFrame::Kind::Message);
        co_return Outcome{frame.payload, std::string(ws.negotiated_subprotocol())};
    };

    const auto out = qb::http::ws::run_sync(scenario());
    EXPECT_EQ(out.echoed, "ok:hello");
    EXPECT_EQ(out.negotiated, "chat.v2");
}

// Server advertises no subprotocol when the client didn't offer one —
// `negotiated_subprotocol()` must stay empty. Regression guard against
// accidental header leakage.
TEST_F(WsCoroServer, CoroNegotiatedSubprotocolEmptyWhenNoOffer) {
    WsServerThread<EchoCoroServer> server{0};
    const std::string              url = "ws://localhost:" + std::to_string(server.port) + "/";

    auto scenario = [&]() -> qb::io::async::task<std::string> {
        qb::http::ws::coro_client ws;
        auto                      c = co_await ws.connect(std::string_view{url});
        EXPECT_TRUE(c.ok);
        co_return std::string(ws.negotiated_subprotocol());
    };

    EXPECT_TRUE(qb::http::ws::run_sync(scenario()).empty());
}

TEST_F(WsCoroServer, CoroHandshakeHookRejectsUpgrade) {
    WsServerThread<RejectingCoroServer> server{0};
    const std::string                   url = "ws://localhost:" + std::to_string(server.port) + "/";

    auto scenario = [&]() -> qb::io::async::task<bool> {
        qb::http::ws::coro_client ws;
        auto                      c = co_await ws.connect(std::string_view{url});
        co_return c.ok;
    };

    EXPECT_FALSE(qb::http::ws::run_sync(scenario()));
}

TEST_F(WsCoroServer, CoroHandshakeHookRejectsWithHttpResponse) {
    WsServerThread<RejectingCoroServer> server{0};

    qb::io::tcp::socket sock;
    ASSERT_EQ(sock.connect(qb::io::uri{"tcp://localhost:" + std::to_string(server.port)}), 0);
    (void) sock.set_nonblocking(true);

    const std::string request = "GET /ws HTTP/1.1\r\n"
                                "Host: localhost:"
                                + std::to_string(server.port)
                                + "\r\n"
                                  "Upgrade: websocket\r\n"
                                  "Connection: Upgrade\r\n"
                                  "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                                  "Sec-WebSocket-Version: 13\r\n"
                                  "\r\n";
    sock.write(request.data(), static_cast<int>(request.size()));

    const std::string response = read_http_response(sock);
    EXPECT_NE(response.find("403"), std::string::npos) << response;
    EXPECT_NE(response.find("not allowed"), std::string::npos) << response;
    EXPECT_EQ(response.find("101"), std::string::npos) << response;
    sock.close();
}

// A refused upgrade is answered with an error, never with the 200 the scratch response starts with
// (Huly QB-610). RFC 6455 section 4.2.2 has a server that declines the handshake answer with an
// error status such as 400 or 403, and a redirect (3xx) is how a server sends the client elsewhere
// (section 4.1). The base keeps a status of 300 or more as the hook set it, and answers 400 Bad
// Request for anything below: a hook that returned false without a status, one that threw, and one
// that claimed 101 or 200 on a refusal. The 403 the hook chooses is the test above.
TEST_F(WsCoroServer, CoroHandshakeRefusalWithoutAnErrorStatusAnswers400) {
    // The status code of the status line ("HTTP/1.1 400 ..."); the reason phrase is not the contract.
    const auto status_of = [](std::string const &response) {
        return response.substr(0, 12);
    };

    EXPECT_EQ(status_of(refused_upgrade_response<Refusal::LeavesStatus>()), "HTTP/1.1 400");
    EXPECT_EQ(status_of(refused_upgrade_response<Refusal::Throws>()), "HTTP/1.1 400");
    EXPECT_EQ(status_of(refused_upgrade_response<Refusal::ThrowsAnInt>()), "HTTP/1.1 400");
    EXPECT_EQ(status_of(refused_upgrade_response<Refusal::HasNoMemory>()), "HTTP/1.1 503"); // nothing is wrong with the request
    EXPECT_EQ(status_of(refused_upgrade_response<Refusal::Claims101>()), "HTTP/1.1 400");
    EXPECT_EQ(status_of(refused_upgrade_response<Refusal::Claims200>()), "HTTP/1.1 400");

    std::string redirect = refused_upgrade_response<Refusal::Redirects>();
    EXPECT_EQ(status_of(redirect), "HTTP/1.1 307") << redirect;
    std::transform(redirect.begin(), redirect.end(), redirect.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    EXPECT_NE(redirect.find("location: /elsewhere"), std::string::npos) << redirect;
}

// A hook that sets another in its own place ends once its call has returned; one set from the end of the hook another
// replaces is the one the session keeps (Huly QB-1284).
TEST_F(WsCoroServer, AHandshakeHookReplacedUnderItsCallOrByAnEndIsNeitherReadNorLost) {
    for (auto const &response :
         {upgrade_response<ReplacedHookServer<Replaced::UnderItsCall>>(), upgrade_response<ReplacedHookServer<Replaced::ByAnEnd>>(),
          upgrade_response<ReplacedHookServer<Replaced::Never>>()}) {
        EXPECT_EQ(response.substr(0, 12), "HTTP/1.1 403") << response;
        EXPECT_NE(response.find(std::string(200, 'x')), std::string::npos) << response;
    }
}

TEST_F(WsCoroServer, CoroSessionClosesGracefully) {
    WsServerThread<ClosingCoroServer> server{0};
    const std::string                 url = "ws://localhost:" + std::to_string(server.port) + "/";

    auto scenario = [&]() -> qb::io::async::task<qb::http::ws::IncomingFrame> {
        qb::http::ws::coro_client ws;
        auto                      c = co_await ws.connect(std::string_view{url});
        EXPECT_TRUE(c.ok);
        if (!c.ok)
            co_return qb::http::ws::IncomingFrame{};

        qb::http::ws::MessageText msg;
        msg << "trigger-close";
        ws << msg;

        // The server replies with a Close frame carrying the exact code/reason.
        // A spurious Disconnect is the only documented fallback (transport
        // yanked while the Close is in flight).
        co_return co_await ws.receive();
    };

    const auto frame = qb::http::ws::run_sync(scenario());
    ASSERT_TRUE(frame.kind == qb::http::ws::IncomingFrame::Kind::Close || frame.kind == qb::http::ws::IncomingFrame::Kind::Disconnected)
        << "unexpected frame kind " << static_cast<int>(frame.kind);
    // The expected path is a clean Close with the server's exact code + reason.
    // We assert it whenever it is the (overwhelmingly common) outcome, and only
    // tolerate Disconnected as the documented transport-drop fallback.
    if (frame.kind == qb::http::ws::IncomingFrame::Kind::Close) {
        EXPECT_EQ(frame.close_code, static_cast<std::uint16_t>(qb::http::ws::CloseStatus::GoingAway));
        EXPECT_EQ(frame.close_reason, "session over");
    }
}

// QB-514, server side: use the existing named coroutine session fixture and
// its public frame sink, with a task which actually owns the suspended frame.
TEST_F(WsCoroServer, AbandonedNextFrameReleasesOnlyItsOwnConsumerSlot) {
    EchoCoroServer  server;
    EchoCoroSession session(server);
    int             resumed = 0;
    auto            receive = [&]() -> qb::io::async::task<qb::http::ws::IncomingFrame> {
        auto frame = co_await session.next_frame();
        ++resumed;
        co_return frame;
    };
    {
        auto abandoned = receive();
        abandoned.handle().resume();
        ASSERT_FALSE(abandoned.handle().done());
    }
    auto replacement = receive();
    replacement.handle().resume();
    ASSERT_FALSE(replacement.handle().done());
    qb::http::ws::MessageText message;
    message << "server-replacement";
    session.on(EchoCoroSession::WS_Protocol::message{message.size(), message.data().cbegin(), message});
    for (int turn = 0; turn != 16 && !replacement.handle().done(); ++turn)
        qb::io::async::run(EVRUN_NOWAIT);
    ASSERT_TRUE(replacement.handle().done());
    EXPECT_EQ(replacement.await_resume().payload, "server-replacement");
    EXPECT_EQ(resumed, 1);

    // A completed predecessor's awaiter is destroyed only after the next
    // consumer has reserved the slot. Its token cannot release that consumer.
    auto preceding = receive();
    preceding.handle().resume();
    ASSERT_FALSE(preceding.handle().done());
    qb::http::ws::MessageText preceding_message;
    preceding_message << "server-preceding";
    session.on(EchoCoroSession::WS_Protocol::message{preceding_message.size(), preceding_message.data().cbegin(), preceding_message});
    auto next = receive();
    next.handle().resume();
    ASSERT_FALSE(next.handle().done());
    for (int turn = 0; turn != 16 && !preceding.handle().done(); ++turn)
        qb::io::async::run(EVRUN_NOWAIT);
    ASSERT_TRUE(preceding.handle().done());
    EXPECT_EQ(preceding.await_resume().payload, "server-preceding");
    EXPECT_FALSE(next.handle().done());
    qb::http::ws::MessageText next_message;
    next_message << "server-next";
    session.on(EchoCoroSession::WS_Protocol::message{next_message.size(), next_message.data().cbegin(), next_message});
    for (int turn = 0; turn != 16 && !next.handle().done(); ++turn)
        qb::io::async::run(EVRUN_NOWAIT);
    ASSERT_TRUE(next.handle().done());
    EXPECT_EQ(next.await_resume().payload, "server-next");
    EXPECT_EQ(resumed, 3);
}

TEST_F(WsCoroServer, FrameAfterAbandonedNextFrameIsAvailableToTheNextConsumer) {
    EchoCoroServer  server;
    EchoCoroSession session(server);
    auto            receive = [&]() -> qb::io::async::task<qb::http::ws::IncomingFrame> {
        co_return co_await session.next_frame();
    };
    {
        auto abandoned = receive();
        abandoned.handle().resume();
        ASSERT_FALSE(abandoned.handle().done());
    }
    qb::http::ws::MessageText message;
    message << "server-buffered";
    session.on(EchoCoroSession::WS_Protocol::message{message.size(), message.data().cbegin(), message});
    auto replacement = receive();
    replacement.handle().resume();
    for (int turn = 0; turn != 16 && !replacement.handle().done(); ++turn)
        qb::io::async::run(EVRUN_NOWAIT);
    ASSERT_TRUE(replacement.handle().done()) << "a dead receiver must not consume the frame";
    EXPECT_EQ(replacement.await_resume().payload, "server-buffered");
}

// QB-515: a rejected close must neither reserve completion nor suppress a
// peer-initiated Close echo. Both code and UTF-8 validation precede publication.
TEST_F(WsCoroServer, RejectedCloseDoesNotSuppressThePeerCloseEcho) {
    using Status = qb::http::ws::CloseStatus;
    for (bool bad_code : {true, false}) {
        EchoCoroServer  server;
        EchoCoroSession session(server);
        bool            rejected = false;
        auto            reject   = [&]() -> qb::io::async::task<void> {
            try {
                (void) co_await session.close_async(bad_code ? static_cast<Status>(1005u) : Status::Normal,
                                                    bad_code ? std::string_view{"invalid code"} : std::string_view{"\xED\xA0\x80", 3});
            } catch (const std::invalid_argument &) {
                rejected = true;
            }
        };
        auto rejected_task = reject();
        rejected_task.handle().resume();
        ASSERT_TRUE(rejected_task.handle().done());
        ASSERT_NO_THROW(rejected_task.await_resume());
        ASSERT_TRUE(rejected);
        ASSERT_EQ(session.out().size(), 0u);
        qb::http::ws::MessageClose peer(Status::Normal, "peer");
        session.on(EchoCoroSession::WS_Protocol::close{peer.size(), peer.data().cbegin(), peer});
        EXPECT_EQ(session.out().size(), 2u + peer.size()) << "the rejected local close sent no frame, so the peer Close needs an echo";
    }
}

TEST_F(WsCoroServer, RejectedCloseAllowsAValidCloseOnTheSameSession) {
    EchoCoroServer  server;
    EchoCoroSession session(server);
    using Status   = qb::http::ws::CloseStatus;
    bool rejected  = false;
    bool completed = false;
    auto scenario  = [&]() -> qb::io::async::task<void> {
        try {
            (void) co_await session.close_async(static_cast<Status>(1005u));
        } catch (const std::invalid_argument &) {
            rejected = true;
        }
        completed = (co_await session.close_async(Status::Normal, "valid")).ok;
    };
    auto task = scenario();
    task.handle().resume();
    ASSERT_TRUE(rejected);
    ASSERT_FALSE(task.handle().done()) << "the refused close must not leave a completion slot";
    const auto queued_bytes = session.out().size();
    ASSERT_GT(queued_bytes, 0u);
    qb::http::ws::MessageClose peer(Status::Normal, "valid");
    session.on(EchoCoroSession::WS_Protocol::close{peer.size(), peer.data().cbegin(), peer});
    EXPECT_EQ(session.out().size(), queued_bytes) << "the peer's Close must not enqueue a second Close";
    // The session's Close leaves (the transport wrote it): a close is clean once it has, not before (Huly QB-1284).
    session.out().reset();
    session.on(qb::io::async::event::eos{});
    for (int turn = 0; turn != 16 && !task.handle().done(); ++turn)
        qb::io::async::run(EVRUN_NOWAIT);
    ASSERT_TRUE(task.handle().done());
    EXPECT_NO_THROW(task.await_resume());
    EXPECT_TRUE(completed);
}

TEST_F(WsCoroServer, ARealConcurrentNextFrameIsStillRejected) {
    EchoCoroServer  server;
    EchoCoroSession session(server);
    auto            receive = [&]() -> qb::io::async::task<qb::http::ws::IncomingFrame> {
        co_return co_await session.next_frame();
    };
    auto first = receive();
    first.handle().resume();
    ASSERT_FALSE(first.handle().done());
    auto second = receive();
    second.handle().resume();
    ASSERT_TRUE(second.handle().done());
    EXPECT_THROW((void) second.await_resume(), std::logic_error);
    qb::http::ws::MessageText message;
    message << "server-first";
    session.on(EchoCoroSession::WS_Protocol::message{message.size(), message.data().cbegin(), message});
    for (int turn = 0; turn != 16 && !first.handle().done(); ++turn)
        qb::io::async::run(EVRUN_NOWAIT);
    ASSERT_TRUE(first.handle().done());
    EXPECT_EQ(first.await_resume().payload, "server-first");
}

TEST_F(WsCoroServer, AbandonedCloseAllowsAReplacementButRejectsAConcurrentClose) {
    EchoCoroServer  server;
    EchoCoroSession session(server);
    auto            close = [&]() -> qb::io::async::task<qb::http::ws::CloseResult> {
        co_return co_await session.close_async(qb::http::ws::CloseStatus::Normal, "valid");
    };
    {
        auto abandoned = close();
        abandoned.handle().resume();
        ASSERT_FALSE(abandoned.handle().done());
    }
    auto replacement = close();
    replacement.handle().resume();
    ASSERT_FALSE(replacement.handle().done()) << "an abandoned Close must not reserve the completion slot";
    auto concurrent = close();
    concurrent.handle().resume();
    ASSERT_TRUE(concurrent.handle().done());
    EXPECT_THROW((void) concurrent.await_resume(), std::logic_error);
    const auto                 queued_bytes = session.out().size();
    qb::http::ws::MessageClose peer(qb::http::ws::CloseStatus::Normal, "valid");
    session.on(EchoCoroSession::WS_Protocol::close{peer.size(), peer.data().cbegin(), peer});
    EXPECT_EQ(session.out().size(), queued_bytes) << "the peer's Close must not enqueue a second Close";
    // The session's Close leaves (the transport wrote it): a close is clean once it has, not before (Huly QB-1284).
    session.out().reset();
    session.on(qb::io::async::event::eos{});
    for (int turn = 0; turn != 16 && !replacement.handle().done(); ++turn)
        qb::io::async::run(EVRUN_NOWAIT);
    ASSERT_TRUE(replacement.handle().done());
    EXPECT_TRUE(replacement.await_resume().ok);
}

// Install the real protocol without accept_upgrade() spawning EchoCoroSession::run():
// these owner tests drive their own next_frame/close_async task on the same loop.
EchoCoroSession::WS_Protocol *
install_close_probe_protocol(EchoCoroSession &session) {
    qb::http::WebSocketRequest request("dGhlIHNhbXBsZSBub25jZQ==");
    request.upgrade = true;
    request.uri()   = qb::io::uri("/ws");
    qb::http::Response response;
    return session.switch_protocol<EchoCoroSession::WS_Protocol>(session, request, response);
}

// The Close completion is queued by http_completion, not resumed inline. Its
// actual scheduler continuation may request close_async() again to await teardown.
TEST_F(WsCoroServer, CloseConsumerWaitsWithoutPublishingAnotherClose) {
    for (const bool server_drains : {false, true}) {
        SCOPED_TRACE(server_drains);
        EchoCoroServer  server;
        EchoCoroSession session(server);
        auto           *protocol = install_close_probe_protocol(session);
        ASSERT_NE(protocol, nullptr);
        ASSERT_EQ(session.out().size(), 0u);

        qb::http::ws::IncomingFrame received;
        qb::http::ws::IncomingFrame after_close;
        int                         close_frames = 0;
        int                         completions  = 0;
        bool                        close_ok     = false;
        bool                        close_clean  = false;
        auto                        consume      = [&]() -> qb::io::async::task<void> {
            received = co_await session.next_frame();
            ++close_frames;
            const auto result = co_await session.close_async(qb::http::ws::CloseStatus::Normal, "wait for teardown");
            close_ok          = result.ok;
            close_clean       = result.clean;
            ++completions;
            after_close = co_await session.next_frame();
        };
        auto task = consume();
        task.handle().resume();
        ASSERT_FALSE(task.handle().done());

        if (server_drains) {
            protocol->begin_server_drain();
            ASSERT_TRUE(protocol->server_draining());
        }
        const std::string drain_wire(session.out().cbegin(), session.out().size());
        if (server_drains) {
            ASSERT_EQ(qb::http::test::extract_close_code(drain_wire), 1001);
        }

        qb::http::ws::MessageClose peer(qb::http::ws::CloseStatus::GoingAway, "peer acknowledgement");
        session.on(EchoCoroSession::WS_Protocol::close{peer.size(), peer.data().cbegin(), peer});
        const std::string close_wire(session.out().cbegin(), session.out().size());
        if (server_drains) {
            EXPECT_EQ(close_wire, drain_wire) << "the acknowledgement must not enqueue a second Close";
        } else {
            EXPECT_EQ(close_wire.size(), 2u + peer.size());
            EXPECT_EQ(qb::http::test::extract_close_code(close_wire), 1001);
        }
        EXPECT_EQ(close_frames, 0) << "http_completion schedules the consumer; it does not resume it inline";
        for (int turn = 0; turn != 16 && close_frames == 0; ++turn)
            qb::io::async::coro_scheduler().run_ready();
        ASSERT_EQ(close_frames, 1);
        EXPECT_EQ(received.kind, qb::http::ws::IncomingFrame::Kind::Close);
        EXPECT_EQ(received.close_code, 1001);
        EXPECT_EQ(received.close_reason, "peer acknowledgement");
        EXPECT_FALSE(task.handle().done());
        EXPECT_EQ(completions, 0);
        EXPECT_EQ(std::string(session.out().cbegin(), session.out().size()), close_wire)
            << "close_async after the Close notification must only wait, never republish Close";

        session.out().reset(); // the transport wrote the session's Close, then the end comes: no error, the server draining
        session.on(qb::io::async::event::disconnected{static_cast<int>(qb::http::DisconnectedReason::ServerDraining)});
        for (int turn = 0; turn != 16 && !task.handle().done(); ++turn)
            qb::io::async::coro_scheduler().run_ready();
        ASSERT_TRUE(task.handle().done());
        EXPECT_NO_THROW(task.await_resume());
        EXPECT_TRUE(close_ok);
        EXPECT_TRUE(close_clean)
            << "the peer's Close frame came before the end, and the session's left: a clean close (RFC 6455 §7.1.4, QB-1284)";
        EXPECT_EQ(completions, 1);
        EXPECT_EQ(close_frames, 1);
        EXPECT_EQ(after_close.kind, qb::http::ws::IncomingFrame::Kind::Disconnected);
        EXPECT_EQ(session.out().size(), 0u) << "a Close was published after the end";
    }
}

// A server-side close_async() says whether the close was clean (Huly QB-1284): the peer's Close frame answering it
// completes it clean; a transport that ends with no Close frame completes it, not clean.
TEST_F(WsCoroServer, ACloseThePeersCloseFrameAnswersIsCleanAndOneTheTransportEndsIsNot) {
    for (const bool peer_answers : {true, false}) {
        SCOPED_TRACE(peer_answers);
        EchoCoroServer  server;
        EchoCoroSession session(server);
        auto           *protocol = install_close_probe_protocol(session);
        ASSERT_NE(protocol, nullptr);
        std::optional<qb::http::ws::CloseResult> result;
        auto                                     close = [&]() -> qb::io::async::task<void> {
            result = co_await session.close_async(qb::http::ws::CloseStatus::Normal, "bye");
        };
        auto task = close();
        task.handle().resume();
        ASSERT_FALSE(result.has_value()) << "the close completed before any answer";
        if (peer_answers) {
            session.out().reset(); // the session's Close left: the peer's answers it (Huly QB-1284)
            qb::http::ws::MessageClose peer(qb::http::ws::CloseStatus::Normal, "bye too");
            session.on(EchoCoroSession::WS_Protocol::close{peer.size(), peer.data().cbegin(), peer});
        } else {
            session.on(qb::io::async::event::disconnected{0, std::error_code(ECONNRESET, std::system_category())});
        }
        for (int turn = 0; turn != 16 && !result.has_value(); ++turn)
            qb::io::async::coro_scheduler().run_ready();
        ASSERT_TRUE(result.has_value()) << "the close never completed";
        EXPECT_TRUE(result->ok);
        EXPECT_EQ(result->clean, peer_answers);
        if (peer_answers)
            session.on(qb::io::async::event::disconnected{0});
        for (int turn = 0; turn != 16 && !task.handle().done(); ++turn)
            qb::io::async::coro_scheduler().run_ready();
    }
}

// The peer's Close received, and the session's echo never written -- still in its output when the transport ends under
// it, failed or with no error (the application's own end): no closing handshake (RFC 6455 §7.1.4), `ok` and not
// `clean`; the same echo written -- the output drained --, then an end with no error, is a clean close (Huly QB-1284).
TEST_F(WsCoroServer, APeersCloseWhoseEchoTheTransportFailsUnderIsNoCleanClose) {
    enum class End { failed, no_error_unwritten, no_error_written };
    for (const End end : {End::failed, End::no_error_unwritten, End::no_error_written}) {
        SCOPED_TRACE(static_cast<int>(end));
        const bool      failed = end != End::no_error_written; // the echo never left
        EchoCoroServer  server;
        EchoCoroSession session(server);
        auto           *protocol = install_close_probe_protocol(session);
        ASSERT_NE(protocol, nullptr);
        qb::http::ws::MessageClose peer(qb::http::ws::CloseStatus::Normal, "bye");
        session.on(EchoCoroSession::WS_Protocol::close{peer.size(), peer.data().cbegin(), peer});
        ASSERT_NE(session.out().size(), 0u) << "the case proves nothing: the session's echo is not queued";
        if (end == End::failed)
            session.on(qb::io::async::event::disconnected{0, std::error_code(ECONNRESET, std::system_category())});
        else {
            if (end == End::no_error_written)
                session.out().reset(); // the transport wrote the echo
            session.on(qb::io::async::event::disconnected{0});
        }
        std::optional<qb::http::ws::CloseResult> result;
        auto                                     close = [&]() -> qb::io::async::task<void> {
            result = co_await session.close_async(qb::http::ws::CloseStatus::Normal, "after the end");
        };
        auto task = close();
        task.handle().resume();
        for (int turn = 0; turn != 16 && !result.has_value(); ++turn)
            qb::io::async::coro_scheduler().run_ready();
        ASSERT_TRUE(result.has_value()) << "close_async() after the end never answered";
        EXPECT_TRUE(result->ok);
        EXPECT_EQ(result->clean, !failed) << "the echo of the peer's Close is " << (failed ? "unwritten" : "written");
    }
}

// A close_async() the peer's own Close finds with the session's Close still queued (the peer has read nothing of it)
// waits: `clean` once the output drains (the transport wrote it), not `clean` when the transport fails first -- and a
// close_async() asked after the end answers the same (Huly QB-1284). It answered `clean` at the peer's Close.
// The drain's event (qb-io's eos) is told by hand, here and below: through a real transport none can single it out.
// After the peer's Close the WebSocket protocol is no longer ok, and qb-io ends the transport right after this side's
// output drains: that end judges the close too, and gives the same `clean` -- with or without the eos the session
// forwards, as the client's twin measured (ws.h, at the forwarding).
TEST_F(WsCoroServer, ACloseThePeersOwnCloseFindsUnwrittenIsCleanOnlyOnceItLeaves) {
    for (const bool drained : {true, false}) {
        SCOPED_TRACE(drained ? "the output drains" : "the transport fails first");
        EchoCoroServer  server;
        EchoCoroSession session(server);
        auto           *protocol = install_close_probe_protocol(session);
        ASSERT_NE(protocol, nullptr);
        std::optional<qb::http::ws::CloseResult> result;
        auto                                     close = [&]() -> qb::io::async::task<void> {
            result = co_await session.close_async(qb::http::ws::CloseStatus::Normal, "bye");
        };
        auto task = close();
        task.handle().resume();
        ASSERT_NE(session.out().size(), 0u) << "the case proves nothing: the session's Close is not queued";
        qb::http::ws::MessageClose peer(qb::http::ws::CloseStatus::Normal, "my own");
        session.on(EchoCoroSession::WS_Protocol::close{peer.size(), peer.data().cbegin(), peer});
        for (int turn = 0; turn != 16 && !result.has_value(); ++turn)
            qb::io::async::coro_scheduler().run_ready();
        EXPECT_FALSE(result.has_value()) << "told at the peer's Close with the session's own still queued";
        if (drained) {
            session.out().reset();
            session.on(qb::io::async::event::eos{});
        } else {
            session.on(qb::io::async::event::disconnected{0, std::error_code(ECONNRESET, std::system_category())});
        }
        for (int turn = 0; turn != 16 && !result.has_value(); ++turn)
            qb::io::async::coro_scheduler().run_ready();
        ASSERT_TRUE(result.has_value()) << "the close never completed";
        EXPECT_TRUE(result->ok);
        EXPECT_EQ(result->clean, drained);
        if (drained)
            session.on(qb::io::async::event::disconnected{0});
        for (int turn = 0; turn != 16 && !task.handle().done(); ++turn)
            qb::io::async::coro_scheduler().run_ready();
        std::optional<qb::http::ws::CloseResult> again;
        auto                                     ask = [&]() -> qb::io::async::task<void> {
            again = co_await session.close_async(qb::http::ws::CloseStatus::Normal, "after the end");
        };
        auto later = ask();
        later.handle().resume();
        for (int turn = 0; turn != 16 && !again.has_value(); ++turn)
            qb::io::async::coro_scheduler().run_ready();
        ASSERT_TRUE(again.has_value());
        EXPECT_EQ(again->clean, result->clean) << "two answers for one closing differ";
    }
}

// The same order, then the transport ends with NO error -- the application's own disconnect(), a server's close --
// while the session's Close is still queued: it never left, the waiter is told `ok` and not `clean`, and a later call
// agrees. It was told `clean`: unwritten output made an end not clean only when that end carried an error (Huly
// QB-1284).
TEST_F(WsCoroServer, ACloseThePeersOwnCloseFindsUnwrittenThenAnEndWithNoErrorIsNoCleanClose) {
    EchoCoroServer  server;
    EchoCoroSession session(server);
    auto           *protocol = install_close_probe_protocol(session);
    ASSERT_NE(protocol, nullptr);
    std::optional<qb::http::ws::CloseResult> result;
    auto                                     close = [&]() -> qb::io::async::task<void> {
        result = co_await session.close_async(qb::http::ws::CloseStatus::Normal, "bye");
    };
    auto task = close();
    task.handle().resume();
    ASSERT_NE(session.out().size(), 0u) << "the case proves nothing: the session's Close is not queued";
    qb::http::ws::MessageClose peer(qb::http::ws::CloseStatus::Normal, "my own");
    session.on(EchoCoroSession::WS_Protocol::close{peer.size(), peer.data().cbegin(), peer});
    for (int turn = 0; turn != 16 && !result.has_value(); ++turn)
        qb::io::async::coro_scheduler().run_ready();
    EXPECT_FALSE(result.has_value()) << "told at the peer's Close with the session's own still queued";
    ASSERT_NE(session.out().size(), 0u) << "the case proves nothing: the session's Close left";
    session.on(qb::io::async::event::disconnected{1}); // an end with no error code, the session's Close still queued
    for (int turn = 0; turn != 16 && !result.has_value(); ++turn)
        qb::io::async::coro_scheduler().run_ready();
    ASSERT_TRUE(result.has_value()) << "the close never completed";
    EXPECT_TRUE(result->ok);
    EXPECT_FALSE(result->clean) << "the session's Close never left (the transport ended first): no clean close";
    for (int turn = 0; turn != 16 && !task.handle().done(); ++turn)
        qb::io::async::coro_scheduler().run_ready();
    std::optional<qb::http::ws::CloseResult> again;
    auto                                     ask = [&]() -> qb::io::async::task<void> {
        again = co_await session.close_async(qb::http::ws::CloseStatus::Normal, "after the end");
    };
    auto later = ask();
    later.handle().resume();
    for (int turn = 0; turn != 16 && !again.has_value(); ++turn)
        qb::io::async::coro_scheduler().run_ready();
    ASSERT_TRUE(again.has_value());
    EXPECT_EQ(again->clean, result->clean) << "two answers for one closing differ";
}

TEST_F(WsCoroServer, CloseAwaiterDuringServerDrainWaitsForTheExistingHandshake) {
    EchoCoroServer  server;
    EchoCoroSession session(server);
    auto           *protocol = install_close_probe_protocol(session);
    ASSERT_NE(protocol, nullptr);
    ASSERT_EQ(session.out().size(), 0u);
    protocol->begin_server_drain();
    ASSERT_TRUE(protocol->server_draining());
    const std::string drain_wire(session.out().cbegin(), session.out().size());
    ASSERT_EQ(qb::http::test::extract_close_code(drain_wire), 1001);

    int  completions = 0;
    bool close_ok    = false;
    auto wait        = [&]() -> qb::io::async::task<void> {
        close_ok = (co_await session.close_async(qb::http::ws::CloseStatus::Normal, "wait for drain")).ok;
        ++completions;
    };
    auto task = wait();
    task.handle().resume();
    ASSERT_FALSE(task.handle().done());
    EXPECT_EQ(std::string(session.out().cbegin(), session.out().size()), drain_wire)
        << "the protocol already queued Close before the coroutine began waiting";

    qb::http::ws::MessageClose peer(qb::http::ws::CloseStatus::GoingAway, "drain acknowledged");
    session.on(EchoCoroSession::WS_Protocol::close{peer.size(), peer.data().cbegin(), peer});
    EXPECT_EQ(std::string(session.out().cbegin(), session.out().size()), drain_wire);
    session.out().reset(); // the drain's Close leaves: the close is clean once it has (Huly QB-1284)
    session.on(qb::io::async::event::eos{});
    for (int turn = 0; turn != 16 && !task.handle().done(); ++turn)
        qb::io::async::coro_scheduler().run_ready();
    ASSERT_TRUE(task.handle().done());
    EXPECT_NO_THROW(task.await_resume());
    EXPECT_TRUE(close_ok);
    EXPECT_EQ(completions, 1);
}

} // namespace ws_coro_server_test
