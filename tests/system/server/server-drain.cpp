/**
 * @file qbm/http/tests/system/server/server-drain.cpp
 * @brief The HTTP/1.1 server's drain(deadline) over real sockets (Huly QB-167).
 *
 * drain() closes the listener, closes the sessions that wait, answers the requests already received --
 * the last one `Connection: close` -- and reports, once, on the server's loop: `drained` when the last
 * HTTP session has closed, `deadline` when the deadline came first, after aborting what is still open.
 * Owned WebSocket sessions receive Close 1001 and keep the drain pending until closed or the deadline.
 *
 * The drain is started from a route, so it runs on the server's loop; the clients are raw sockets, so what
 * goes over the wire -- each answer, its `Connection` field, the close -- is what is asserted.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */

#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include <qb/io/async.h>
#include <qb/io/tcp/socket.h>

#include <qbm/http/http.h>

#include "../../shared/drain_question.h"
#include "../../shared/loopback_server.h"
#ifdef QB_HAS_SSL
#include "../../shared/ws_loopback.h"
#include "../timed_round.h"
#endif

using namespace std::chrono_literals;

namespace server_drain_test {

/// The stock session, which says whether it has read what a test sent it of a request: its protocol has begun a
/// message, and its input holds the octets sent -- or none, a chunked body's being released as they are read. A test
/// asks through `/reading`.
class TrackedSession;
using PlainServer = qb::http::Server<TrackedSession>;
/// The server's sessions, on its loop: each enters at its construction and leaves at its destruction.
std::vector<TrackedSession *> g_sessions;
class TrackedSession : public qb::http::use<TrackedSession>::session<PlainServer> {
public:
    using Base = qb::http::use<TrackedSession>::session<PlainServer>;
    explicit TrackedSession(PlainServer &server)
        : Base(server) {
        g_sessions.push_back(this);
    }
    ~TrackedSession() {
        g_sessions.erase(std::remove(g_sessions.begin(), g_sessions.end(), this), g_sessions.end());
    }
    [[nodiscard]] bool
    reading(std::size_t input) noexcept {
        const auto *const http = dynamic_cast<Base::Protocol const *>(this->protocol());
        return http && http->message_begun() && (this->in().size() == input || this->in().size() == 0);
    }
};
using PlainServerThread = qb::http::test::ServerThread<PlainServer>;
using PlainContext      = std::shared_ptr<qb::http::Context<TrackedSession>>;

/// What the drain reported: -1 before it ends, then the drain_outcome's value; how many times it ran.
std::atomic<int> g_outcome{-1};
std::atomic<int> g_reports{0};
/// The requests a test holds unanswered (their session keeps them; these only point at them), completed by a later
/// route -- all on the server's loop.
std::vector<std::weak_ptr<qb::http::Context<TrackedSession>>> g_held;
/// Sessions extracted from the server, as a WebSocket upgrade hands its connection to another actor: kept open.
std::vector<TrackedSession::transport_io_type> g_extracted;

void
reset_globals() {
    g_outcome = -1;
    g_reports = 0;
    g_held.clear();
    g_extracted.clear();
}

/// A raw client: what it sent is bytes, what it saw is bytes, and whether the server ended the connection.
class RawClient {
    qb::io::tcp::socket _sock;

public:
    std::string received;
    bool        connected = false;
    bool        closed    = false; ///< EOF or an error ended the read side

    explicit RawClient(std::uint16_t port) {
        connected = _sock.connect_v4("127.0.0.1", port) == 0;
        if (connected)
            (void) _sock.set_nonblocking(true);
    }

    void
    send(std::string const &bytes) {
        std::size_t off = 0;
        const auto  end = std::chrono::steady_clock::now() + 5s;
        while (off < bytes.size() && std::chrono::steady_clock::now() < end) {
            const int n = _sock.write(bytes.data() + off, bytes.size() - off);
            if (n > 0)
                off += static_cast<std::size_t>(n);
            else
                std::this_thread::sleep_for(1ms);
        }
    }

    /// Reads until @p done holds, the connection ends, or @p budget elapses.
    template <typename Pred>
    void
    read_until(Pred &&done, std::chrono::milliseconds budget = 30s) {
        char       buffer[4096];
        const auto end = std::chrono::steady_clock::now() + budget;
        while (!done() && !closed && std::chrono::steady_clock::now() < end) {
            const int got = _sock.read(buffer, sizeof(buffer));
            if (got > 0) {
                received.append(buffer, static_cast<std::size_t>(got));
                continue;
            }
            // tcp::socket::read() answers -1 at EOF too, with the error cleared to 0.
            const int error = got == 0 ? 0 : qb::io::socket::get_last_errno();
            if (error == 0 || !qb::io::socket::not_recv_error(error)) {
                closed = true;
                break;
            }
            std::this_thread::sleep_for(1ms);
        }
    }

    void
    read_to_close(std::chrono::milliseconds budget = 30s) {
        read_until([] { return false; }, budget);
    }

    [[nodiscard]] std::size_t
    responses() const {
        std::size_t n = 0;
        for (auto at = received.find("HTTP/1.1 "); at != std::string::npos; at = received.find("HTTP/1.1 ", at + 1))
            ++n;
        return n;
    }

    void
    close() {
        _sock.close();
    }

    qb::io::tcp::socket &
    socket() {
        return _sock;
    }
};

std::string
get(std::string const &target) {
    return "GET " + target + " HTTP/1.1\r\nHost: h\r\n\r\n";
}

/// Waits (from the test thread) until the drain reported.
bool
wait_for_report(std::chrono::milliseconds budget = 30s) {
    const auto end = std::chrono::steady_clock::now() + budget;
    while (g_reports.load() == 0 && std::chrono::steady_clock::now() < end)
        std::this_thread::sleep_for(1ms);
    return g_reports.load() != 0;
}

/// Asks the server, on a connection of its own, until a session other than the one that asks has read the @p input
/// octets a test sent it of a request (`/reading`). The state is the protocol's, read on the server's loop; nothing
/// here waits a fixed time.
bool
wait_for_a_request_being_read(std::uint16_t port, std::size_t input, std::chrono::milliseconds budget = 5000ms) {
    RawClient  probe(port);
    const auto end = std::chrono::steady_clock::now() + budget;
    bool       met = false;
    while (probe.connected && !probe.closed && !met && std::chrono::steady_clock::now() < end) {
        probe.received.clear();
        probe.send("GET /reading?input=" + std::to_string(input) + " HTTP/1.1\r\nHost: h\r\n\r\n");
        probe.read_until([&probe] { return probe.received.find("reading ") != std::string::npos; }, 1000ms);
        met = probe.received.find("reading 0") == std::string::npos && probe.received.find("reading ") != std::string::npos;
        if (!met)
            std::this_thread::sleep_for(1ms);
    }
    probe.close();
    return met;
}

/// A server whose routes start the drain and hold requests: `/ping` answers, `/hold` keeps its request
/// unanswered, `/up` answers the size of the body it was sent, `/reading?input=N` tells how many other sessions have read
/// the N octets a test sent them of a request, `/drain?ms=N` drains with an N ms deadline then answers, `/drain-release`
/// drains (60 s) then completes the held requests.
class DrainServer {
public:
    std::unique_ptr<PlainServerThread> thread;
    std::uint16_t                      port = 0;

    DrainServer() {
        reset_globals();
        thread = std::make_unique<PlainServerThread>(
            [] { return qb::http::make_server<TrackedSession>(); },
            [](PlainServer &srv) -> bool {
                srv.router().get("/ping", [](PlainContext ctx) { ctx->text("pong"); });
                srv.router().get("/hold", [](PlainContext ctx) { g_held.push_back(ctx); });
                srv.router().post("/up", [](PlainContext ctx) { ctx->text("got " + std::to_string(ctx->request().body().size())); });
                srv.router().get("/reading", [](PlainContext ctx) {
                    const auto  input = static_cast<std::size_t>(std::stoul(ctx->request().query_or("input", "0")));
                    std::size_t count = 0;
                    for (auto *const session : g_sessions)
                        count += session != ctx->session().get() && session->reading(input) ? 1 : 0;
                    ctx->text("reading " + std::to_string(count));
                });
                srv.router().get("/extract", [&srv](PlainContext ctx) {
                    auto [io, ok] = srv.extractSession(ctx->session()->id());
                    if (ok)
                        g_extracted.push_back(std::move(io));
                    ctx->suppress_response();
                });
                srv.router().get("/drain", [&srv](PlainContext ctx) {
                    const auto ms = std::stoi(ctx->request().query_or("ms", "5000"));
                    srv.drain(std::chrono::milliseconds(ms), [](qb::http::drain_outcome outcome) {
                        g_outcome = static_cast<int>(outcome);
                        ++g_reports;
                    });
                    ctx->text("draining");
                });
                srv.router().get("/drain-release", [&srv](PlainContext ctx) {
                    srv.drain(60s, [](qb::http::drain_outcome outcome) {
                        g_outcome = static_cast<int>(outcome);
                        ++g_reports;
                    });
                    for (auto &held : g_held) {
                        if (auto context = held.lock())
                            context->text("released");
                    }
                    g_held.clear();
                    ctx->text("draining");
                });
                srv.router().compile();
                if (srv.transport().listen_v4(0, "127.0.0.1") != 0)
                    return false;
                srv.start();
                return true;
            });
        if (thread->ready())
            port = thread->port();
    }
};

} // namespace server_drain_test

using namespace server_drain_test;

#ifdef QB_HAS_SSL
namespace server_drain_test {
class UpgradeSession;
std::atomic<bool> g_message_preserved{false};
std::atomic<int>  g_draining_control_callbacks{0};
std::atomic<int>  g_close_callbacks{0};
std::atomic<int>  g_closes_at_report{-1}; ///< the peers' close frames the server had heard when it reported its drain
std::atomic<int>  g_sessions_gone{0};     ///< the sessions the server released
using UpgradeServer = qb::http::Server<UpgradeSession>;
class UpgradeSession : public qb::http::use<UpgradeSession>::session<UpgradeServer> {
public:
    using Base       = qb::http::use<UpgradeSession>::session<UpgradeServer>;
    using WsProtocol = qb::http::ws::protocol<UpgradeSession>;
    explicit UpgradeSession(UpgradeServer &server)
        : Base(server) {}
    ~UpgradeSession() {
        ++g_sessions_gone;
    }
    void
    on(WsProtocol::message &&event) {
        if (event.ws.data().view() == "drain-in-handler") {
            this->server().drain(60s, [](qb::http::drain_outcome outcome) {
                g_outcome = static_cast<int>(outcome);
                ++g_reports;
            });
            g_message_preserved = event.ws.data().view() == "drain-in-handler";
        } else {
            *this << event.ws;
        }
    }
    void
    on(WsProtocol::ping &&) {
        ++g_draining_control_callbacks;
    }
    void
    on(WsProtocol::pong &&) {
        ++g_draining_control_callbacks;
    }
    void
    on(WsProtocol::close &&event) {
        ++g_close_callbacks;
        if (!this->server().draining())
            *this << event.ws;
    }
};

class UpgradeDrainServer {
public:
    qb::http::test::ServerThread<UpgradeServer> thread;
    UpgradeDrainServer()
        : thread([] { return qb::http::make_server<UpgradeSession>(); },
                 [](UpgradeServer &server) {
                     using Ctx = std::shared_ptr<qb::http::Context<UpgradeSession>>;
                     server.router().get("/ws", [](Ctx ctx) {
                         auto session = ctx->session();
                         if (!session || !session->template switch_protocol<UpgradeSession::WsProtocol>(*session, ctx->request())) {
                             ctx->text("upgrade failed", qb::http::Status::BAD_REQUEST);
                             return;
                         }
                         ctx->suppress_response();
                     });
                     server.router().get("/drain", [&server](Ctx ctx) {
                         const auto ms = std::stoi(ctx->request().query_or("ms", "5000"));
                         server.drain(std::chrono::milliseconds(ms), [](qb::http::drain_outcome outcome) {
                             g_closes_at_report = g_close_callbacks.load();
                             g_outcome          = static_cast<int>(outcome);
                             ++g_reports;
                         });
                         ctx->text("draining");
                     });
                     server.router().compile();
                     if (server.transport().listen_v4(0, "127.0.0.1") != 0)
                         return false;
                     server.start();
                     return true;
                 }) {}
};
} // namespace server_drain_test

TEST(HttpServerDrain, WebSocketCloseIsSentAndDrainWaitsForItsReply) {
    reset_globals();
    g_close_callbacks  = 0;
    g_closes_at_report = -1;
    g_sessions_gone    = 0;
    UpgradeDrainServer server;
    ASSERT_TRUE(server.thread.ready());
    RawClient upgraded(server.thread.port());
    ASSERT_TRUE(upgraded.connected);
    qb::http::test::perform_upgrade(upgraded.socket(), server.thread.port(), "/ws");

    RawClient caller(server.thread.port());
    ASSERT_TRUE(caller.connected);
    caller.send(get("/drain?ms=60000"));
    caller.read_to_close();
    caller.close();
    upgraded.read_until([&] { return qb::http::test::extract_close_code(upgraded.received).has_value(); });
    ASSERT_EQ(qb::http::test::extract_close_code(upgraded.received), 1001);
    // The WebSocket is the one session left before it replies: the end of the caller's asked whether the drain goes on.
    for (const auto end = std::chrono::steady_clock::now() + 30s; g_sessions_gone.load() == 0 && std::chrono::steady_clock::now() < end;)
        std::this_thread::sleep_for(1ms);
    ASSERT_EQ(g_sessions_gone.load(), 1) << "the caller's session never ended";
    EXPECT_EQ(g_reports.load(), 0) << "a live WebSocket keeps the drain pending";
    EXPECT_FALSE(upgraded.closed);

    RawClient refused(server.thread.port());
    EXPECT_FALSE(refused.connected) << "the listener stays closed while a WebSocket finishes";
    auto close = qb::http::test::make_client_frame(0x88, std::string("\x03\xe9", 2));
    upgraded.send(std::string(close.begin(), close.end()));
    upgraded.read_to_close();
    EXPECT_TRUE(upgraded.closed);
    upgraded.close();
    ASSERT_TRUE(wait_for_report());
    EXPECT_EQ(g_reports.load(), 1);
    EXPECT_EQ(g_close_callbacks.load(), 1);
    // Read by the server as it reports: a report made too early could still be on its way when none was counted above.
    EXPECT_EQ(g_closes_at_report.load(), 1) << "the drain was over before the WebSocket's reply";
    EXPECT_EQ(g_outcome.load(), static_cast<int>(qb::http::drain_outcome::drained));
}

// The close frame leaves on a pass before the deadline's: a server held off its CPU for the whole 200 ms aborts with the
// frame unsent, and loses the round.
TEST(HttpServerDrain, SilentWebSocketIsAbortedAtTheDrainDeadline) {
    qb::http::test::in_one_of_three_rounds([&] {
        reset_globals();
        UpgradeDrainServer server;
        ASSERT_TRUE(server.thread.ready());
        RawClient upgraded(server.thread.port());
        ASSERT_TRUE(upgraded.connected);
        qb::http::test::perform_upgrade(upgraded.socket(), server.thread.port(), "/ws");
        RawClient caller(server.thread.port());
        ASSERT_TRUE(caller.connected);
        caller.send(get("/drain?ms=200"));
        caller.read_to_close();
        caller.close();
        upgraded.read_to_close();
        EXPECT_EQ(qb::http::test::extract_close_code(upgraded.received), 1001);
        EXPECT_TRUE(upgraded.closed);
        ASSERT_TRUE(wait_for_report());
        EXPECT_EQ(g_reports.load(), 1);
        EXPECT_EQ(g_outcome.load(), static_cast<int>(qb::http::drain_outcome::deadline));
    });
}

TEST(HttpServerDrain, WebSocketDrainPreservesTheMessageThatStartedItAndFlushesItsClose) {
    reset_globals();
    g_message_preserved = false;
    UpgradeDrainServer server;
    ASSERT_TRUE(server.thread.ready());
    RawClient upgraded(server.thread.port());
    ASSERT_TRUE(upgraded.connected);
    qb::http::test::perform_upgrade(upgraded.socket(), server.thread.port(), "/ws");
    auto message            = qb::http::test::make_client_frame(0x81, "drain-in-handler");
    auto simultaneous_close = qb::http::test::make_client_frame(0x88, std::string("\x03\xe9", 2));
    message.insert(message.end(), simultaneous_close.begin(), simultaneous_close.end());
    upgraded.send(std::string(message.begin(), message.end()));
    upgraded.read_to_close();
    upgraded.close();
    EXPECT_TRUE(g_message_preserved.load()) << "drain() must not reset a borrowed message under its handler";
    EXPECT_EQ(qb::http::test::extract_close_code(upgraded.received), 1001) << "a simultaneous peer Close must not discard our queued Close";
    ASSERT_TRUE(wait_for_report());
    EXPECT_EQ(g_outcome.load(), static_cast<int>(qb::http::drain_outcome::drained));
}

TEST(HttpServerDrain, WebSocketDrainDoesNotDispatchDataOrControlCallbacksAfterClose) {
    reset_globals();
    g_draining_control_callbacks = 0;
    g_close_callbacks            = 0;
    UpgradeDrainServer server;
    ASSERT_TRUE(server.thread.ready());
    RawClient upgraded(server.thread.port());
    ASSERT_TRUE(upgraded.connected);
    qb::http::test::perform_upgrade(upgraded.socket(), server.thread.port(), "/ws");
    const std::string ping_payload("p\0ng\xff", 5);
    auto              wire = qb::http::test::make_client_frame(0x81, "drain-in-handler");
    // Before the peer's Close: automatic Pong remains mandatory, application callbacks stay suppressed.
    // After it: even coalesced trailing frames must not reach the protocol or publish another Pong.
    for (const auto opcode : {0x89, 0x8a, 0x82, 0x88, 0x89, 0x8a, 0x82}) {
        const auto payload = opcode == 0x88 ? std::string("\x03\xe9", 2) : ping_payload;
        auto       frame   = qb::http::test::make_client_frame(static_cast<std::uint8_t>(opcode), payload);
        wire.insert(wire.end(), frame.begin(), frame.end());
    }
    upgraded.send(std::string(wire.begin(), wire.end()));
    upgraded.read_to_close();
    upgraded.close();
    EXPECT_TRUE(upgraded.closed);
    EXPECT_EQ(g_draining_control_callbacks.load(), 0);
    EXPECT_EQ(g_close_callbacks.load(), 1);
    // Exact wire oracle: one unmasked Close 1001, then one unmasked Pong with the identical binary payload.
    // Equality also rejects echoed Data, a second Close, or a Pong for the Ping after the acknowledgement.
    const std::string expected = std::string("\x88\x11\x03\xe9", 4) + "server draining" + std::string("\x8a\x05", 2) + ping_payload;
    EXPECT_EQ(upgraded.received, expected);
    ASSERT_TRUE(wait_for_report());
    EXPECT_EQ(g_reports.load(), 1);
    EXPECT_EQ(g_outcome.load(), static_cast<int>(qb::http::drain_outcome::drained));
}
#endif

// An idle keep-alive connection is closed by the drain, without an answer; the request that started the drain
// is answered `Connection: close`; the listener refuses a new connection; the drain reports `drained` once both
// connections are gone.
TEST(HttpServerDrain, AnIdleConnectionIsClosedAndTheListenerRefusesNewOnes) {
    DrainServer server;
    ASSERT_NE(server.port, 0);

    RawClient idle(server.port);
    ASSERT_TRUE(idle.connected);
    idle.send(get("/ping"));
    idle.read_until([&] { return idle.received.find("pong") != std::string::npos; });
    ASSERT_EQ(idle.responses(), 1u) << idle.received;
    EXPECT_EQ(idle.received.find("connection: close"), std::string::npos) << "a keep-alive answer before the drain";

    RawClient caller(server.port);
    ASSERT_TRUE(caller.connected);
    caller.send(get("/drain?ms=60000"));
    caller.read_to_close();
    EXPECT_EQ(caller.received.rfind("HTTP/1.1 200 ", 0), 0u) << caller.received;
    EXPECT_NE(caller.received.find("connection: close"), std::string::npos) << "the last answer closes the connection";
    EXPECT_TRUE(caller.closed);
    caller.close();

    const auto before = idle.received.size();
    idle.read_to_close();
    EXPECT_TRUE(idle.closed) << "the idle connection is closed by the drain";
    EXPECT_EQ(idle.received.size(), before) << "and nothing is sent on it";
    idle.close();

    ASSERT_TRUE(wait_for_report());
    EXPECT_EQ(g_outcome.load(), static_cast<int>(qb::http::drain_outcome::drained));
    EXPECT_EQ(g_reports.load(), 1) << "the drain reports once";

    RawClient late(server.port);
    EXPECT_FALSE(late.connected) << "the listening socket is closed";
}

// Requests pipelined before the drain are all answered, in order; only the last carries `Connection: close`,
// and the connection closes after it.
TEST(HttpServerDrain, PipelinedRequestsAreAnsweredAndOnlyTheLastClosesTheConnection) {
    DrainServer server;
    ASSERT_NE(server.port, 0);

    RawClient pipelined(server.port);
    ASSERT_TRUE(pipelined.connected);
    pipelined.send(get("/hold") + get("/ping") + get("/ping")); // the first is held: the other two wait behind it
    std::this_thread::sleep_for(100ms);

    RawClient caller(server.port);
    ASSERT_TRUE(caller.connected);
    caller.send(get("/drain-release"));
    caller.read_to_close();
    caller.close();

    pipelined.read_to_close();
    EXPECT_EQ(pipelined.responses(), 3u) << pipelined.received;
    const auto last = pipelined.received.rfind("HTTP/1.1 ");
    ASSERT_NE(last, std::string::npos);
    EXPECT_EQ(pipelined.received.find("connection: close"), pipelined.received.find("connection: close", last))
        << "only the last answer closes the connection: " << pipelined.received;
    EXPECT_NE(pipelined.received.find("connection: close", last), std::string::npos);
    EXPECT_TRUE(pipelined.closed);
    pipelined.close();

    ASSERT_TRUE(wait_for_report());
    EXPECT_EQ(g_outcome.load(), static_cast<int>(qb::http::drain_outcome::drained));
}

// A request still unanswered when the deadline comes is aborted, and the drain reports `deadline`.
TEST(HttpServerDrain, TheDeadlineAbortsWhatIsStillOpen) {
    DrainServer server;
    ASSERT_NE(server.port, 0);

    RawClient held(server.port);
    ASSERT_TRUE(held.connected);
    held.send(get("/hold"));
    std::this_thread::sleep_for(100ms);

    const auto started = std::chrono::steady_clock::now();
    RawClient  caller(server.port);
    ASSERT_TRUE(caller.connected);
    caller.send(get("/drain?ms=300"));
    caller.read_to_close();
    caller.close();

    ASSERT_TRUE(wait_for_report());
    EXPECT_EQ(g_outcome.load(), static_cast<int>(qb::http::drain_outcome::deadline));
    EXPECT_GE(std::chrono::steady_clock::now() - started, 250ms) << "not before the deadline";
    held.read_to_close();
    EXPECT_TRUE(held.closed) << "the session still at work is aborted";
    EXPECT_EQ(held.responses(), 0u);
    held.close();
}

// A session extracted from the server -- a WebSocket upgrade handing its connection to another actor -- is no longer
// the server's: the drain neither closes it nor waits for it, and reports `drained` while it lives (closing a
// owned WebSocket with 1001 Going Away is covered by the cases above, Huly QB-1097).
TEST(HttpServerDrain, AnExtractedSessionIsOutsideTheDrain) {
    DrainServer server;
    ASSERT_NE(server.port, 0);

    RawClient upgraded(server.port);
    ASSERT_TRUE(upgraded.connected);
    upgraded.send(get("/extract"));
    std::this_thread::sleep_for(100ms);

    RawClient caller(server.port);
    ASSERT_TRUE(caller.connected);
    caller.send(get("/drain?ms=60000"));
    caller.read_to_close();
    caller.close();

    ASSERT_TRUE(wait_for_report());
    EXPECT_EQ(g_outcome.load(), static_cast<int>(qb::http::drain_outcome::drained));
    upgraded.read_until([] { return false; }, 200ms);
    EXPECT_FALSE(upgraded.closed) << "the extracted connection lives on";
    EXPECT_TRUE(upgraded.received.empty());
    upgraded.close();
}

// With no HTTP session open the drain reports `drained` at once -- before drain() returns -- and the listener is
// closed.
TEST(HttpServerDrain, WithNoSessionTheDrainReportsAtOnce) {
    reset_globals();
    std::atomic<bool> returned_after_report{false};
    PlainServerThread thread([] { return qb::http::make_server<TrackedSession>(); },
                             [&returned_after_report](PlainServer &srv) -> bool {
                                 srv.router().get("/ping", [](PlainContext ctx) { ctx->text("pong"); });
                                 srv.router().compile();
                                 if (srv.transport().listen_v4(0, "127.0.0.1") != 0)
                                     return false;
                                 srv.start();
                                 qb::io::async::callback(
                                     [&srv, &returned_after_report] {
                                         const bool started    = srv.drain(60s, [](qb::http::drain_outcome outcome) {
                                             g_outcome = static_cast<int>(outcome);
                                             ++g_reports;
                                         });
                                         returned_after_report = started && g_reports.load() == 1;
                                     },
                                     100ms);
                                 return true;
                             });
    ASSERT_TRUE(thread.ready());
    const auto port = thread.port();

    ASSERT_TRUE(wait_for_report());
    EXPECT_EQ(g_outcome.load(), static_cast<int>(qb::http::drain_outcome::drained));
    const auto until = std::chrono::steady_clock::now() + 30s;
    while (!returned_after_report.load() && std::chrono::steady_clock::now() < until)
        std::this_thread::sleep_for(1ms);
    EXPECT_TRUE(returned_after_report.load()) << "the report ran before drain() returned";
    RawClient late(port);
    EXPECT_FALSE(late.connected) << "the listening socket is closed";
}

// --- What a session's end reads while a drain is pending (Huly QB-1284) -------------------------------------------
//
// The server and its clients run on the case's own thread: each end is made, and what it asked read, one at a time.
namespace server_drain_count_test {

class CountingSession;
using CountingServer = qb::http::Server<CountingSession>;
/// The server asks a session whether it takes part in the drain through the session type: this one counts each
/// question (the session's own reads go to its base, and are not counted), and answers it as a session whose program
/// switched it to a protocol of its own while `out` is set.
class CountingSession : public qb::http::use<CountingSession>::session<CountingServer> {
public:
    using Base                          = qb::http::use<CountingSession>::session<CountingServer>;
    static inline std::size_t asked     = 0;     ///< the questions asked of any session
    mutable std::size_t       questions = 0;     ///< those asked of this one
    bool                      out       = false; ///< takes no part, whatever its base answers
    explicit CountingSession(CountingServer &server)
        : Base(server) {}
    [[nodiscard]] bool
    http1_speaks_http() const noexcept {
        ++asked;
        ++questions;
        return !out && Base::http1_speaks_http();
    }
};

/// The shared scenarios' run (drain_question.h) with this suite's server, and what binds and starts it.
using QuestionRun = qb::http::test::DrainQuestionRun<CountingServer, CountingSession>;
[[nodiscard]] bool
bind_and_start(CountingServer &server) {
    server.router().get("/ping", [](std::shared_ptr<qb::http::Context<CountingSession>> ctx) { ctx->text("pong"); });
    server.router().compile();
    if (server.transport().listen_v4(0, "127.0.0.1") != 0)
        return false;
    server.start();
    return true;
}

template <typename Pred>
bool
pump(Pred pred, std::chrono::milliseconds limit = 5000ms) {
    const auto end = std::chrono::steady_clock::now() + limit;
    while (!pred() && std::chrono::steady_clock::now() < end)
        qb::io::async::run(EVRUN_NOWAIT);
    return pred();
}

/// What the ends of a drain asked.
struct EndsRead {
    std::size_t                            most  = 0;     ///< the most sessions one end asked about
    bool                                   early = false; ///< the drain reported before the last end
    std::optional<qb::http::drain_outcome> outcome;
};

/// @p n plain clients connected and idle; the drain begun -- each idle session closes after its client, qb-io's
/// lingering close, and still takes part --; then every session ends in turn: its client closes, or the case
/// extracts it. Each end's questions are counted from just before it.
EndsRead
end_every_session_during_a_drain(std::size_t n, bool by_extraction) {
    EndsRead read;
    qb::io::async::init();
    CountingServer                                  server;
    std::vector<CountingSession::transport_io_type> extracted;
    struct Teardown { // the sessions and the extracted transports go while the server is alive, early returns included
        CountingServer                                  &server;
        std::vector<CountingSession::transport_io_type> &extracted;
        ~Teardown() {
            server.sessions().clear();
            extracted.clear();
        }
    } teardown{server, extracted};
    server.router().get("/ping", [](std::shared_ptr<qb::http::Context<CountingSession>> ctx) { ctx->text("pong"); });
    server.router().compile();
    if (server.transport().listen_v4(0, "127.0.0.1") != 0) {
        ADD_FAILURE() << "listen";
        return read;
    }
    server.start();
    const auto                                        port = server.transport().local_endpoint().port();
    std::vector<std::unique_ptr<qb::io::tcp::socket>> clients;
    for (std::size_t i = 0; i < n; ++i) {
        clients.push_back(std::make_unique<qb::io::tcp::socket>());
        if (clients.back()->connect_v4("127.0.0.1", port) != 0) {
            ADD_FAILURE() << "client " << i << " did not connect";
            return read;
        }
    }
    if (!pump([&] { return server.session_count() == n; })) {
        ADD_FAILURE() << n << " sessions expected, " << server.session_count() << " registered";
        return read;
    }
    std::vector<qb::uuid> ids;
    for (auto const &[id, session] : server.sessions())
        ids.push_back(id);
    if (!server.drain(30s, [&read](qb::http::drain_outcome outcome) { read.outcome = outcome; })) {
        ADD_FAILURE() << "drain";
        return read;
    }
    (void) pump([] { return false; }, 50ms); // the drain's closes under way
    if (read.outcome) {
        ADD_FAILURE() << "the drain reported with " << server.session_count() << " sessions open";
        return read;
    }
    for (std::size_t i = 0; i < n; ++i) {
        CountingSession::asked = 0;
        if (by_extraction) {
            auto [io, found] = server.extractSession(ids[i]);
            EXPECT_TRUE(found) << i;
            extracted.push_back(std::move(io));
        } else {
            clients[i]->close();
        }
        if (!pump([&] { return server.session_count() == n - i - 1; })) {
            ADD_FAILURE() << "end " << i << " did not come";
            return read;
        }
        read.most = std::max(read.most, CountingSession::asked);
        if (i + 1 < n && read.outcome)
            read.early = true;
    }
    return read;
}

} // namespace server_drain_count_test

// While a drain is pending, a session's end asks whether one session still takes part, and the first that does
// answers: when every session takes part, an end reads one session, whatever the number open; it counted every
// session (Huly QB-1284). The drain reports at the last end, not one before.
TEST(HttpServerDrain, EachEndDuringTheDrainReadsOneSessionWhenEverySessionTakesPart) {
    for (std::size_t n : {4u, 32u}) {
        const auto read = server_drain_count_test::end_every_session_during_a_drain(n, false);
        EXPECT_LE(read.most, 1u) << n << " sessions: one end asked about " << read.most;
        EXPECT_FALSE(read.early) << n << " sessions: the drain reported before the last end";
        ASSERT_TRUE(read.outcome.has_value()) << n << " sessions: no report at the last end";
        EXPECT_TRUE(*read.outcome == qb::http::drain_outcome::drained) << n;
    }
}

// The same for each extraction the drain waits on.
TEST(HttpServerDrain, EachExtractionDuringTheDrainReadsOneSessionWhenEverySessionTakesPart) {
    for (std::size_t n : {4u, 32u}) {
        const auto read = server_drain_count_test::end_every_session_during_a_drain(n, true);
        EXPECT_LE(read.most, 1u) << n << " sessions: one extraction asked about " << read.most;
        EXPECT_FALSE(read.early) << n << " sessions: the drain reported before the last extraction";
        ASSERT_TRUE(read.outcome.has_value()) << n << " sessions: no report at the last extraction";
        EXPECT_TRUE(*read.outcome == qb::http::drain_outcome::drained) << n;
    }
}

// While a drain is pending no session's end reads a slot of the server's table, whatever the table grew to -- 10000
// sessions once, 32 now (Huly QB-1284): the server remembers who took part at its last walk of the table, asks the
// first of them that is left, and walks the table again only when none is. Each end asks one session at most, whether
// the sessions end in the order they are asked in or in the opposite one, by their client's close or by extraction,
// and the drain is over once, at the last end.
TEST(HttpServerDrain, NoEndDuringTheDrainReadsASlotOfTheTable) {
    using namespace server_drain_count_test;
    for (const bool by_extraction : {false, true}) {
        for (const bool reversed : {false, true}) {
            SCOPED_TRACE(std::string(by_extraction ? "extracted" : "closed by their clients")
                         + (reversed ? ", last asked first" : ", first asked first"));
            QuestionRun run(32, 10000, bind_and_start);
            qb::http::test::no_end_during_a_drain_reads_a_slot_of_the_table(run, 10000, reversed, by_extraction);
        }
    }
}

// A session the server remembers stops taking part while the drain is pending, with no function of the server on the
// stack: it is asked when its turn comes -- not believed --, and dropped; the drain is over at the end of the last
// session that takes part, as a walk of the table answers, the silent one still registered. Whether it is the first
// the server asks or the last.
TEST(HttpServerDrain, ASessionThatStopsTakingPartSilentlyIsAskedAndDropped) {
    using namespace server_drain_count_test;
    for (const std::size_t which : {std::size_t{0}, std::size_t{3}}) {
        SCOPED_TRACE("the silent session is asked " + std::string(which == 0 ? "first" : "last"));
        QuestionRun run(4, 0, bind_and_start);
        qb::http::test::a_session_that_stops_taking_part_silently_is_asked_and_dropped(run, which);
    }
}

// A session that takes no part when the drain begins starts to while it is pending, with no function of the server on
// the stack: the server does not remember it; when the last session it remembers has ended, it walks the table again,
// finds it, and the drain is not over until that session ends.
TEST(HttpServerDrain, ASessionThatBeginsToTakePartAfterTheDrainsWalkIsFound) {
    using namespace server_drain_count_test;
    for (const std::size_t which : {std::size_t{0}, std::size_t{2}}) {
        SCOPED_TRACE("the late session is " + std::string(which == 0 ? "the first" : "the last") + " a walk of the table reads");
        QuestionRun run(3, 0, bind_and_start);
        qb::http::test::a_session_that_begins_to_take_part_after_the_walk_is_found(run, which);
    }
}

// A session takes part in the drain by what it is when the question is asked: one whose protocols the program clears
// while the drain is pending, with no server function on the stack, is no longer waited for -- the next end reports
// the drain, the cleared session still registered (Huly QB-1284).
TEST(HttpServerDrain, ASessionWhoseProtocolsTheProgramClearsDuringTheDrainIsNoLongerWaitedFor) {
    using namespace server_drain_count_test;
    using Server = qb::http::Server<>;
    using Ctx    = std::shared_ptr<qb::http::Context<qb::http::DefaultSession>>;
    qb::io::async::init();
    Server           server;
    std::vector<Ctx> held;
    struct Teardown {
        std::vector<Ctx> &held;
        Server           &server;
        ~Teardown() {
            held.clear();
            server.sessions().clear();
        }
    } teardown{held, server};
    server.router().get("/hold", [&held](Ctx ctx) { held.push_back(std::move(ctx)); });
    server.router().compile();
    ASSERT_EQ(server.transport().listen_v4(0, "127.0.0.1"), 0);
    server.start();
    const auto port = server.transport().local_endpoint().port();

    qb::io::tcp::socket a, b;
    ASSERT_EQ(a.connect_v4("127.0.0.1", port), 0);
    ASSERT_EQ(b.connect_v4("127.0.0.1", port), 0);
    const std::string request = get("/hold");
    ASSERT_EQ(a.write(request.data(), request.size()), static_cast<int>(request.size()));
    ASSERT_TRUE(pump([&] { return held.size() == 1; })) << "A's request never reached the server";
    ASSERT_EQ(b.write(request.data(), request.size()), static_cast<int>(request.size()));
    ASSERT_TRUE(pump([&] { return held.size() == 2; })) << "B's request never reached the server";
    auto session_a = held[0]->session();
    ASSERT_NE(session_a, nullptr);
    const auto a_id = session_a->id();

    std::optional<qb::http::drain_outcome> outcome;
    std::size_t                            sessions_at_report     = 0;
    bool                                   a_registered_at_report = false;
    ASSERT_TRUE(server.drain(30s, [&](qb::http::drain_outcome o) {
        outcome                = o;
        sessions_at_report     = server.session_count();
        a_registered_at_report = server.session(a_id) != nullptr;
    }));
    (void) pump([] { return false; }, 50ms);
    ASSERT_FALSE(outcome.has_value()) << "both sessions are at work: the drain waits";

    ASSERT_TRUE(session_a->http1_speaks_http());
    session_a->clear_protocols(); // the program's own call: no server function above it
    EXPECT_FALSE(session_a->http1_speaks_http());
    (void) pump([] { return false; }, 50ms);
    EXPECT_FALSE(outcome.has_value()) << "no session ended yet";

    held[1]->text("released"); // B's answer closes B's connection (the drain's last answer)
    std::string got;
    char        buffer[4096];
    (void) b.set_nonblocking(true);
    ASSERT_TRUE(pump([&] {
        const int n = b.read(buffer, sizeof(buffer));
        if (n > 0)
            got.append(buffer, static_cast<std::size_t>(n));
        return got.find("released") != std::string::npos;
    })) << "B's answer never came";
    EXPECT_NE(got.find("connection: close"), std::string::npos) << got;
    b.close();
    ASSERT_TRUE(pump([&] { return outcome.has_value(); })) << "no report after B's end";
    EXPECT_TRUE(*outcome == qb::http::drain_outcome::drained);
    EXPECT_EQ(sessions_at_report, 1u) << "A, its protocols cleared, is the one left";
    EXPECT_TRUE(a_registered_at_report);
    a.close();
}

// A request whose body is still arriving is work in progress (Huly QB-1280). A chunked body's chunks leave no byte in
// the session's input between two reads: the drain asks the protocol whether a message has begun, not the input whether
// it is empty. The request is answered `Connection: close` once its body ends, as one of declared length, whose bytes
// wait in the input, is.
TEST(HttpServerDrain, ARequestWhoseBodyIsStillArrivingIsAnswered) {
    for (const bool chunked : {true, false}) {
        DrainServer server;
        ASSERT_NE(server.port, 0);

        RawClient upload(server.port);
        ASSERT_TRUE(upload.connected);
        const std::string half = chunked ? "POST /up HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n"
                                         : "POST /up HTTP/1.1\r\nHost: h\r\nContent-Length: 6\r\n\r\nabc";
        upload.send(half);
        ASSERT_TRUE(wait_for_a_request_being_read(server.port, half.size())) << (chunked ? "chunked" : "declared");

        RawClient caller(server.port);
        ASSERT_TRUE(caller.connected);
        caller.send(get("/drain?ms=5000"));
        caller.read_to_close();
        caller.close();

        upload.send(chunked ? "3\r\ndef\r\n0\r\n\r\n" : "def");
        upload.read_to_close();
        EXPECT_EQ(upload.responses(), 1u) << (chunked ? "chunked" : "declared")
                                          << ": the upload the drain met half read was never answered: " << upload.received;
        EXPECT_NE(upload.received.find("got 6"), std::string::npos) << upload.received;
        EXPECT_NE(upload.received.find("connection: close"), std::string::npos) << "the drain's last answer closes the connection";
        EXPECT_TRUE(upload.closed);
        upload.close();

        ASSERT_TRUE(wait_for_report());
        EXPECT_EQ(g_outcome.load(), static_cast<int>(qb::http::drain_outcome::drained)) << (chunked ? "chunked" : "declared");
    }
}

// The drain's last answer is the answer to the last request the connection BEGAN (Huly QB-1280): a request being read
// behind the one the drain answers is served in its turn. A chunked body leaves no byte in the session's input between
// two reads: the session asks the protocol whether a message has begun before it announces the connection's close. A
// request of declared length, whose bytes wait in the input, is the control.
TEST(HttpServerDrain, ARequestBeingReadBehindTheOneTheDrainAnswersIsServedInItsTurn) {
    for (const bool chunked : {true, false}) {
        const char *const framing = chunked ? "chunked" : "declared";
        DrainServer       server;
        ASSERT_NE(server.port, 0);

        RawClient pipelined(server.port);
        ASSERT_TRUE(pipelined.connected);
        const std::string half = chunked ? "POST /up HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n"
                                         : "POST /up HTTP/1.1\r\nHost: h\r\nContent-Length: 6\r\n\r\nabc";
        pipelined.send(get("/hold") + half);
        // The held request was handed over, and the server has read what was sent of the upload behind it.
        ASSERT_TRUE(wait_for_a_request_being_read(server.port, half.size())) << framing;

        RawClient caller(server.port);
        ASSERT_TRUE(caller.connected);
        caller.send(get("/drain-release")); // the drain begins, and the held request is answered
        caller.read_to_close();
        caller.close();
        pipelined.read_until([&] { return pipelined.received.find("released") != std::string::npos; });
        ASSERT_NE(pipelined.received.find("released"), std::string::npos) << framing << ": the held request was not answered";
        EXPECT_EQ(pipelined.received.find("connection: close"), std::string::npos)
            << framing << ": the answer before a request being read closed the connection: " << pipelined.received;

        pipelined.send(chunked ? "3\r\ndef\r\n0\r\n\r\n" : "def");
        pipelined.read_to_close();
        EXPECT_EQ(pipelined.responses(), 2u) << framing
                                             << ": the upload behind the request the drain answered was never served: " << pipelined.received;
        EXPECT_NE(pipelined.received.find("got 6"), std::string::npos) << framing << ": " << pipelined.received;
        EXPECT_NE(pipelined.received.find("connection: close"), std::string::npos)
            << framing << ": the drain's last answer closes the connection";
        EXPECT_TRUE(pipelined.closed);
        pipelined.close();

        ASSERT_TRUE(wait_for_report());
        EXPECT_EQ(g_outcome.load(), static_cast<int>(qb::http::drain_outcome::drained)) << framing;
    }
}
