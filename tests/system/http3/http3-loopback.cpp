/**
 * @file qbm/http/tests/system/http3/http3-loopback.cpp
 * @brief System tier: in-process HTTP/3-over-QUIC loopback client+server tests.
 *
 * These tests spin up a real @c qb::http3 QUIC+TLS server and client on
 * 127.0.0.1 (and ::1 for the dual-stack cases), driven by a single pumped
 * @c qb::io::async event loop, using the repository's self-signed test cert.
 * They require a live QUIC+TLS stack but NO external daemon, so they are
 * system-tier (the former @c Http3ClientIntegrationTest / @c Http3DualStack...
 * "Integration" naming was a misnomer — there is no outside process).
 *
 * Extracted from the monolithic @c test-http3-client.cpp and hardened for the
 * "ultimate quality" (qb) bar:
 *   - The ~40 copy-pasted loopback scaffolds are consolidated into the
 *     @ref Http3LoopbackTest fixture, which owns @c qb::io::async::init(), a
 *     hard cert prerequisite, an ephemeral port, and a generous-deadline
 *     @ref pump (replacing the file-local busy-pump helper).
 *   - The TLS cert is a HARD prerequisite via @c shared/ssl_test_resource.h:
 *     a missing cert FAILS @c SetUp loudly rather than silently @c GTEST_SKIP.
 *   - Every fixed magic port (31943, 31987, ...) is replaced by an
 *     @c ephemeral_udp_port() bind-and-read-back on a UDP probe (QUIC binds UDP; a TCP probe says nothing about the same number on UDP).
 *   - The four weak @c EXPECT_NE(status, OK) body/content-length-limit negatives
 *     are pinned to their exact contract (413 PAYLOAD_TOO_LARGE / 502 BAD_GATEWAY).
 *   - The fixed @c for(i<20) pump in the graceful-shutdown test is replaced by a
 *     stable-condition pump.
 *
 * The @c QBM_HTTP_HAS_HTTP3 gate (SSL ∧ QUIC ∧ libnghttp3) is retained.
 *
 * A case declares what its callbacks write BEFORE its client: a client answers every callback it still holds from its
 * destructor (Huly QB-1246), and a case that fails returns early, so state declared after the client is dead by then.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <gtest/gtest.h>

#include <qbm/http/http.h>
#include <qbm/http/middleware/access_log.h>
#include <qbm/http/middleware/compression.h>
#include <qbm/http/middleware/rate_limit.h>

#include "qb_test_private_member.h"

#if defined(QBM_HTTP_HAS_HTTP3)

#include <algorithm>
#include <atomic>
#include <chrono>
#include <coroutine>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <limits>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#include "../../shared/loopback_server.h"
#include "../../shared/quic_held_backend.h"
#include "../../shared/ssl_test_resource.h"
#include "../../shared/watchdog.h"
#include "loop_budget.h"

#include <qbm/http/middleware/static_files.h>

using namespace std::chrono_literals;

namespace {
using qb::http::test::ephemeral_udp_port;
using qb::http::test::loop_budget;
using qb::http::test::run_loop_for;

// ---------------------------------------------------------------------------
// Custom-session / connection-observer server types used by a couple of tests.
// ---------------------------------------------------------------------------

class CustomHttp3Session;
using CustomHttp3Server = qb::http3::Server<CustomHttp3Session>;

class CustomHttp3Session : public qb::http3::use<CustomHttp3Session>::session<CustomHttp3Server> {
public:
    using Base = qb::http3::use<CustomHttp3Session>::session<CustomHttp3Server>;

    explicit CustomHttp3Session(CustomHttp3Server &server)
        : Base(server) {}
};

class ReuseHttp3Server;

class ReuseHttp3Session : public qb::http3::use<ReuseHttp3Session>::session<ReuseHttp3Server> {
public:
    using Base = qb::http3::use<ReuseHttp3Session>::session<ReuseHttp3Server>;

    explicit ReuseHttp3Session(ReuseHttp3Server &server)
        : Base(server) {}
};

class ReuseHttp3Server : public qb::http3::use<ReuseHttp3Server>::server<ReuseHttp3Session> {
public:
    std::atomic<int> connected_events{0};
    std::uint64_t    last_connection_id = 0;

    void
    on(qb::io::async::quic::event::connected const &ev) {
        last_connection_id = ev.connection_id;
        ++connected_events;
    }
};

/**
 * @brief Common HTTP/3 loopback fixture: cert prerequisite, async init, ports.
 *
 * Erases the ~40-way copy-pasted "init → certs_available? skip → make_server →
 * route → compile → listen → make_client → pump → assert" scaffold. The cert is
 * a HARD prerequisite (SetUp ASSERTs), not a silent skip. Each test gets a
 * fresh port via @ref next_port(), so that parallel CTest does not collide.
 */
class Http3LoopbackTest : public ::testing::Test {
protected:
    void
    SetUp() override {
        ASSERT_TRUE(qb::http::test::certs_available())
            << "HTTP/3 system tests require the test TLS certificate pair; resolved cert=" << qb::http::test::ssl_cert_path()
            << " key=" << qb::http::test::ssl_key_path();
        qb::io::async::init();
    }

    /// A client's transport that closes the connection inside a send of an upload, once a stream carried 1 KiB.
    static std::unique_ptr<qb::http::test::HeldQuicBackend>
    overfilled_by_an_upload() {
        auto backend           = std::make_unique<qb::http::test::HeldQuicBackend>();
        backend->overfill_past = 1024;
        return backend;
    }

    /** @brief A fresh loopback port, probed in the UDP space (QUIC binds UDP). */
    static std::uint16_t
    next_port() {
        return qb::http::test::ephemeral_udp_port();
    }

    /**
     * @brief A fresh loopback port, probed in the TCP space.
     *
     * The dual-stack cases below bind BOTH an HTTP/2 listener (TCP) and an HTTP/3 endpoint
     * (UDP). @ref next_port() probes UDP, which is exactly right for the HTTP/3 half and says
     * NOTHING about the same number in the TCP space — the two are independent, which is the
     * very reason this file has two probes at all. Handing a UDP-probed number to a TCP listener
     * therefore binds a port nothing verified was free, and when it was not,
     * `server->listen(...)` simply returned false:
     *   http3-loopback.cpp(2080): Value of: server->listen(...)  Actual: false  Expected: true
     * observed on all three dual-stack cases in one run. Probe the space you are going to bind.
     */
    static std::uint16_t
    next_tcp_port() {
        return qb::http::test::ephemeral_port();
    }

    /** @brief "https://127.0.0.1:<port>" base origin for a server/client pair. */
    static std::string
    https_origin(std::uint16_t port) {
        return "https://127.0.0.1:" + std::to_string(port);
    }

    /// Whether @p client is connected, its handshake done here: a request pushed next spends none of its timeout on it.
    template <typename Client>
    static bool
    connected(Client &client) {
        const auto told = std::make_shared<int>(-1); // shared: a connect() still under way when this gives up is told later
        return client.connect([told](bool ok, std::string const &) { *told = ok ? 1 : 0; }) && pump([&told] { return *told >= 0; })
               && *told == 1;
    }

    static std::filesystem::path
    cert_path() {
        return qb::http::test::ssl_cert_path();
    }
    static std::filesystem::path
    key_path() {
        return qb::http::test::ssl_key_path();
    }

    /**
     * @brief Pump the single shared loop until @p done holds or @p budget elapses.
     *
     * HTTP/3 loopback runs server AND client on one @c qb::io::async listener, so
     * this drives both. Fails loud (ADD_FAILURE) on timeout — never hangs. The budget
     * is the loop's own time (@ref loop_budget): a thread the host holds does not
     * spend it.
     */
    static bool
    pump(const std::function<bool()> &done, std::chrono::milliseconds budget = 30s) {
        loop_budget time(budget);
        while (!done()) {
            if (!time.left()) {
                ADD_FAILURE() << "pump: predicate not satisfied within " << budget.count() << "ms";
                return false;
            }
            if (!qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT)) {
                std::this_thread::sleep_for(1ms);
            }
        }
        return true;
    }
};

// A request timeout safely above the loopback RTT yet short enough to keep
// "operation never completes" tests fast. The de-flaked replacement for the
// original load-sensitive 30ms deadlines.
constexpr auto kStallTimeout = 250ms;

// The timeout of a request that must reach its server, and end there by that timeout. A request keeps the one it was pushed
// under, and it covers the handshake: such a test connects its client first (connected()), and what is left of the way, one
// exchange over the loopback, has a second (Huly QB-1412).
constexpr auto kHeldTimeout = 1s;

} // namespace

// ---------------------------------------------------------------------------
// Happy-path round-trips
// ---------------------------------------------------------------------------

TEST_F(Http3LoopbackTest, SimpleGetRequest) {
    const auto       port   = next_port();
    auto             server = qb::http3::make_server();
    std::atomic<int> server_requests{0};
    server->router().get("/ping", [&server_requests](auto ctx) {
        ++server_requests;
        ctx->response().status() = qb::http::status::OK;
        ctx->response().set_header("x-protocol", "HTTP/3");
        ctx->response().body() = "pong-h3";
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    std::atomic<bool>  done{false};
    qb::http::Response response;
    auto               client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    qb::http::Request request{qb::io::uri(https_origin(port) + "/ping")};
    ASSERT_TRUE(client->push_request(std::move(request), [&](qb::http::Response res) {
        response = std::move(res);
        done     = true;
    }));

    pump([&] { return done.load(); });

    EXPECT_TRUE(done.load());
    EXPECT_EQ(response.status(), qb::http::status::OK);
    EXPECT_EQ(response.header("x-protocol"), "HTTP/3");
    EXPECT_EQ(response.body().as<std::string>(), "pong-h3");
    EXPECT_EQ(server_requests.load(), 1);

    client->disconnect();
    server->close();
}

// Reentrancy repro: a routed handler emits a response under whose sends the transport closes the connection: the
// backend is handed more than its bound (HeldQuicBackend::overfill_past; the response alone did it until Huly QB-1284),
// which queues a connection close and reentrantly delivers dispatch(connection_closed) WHILE the server is still
// inside nghttp3_conn_read_stream2 for this request. Before the fix, that reentrant close ran
// _connections.erase (→ nghttp3_conn_del) mid-read = use-after-free. The fix defers the connection
// free until the read unwinds. The load-bearing assertion here is IMPLICIT: under ASan this test
// must not use-after-free / crash. The follow-up request proves the server is not wedged (a leaked
// _read_depth from the exception-safety path would freeze every future connection).
TEST_F(Http3LoopbackTest, OversizedResponseReentrantCloseDuringReadIsUseAfterFreeSafe) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();

    auto st                     = server->settings();
    st.max_pending_stream_bytes = 16 * 1024; // enough for handshake/QPACK, far below the response
    server->set_settings(st);
    auto  backend        = std::make_unique<qb::http::test::HeldQuicBackend>();
    auto *probe          = backend.get();
    probe->overfill_past = 1024;
    server->set_backend(std::move(backend));

    std::atomic<int> handled{0};
    server->router().get("/big", [&handled](auto ctx) {
        ++handled;
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = std::string(256 * 1024, 'x'); // >> the 16 KB TX budget
        ctx->complete();
    });
    server->router().get("/ok", [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = "ok";
        ctx->complete();
    });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    std::atomic<bool>  settled{false};
    std::atomic<bool>  settled2{false};
    qb::http::Response r2;
    auto               client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri(https_origin(port) + "/big")}, [&](qb::http::Response) { settled = true; }));
    pump([&] { return settled.load(); }, 5s);
    EXPECT_TRUE(settled.load());
    EXPECT_GE(handled.load(), 1) << "the request must have reached the handler (reentrancy path taken)";
    EXPECT_GE(probe->overfilled, 1) << "the case proves nothing: no close came under the response's sends";

    // Server survived and is not wedged: a fresh connection still serves.
    auto client2 = qb::http3::make_client(https_origin(port));
    client2->set_verify_peer(false);
    ASSERT_TRUE(client2->push_request(qb::http::Request{qb::io::uri(https_origin(port) + "/ok")}, [&](qb::http::Response res) {
        r2       = std::move(res);
        settled2 = true;
    }));
    pump([&] { return settled2.load(); }, 5s);
    EXPECT_TRUE(settled2.load());
    EXPECT_EQ(r2.status(), qb::http::status::OK);
    EXPECT_EQ(r2.body().as<std::string>(), "ok");

    client->disconnect();
    client2->disconnect();
    server->close();
}

TEST_F(Http3LoopbackTest, RelativeUriUsesClientBaseUri) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/relative", [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = "relative-ok";
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    std::atomic<bool>  done{false};
    qb::http::Response response;
    auto               client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/relative")}, [&](qb::http::Response res) {
        response = std::move(res);
        done     = true;
    }));

    pump([&] { return done.load(); });

    ASSERT_TRUE(done.load());
    EXPECT_EQ(response.status(), qb::http::status::OK);
    EXPECT_EQ(response.body().as<std::string>(), "relative-ok");

    client->disconnect();
    server->close();
}

// An IPv6 origin works end to end (Huly QB-572): the persistent client's :authority keeps the
// literal's brackets (RFC 3986 section 3.2.2, RFC 9114 section 4.3.1), whether the request arrives
// as an absolute same-origin URI or as a relative target the client completes from its base.
TEST_F(Http3LoopbackTest, Ipv6OriginRoundTripsAbsoluteAndRelativeRequests) {
    const auto port   = next_port();
    const auto origin = "https://[::1]:" + std::to_string(port);
    auto       server = qb::http3::make_server();
    server->router().get("/v6", [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        // The server rebuilds the URI from :scheme, :authority and :path: its source is the authority as received.
        ctx->response().body() = std::string(ctx->request().uri().source());
        ctx->complete();
    });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(origin), cert_path(), key_path()));

    // before the client, which answers what it still holds when it is destroyed; set anew for each target
    std::atomic<bool>  done{false};
    qb::http::Response response;
    auto               client = qb::http3::make_client(origin);
    client->set_verify_peer(false);
    for (auto const &target : {origin + "/v6", std::string("/v6")}) {
        done     = false;
        response = qb::http::Response{};
        ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri(target)}, [&](qb::http::Response res) {
            response = std::move(res);
            done     = true;
        }));
        ASSERT_TRUE(pump([&] { return done.load(); })) << target;
        EXPECT_EQ(response.status(), qb::http::status::OK) << target << ": " << response.body().as<std::string>();
        EXPECT_EQ(response.body().as<std::string>(), origin + "/v6") << target;
    }
    client->disconnect();
    server->close();
}

TEST_F(Http3LoopbackTest, PostRequestWithBody) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().post("/echo", [](auto ctx) {
        ctx->response().status() = qb::http::status::CREATED;
        ctx->response().set_header("x-protocol", "HTTP/3");
        ctx->response().body() = ctx->request().body().template as<std::string>();
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    std::atomic<bool>  done{false};
    qb::http::Response response;
    auto               client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    qb::http::Request request{qb::http::method::POST, qb::io::uri(https_origin(port) + "/echo")};
    request.body() = "payload-h3";

    ASSERT_TRUE(client->push_request(std::move(request), [&](qb::http::Response res) {
        response = std::move(res);
        done     = true;
    }));

    pump([&] { return done.load(); });

    ASSERT_TRUE(done.load());
    EXPECT_EQ(response.status(), qb::http::status::CREATED);
    EXPECT_EQ(response.header("x-protocol"), "HTTP/3");
    EXPECT_EQ(response.body().as<std::string>(), "payload-h3");

    client->disconnect();
    server->close();
}

TEST_F(Http3LoopbackTest, HeadResponseKeepsHeadersButNoBody) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().head("/metadata", [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().set_header("x-head", "yes");
        ctx->response().body() = "body-that-must-not-be-sent";
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    auto client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    qb::http::Request request{qb::http::method::HEAD, qb::io::uri("/metadata")};
    auto              response = qb::http::run_sync(client->push_request(std::move(request)));

    EXPECT_EQ(response.status(), qb::http::status::OK);
    EXPECT_EQ(response.header("x-head"), "yes");
    EXPECT_EQ(response.header("content-length"), std::to_string(std::string("body-that-must-not-be-sent").size()));
    EXPECT_TRUE(response.body().empty());

    client->disconnect();
    server->close();
}

TEST_F(Http3LoopbackTest, NotModifiedResponseAllowsContentLengthMetadata) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/metadata-304", [](auto ctx) {
        ctx->response().status() = qb::http::status::NOT_MODIFIED;
        ctx->response().set_header("content-length", "123");
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    auto client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    auto response = qb::http::run_sync(client->push_request(qb::http::Request{qb::io::uri("/metadata-304")}));

    EXPECT_EQ(response.status(), qb::http::status::NOT_MODIFIED);
    EXPECT_EQ(response.header("content-length"), "123");
    EXPECT_TRUE(response.body().empty());

    client->disconnect();
    server->close();
}

TEST_F(Http3LoopbackTest, QueryAndRepeatedHeadersRoundTrip) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/inspect/:id", [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().set_header("x-path-id", ctx->path_param("id"));
        ctx->response().set_header("x-query-name", ctx->request().query("name"));
        ctx->response().set_header("x-request-header", ctx->request().header("x-custom-header"));
        ctx->response().add_header("set-cookie", "a=1");
        ctx->response().add_header("set-cookie", "b=2");
        ctx->response().body() = "inspect-ok";
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    auto client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    qb::http::Request request{qb::io::uri("/inspect/42?name=qb")};
    request.set_header("X-CUSTOM-HEADER", "UPPERCASE-KEY");
    auto response = qb::http::run_sync(client->push_request(std::move(request)));

    EXPECT_EQ(response.status(), qb::http::status::OK);
    EXPECT_EQ(response.header("x-path-id"), "42");
    EXPECT_EQ(response.header("x-query-name"), "qb");
    EXPECT_EQ(response.header("x-request-header"), "UPPERCASE-KEY");
    EXPECT_EQ(response.header("set-cookie", 0), "a=1");
    EXPECT_EQ(response.header("set-cookie", 1), "b=2");
    EXPECT_EQ(response.body().as<std::string>(), "inspect-ok");

    client->disconnect();
    server->close();
}

TEST_F(Http3LoopbackTest, RequestCookiesAreParsedSplitLinesIncludedAndARefusedHeaderIsServed) {
    // HTTP/3 parsed no Cookie header at all, and a client may split it into one line per cookie-pair
    // (RFC 9114 4.2.1); a header the parser refuses is served without cookies (Huly QB-1174).
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/cookies", [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().set_header("x-cookie-a", ctx->request().cookie_value("a"));
        ctx->response().set_header("x-cookie-b", ctx->request().cookie_value("b"));
        ctx->response().body() = "cookies";
        ctx->complete();
    });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    auto client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    qb::http::Request split{qb::io::uri("/cookies")};
    split.add_header("cookie", "a=1");
    split.add_header("cookie", "b=2");
    auto response = qb::http::run_sync(client->push_request(std::move(split)));
    EXPECT_EQ(response.status(), qb::http::status::OK);
    EXPECT_EQ(response.header("x-cookie-a"), "1");
    EXPECT_EQ(response.header("x-cookie-b"), "2");

    qb::http::Request refused{qb::io::uri("/cookies")};
    refused.add_header("cookie", "a=1"); // lines that join past max_cookie_header_size: the one refusal left (QB-95)
    for (int line = 0; line < 3; ++line)
        refused.add_header("cookie", "pad" + std::to_string(line) + "=" + std::string(6000, 'v'));
    response = qb::http::run_sync(client->push_request(std::move(refused)));
    EXPECT_EQ(response.status(), qb::http::status::OK);
    EXPECT_EQ(response.header("x-cookie-a"), "");

    response = qb::http::run_sync(client->push_request(qb::http::Request{qb::io::uri("/cookies")}));
    EXPECT_EQ(response.status(), qb::http::status::OK) << "the server keeps serving";

    client->disconnect();
    server->close();
}

TEST_F(Http3LoopbackTest, LargePostBody) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().post("/large", [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = std::to_string(ctx->request().body().size());
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    std::atomic<bool>  done{false};
    qb::http::Response response;
    auto               client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    std::string       payload(128 * 1024, 'x');
    qb::http::Request request{qb::http::method::POST, qb::io::uri(https_origin(port) + "/large")};
    request.body() = payload;

    ASSERT_TRUE(client->push_request(std::move(request), [&](qb::http::Response res) {
        response = std::move(res);
        done     = true;
    }));

    pump([&] { return done.load(); });

    ASSERT_TRUE(done.load());
    EXPECT_EQ(response.status(), qb::http::status::OK);
    EXPECT_EQ(response.body().as<std::string>(), std::to_string(payload.size()));

    client->disconnect();
    server->close();
}

TEST_F(Http3LoopbackTest, LargeResponseBody) {
    const auto  port = next_port();
    std::string payload(160 * 1024, 'r');
    auto        server = qb::http3::make_server();
    server->router().get("/large-response", [&payload](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = payload;
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    std::atomic<bool>  done{false};
    qb::http::Response response;
    auto               client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri(https_origin(port) + "/large-response")}, [&](qb::http::Response res) {
        response = std::move(res);
        done     = true;
    }));

    pump([&] { return done.load(); });

    ASSERT_TRUE(done.load());
    EXPECT_EQ(response.status(), qb::http::status::OK);
    EXPECT_EQ(response.body().size(), payload.size());
    EXPECT_EQ(response.body().as<std::string>(), payload);

    client->disconnect();
    server->close();
}

TEST_F(Http3LoopbackTest, RouterNotFoundReturns404) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/known", [](auto ctx) {
        ctx->response().body() = "known";
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    std::atomic<bool>  done{false};
    qb::http::Response response;
    auto               client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri(https_origin(port) + "/missing")}, [&](qb::http::Response res) {
        response = std::move(res);
        done     = true;
    }));

    pump([&] { return done.load(); });

    ASSERT_TRUE(done.load());
    EXPECT_EQ(response.status(), qb::http::status::NOT_FOUND);

    client->disconnect();
    server->close();
}

TEST_F(Http3LoopbackTest, ServerErrorResponseIsDelivered) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/error", [](auto ctx) {
        ctx->response().status() = qb::http::status::INTERNAL_SERVER_ERROR;
        ctx->response().set_header("x-protocol", "HTTP/3");
        ctx->response().body() = "server error";
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    std::atomic<bool>  done{false};
    qb::http::Response response;
    auto               client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/error")}, [&](qb::http::Response res) {
        response = std::move(res);
        done     = true;
    }));

    pump([&] { return done.load(); });

    ASSERT_TRUE(done.load());
    EXPECT_EQ(response.status(), qb::http::status::INTERNAL_SERVER_ERROR);
    EXPECT_EQ(response.header("x-protocol"), "HTTP/3");
    EXPECT_EQ(response.body().as<std::string>(), "server error");

    client->disconnect();
    server->close();
}

// ---------------------------------------------------------------------------
// Batch round-trips + ordering
// ---------------------------------------------------------------------------

TEST_F(Http3LoopbackTest, BatchRequestsPreserveOrder) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/item/:id", [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = ctx->path_param("id");
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    std::atomic<bool>               done{false};
    std::vector<qb::http::Response> responses;
    auto                            client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    std::vector<qb::http::Request> requests;
    for (int i = 0; i < 4; ++i) {
        requests.emplace_back(qb::io::uri(https_origin(port) + "/item/" + std::to_string(i)));
    }

    ASSERT_TRUE(client->push_requests(std::move(requests), [&](std::vector<qb::http::Response> res) {
        responses = std::move(res);
        done      = true;
    }));

    pump([&] { return done.load(); });

    ASSERT_TRUE(done.load());
    ASSERT_EQ(responses.size(), 4u);
    for (std::size_t i = 0; i < responses.size(); ++i) {
        EXPECT_EQ(responses[i].status(), qb::http::status::OK);
        EXPECT_EQ(responses[i].body().as<std::string>(), std::to_string(i));
    }

    client->disconnect();
    server->close();
}

namespace http3_batch_timeout_test {

// Record the success during the read, even if the timer fires in the same loop turn.
class BatchClient : public qb::http3::Client {
public:
    using qb::http3::Client::Client;
    using qb::http3::Client::dispatch;
    bool saw_success_before_timeout = false;

protected:
    void
    dispatch(qb::io::async::quic::event::stream_data const &ev) override {
        qb::http3::Client::dispatch(ev);
        const auto [total, successful, failed] = get_stats();
        if (total == 2 && successful == 1 && failed == 0 && get_active_request_count() == 1)
            saw_success_before_timeout = true;
    }
};

} // namespace http3_batch_timeout_test

TEST_F(Http3LoopbackTest, BatchKeepsEmptySuccessWhenAnotherRequestTimesOut) {
    for (auto timeout = kHeldTimeout; timeout <= 8 * kHeldTimeout; timeout *= 2) {
        SCOPED_TRACE(timeout.count());
        int        calls   = 0;
        bool       stalled = false;
        const auto port    = next_port();
        auto       server  = qb::http3::make_server();
        server->router().get("/empty", [](auto ctx) {
            ctx->response().status() = qb::http::status::NO_CONTENT;
            ctx->complete();
        });
        server->router().get("/stall", [&](auto) { stalled = calls == 0; });
        server->router().compile();
        ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

        std::vector<qb::http::Response> responses;
        auto                            client = std::make_shared<http3_batch_timeout_test::BatchClient>(https_origin(port));
        client->set_verify_peer(false);
        ASSERT_TRUE(connected(*client));
        client->set_request_timeout(timeout);
        std::vector<qb::http::Request> requests;
        requests.emplace_back(qb::io::uri("/empty"));
        requests.emplace_back(qb::io::uri("/stall"));
        ASSERT_TRUE(client->push_requests(std::move(requests), [&](std::vector<qb::http::Response> res) {
            ++calls;
            responses = std::move(res);
        }));
        ASSERT_TRUE(pump([&] { return calls != 0; }));
        const auto [total, successful, failed] = client->get_stats();
        client->disconnect();
        server->close();

        ASSERT_EQ(calls, 1);
        ASSERT_EQ(responses.size(), 2u);
        ASSERT_EQ(total, 2u);
        ASSERT_EQ(responses[1].status(), qb::http::status::REQUEST_TIMEOUT);
        ASSERT_EQ(responses[1].failure, qb::http::client_errc::timeout);

        // Only two real timeouts with no recorded success justify a longer wait.
        if (!client->saw_success_before_timeout && successful == 0) {
            ASSERT_EQ(failed, 2u);
            ASSERT_EQ(responses[0].status(), qb::http::status::REQUEST_TIMEOUT);
            ASSERT_EQ(responses[0].failure, qb::http::client_errc::timeout);
            ASSERT_LT(timeout, 8 * kHeldTimeout) << "the empty response never reached the client in time";
            continue;
        }

        EXPECT_TRUE(client->saw_success_before_timeout);
        EXPECT_TRUE(stalled) << "the request that timed out never reached the server";
        EXPECT_EQ(responses[0].status(), qb::http::status::NO_CONTENT);
        EXPECT_FALSE(responses[0].failure);
        EXPECT_TRUE(responses[0].body().empty());
        EXPECT_EQ(successful, 1u);
        EXPECT_EQ(failed, 1u);
        break;
    }
}

TEST_F(Http3LoopbackTest, BatchAwaiterPreservesMixedResponses) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/ok/:id", [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = ctx->path_param("id");
        ctx->complete();
    });
    server->router().get("/empty", [](auto ctx) {
        ctx->response().status() = qb::http::status::NO_CONTENT;
        ctx->complete();
    });
    server->router().get("/error", [](auto ctx) {
        ctx->response().status() = qb::http::status::INTERNAL_SERVER_ERROR;
        ctx->response().body()   = "boom";
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    auto client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    std::vector<qb::http::Request> requests;
    requests.emplace_back(qb::io::uri("/ok/1"));
    requests.emplace_back(qb::io::uri("/empty"));
    requests.emplace_back(qb::io::uri("/missing"));
    requests.emplace_back(qb::io::uri("/error"));

    auto responses = qb::http::run_sync(client->push_requests(std::move(requests)));

    ASSERT_EQ(responses.size(), 4u);
    EXPECT_EQ(responses[0].status(), qb::http::status::OK);
    EXPECT_EQ(responses[0].body().as<std::string>(), "1");
    EXPECT_EQ(responses[1].status(), qb::http::status::NO_CONTENT);
    EXPECT_TRUE(responses[1].body().empty());
    EXPECT_EQ(responses[2].status(), qb::http::status::NOT_FOUND);
    EXPECT_EQ(responses[3].status(), qb::http::status::INTERNAL_SERVER_ERROR);
    EXPECT_EQ(responses[3].body().as<std::string>(), "boom");

    client->disconnect();
    server->close();
}

// ---------------------------------------------------------------------------
// Synchronous scheme/origin rejection (no connect)
// ---------------------------------------------------------------------------

TEST_F(Http3LoopbackTest, RejectsPlainHttpAbsoluteRequestWithoutConnecting) {
    std::atomic<bool>  done{false};
    qb::http::Response response;
    auto               client = qb::http3::make_client("https://127.0.0.1:" + std::to_string(next_port()));
    client->set_connect_timeout(10ms);

    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("http://127.0.0.1:1/plain")}, [&](qb::http::Response res) {
        response = std::move(res);
        done     = true;
    }));

    EXPECT_TRUE(done.load());
    EXPECT_EQ(response.status(), qb::http::status::BAD_REQUEST);
    EXPECT_EQ(response.body().as<std::string>(), "HTTP/3 request URI must use https");
    EXPECT_FALSE(client->is_connecting());
    EXPECT_FALSE(client->is_connected());

    auto [total, successful, failed] = client->get_stats();
    EXPECT_EQ(total, 1u);
    EXPECT_EQ(successful, 0u);
    EXPECT_EQ(failed, 1u);
}

TEST_F(Http3LoopbackTest, RejectsCrossOriginAbsoluteRequestWithoutConnecting) {
    std::atomic<bool>  done{false};
    qb::http::Response response;
    auto               client = qb::http3::make_client("https://127.0.0.1:443");

    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("https://localhost:443/cross-origin")}, [&](qb::http::Response res) {
        response = std::move(res);
        done     = true;
    }));

    EXPECT_TRUE(done.load());
    EXPECT_EQ(response.status(), qb::http::status::BAD_REQUEST);
    EXPECT_EQ(response.body().as<std::string>(), "HTTP/3 persistent client only accepts same-origin requests");
    EXPECT_FALSE(client->is_connecting());
    EXPECT_FALSE(client->is_connected());
}

TEST_F(Http3LoopbackTest, BatchRejectsInvalidSchemesAndPreservesOrder) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/valid", [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = "valid-h3";
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    std::atomic<bool>               done{false};
    std::vector<qb::http::Response> responses;
    auto                            client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    std::vector<qb::http::Request> requests;
    requests.emplace_back(qb::io::uri("http://127.0.0.1:" + std::to_string(port) + "/plain"));
    requests.emplace_back(qb::io::uri("/valid"));
    requests.emplace_back(qb::io::uri("https://localhost:" + std::to_string(port) + "/cross-origin"));
    requests.emplace_back(qb::io::uri("ws://127.0.0.1:" + std::to_string(port) + "/ws"));

    ASSERT_TRUE(client->push_requests(std::move(requests), [&](std::vector<qb::http::Response> res) {
        responses = std::move(res);
        done      = true;
    }));

    pump([&] { return done.load(); });

    ASSERT_TRUE(done.load());
    ASSERT_EQ(responses.size(), 4u);
    EXPECT_EQ(responses[0].status(), qb::http::status::BAD_REQUEST);
    EXPECT_EQ(responses[0].body().as<std::string>(), "HTTP/3 request URI must use https");
    EXPECT_EQ(responses[1].status(), qb::http::status::OK);
    EXPECT_EQ(responses[1].body().as<std::string>(), "valid-h3");
    EXPECT_EQ(responses[2].status(), qb::http::status::BAD_REQUEST);
    EXPECT_EQ(responses[2].body().as<std::string>(), "HTTP/3 persistent client only accepts same-origin requests");
    EXPECT_EQ(responses[3].status(), qb::http::status::BAD_REQUEST);
    EXPECT_EQ(responses[3].body().as<std::string>(), "HTTP/3 request URI must use https");

    auto [total, successful, failed] = client->get_stats();
    EXPECT_EQ(total, 4u);
    EXPECT_EQ(successful, 1u);
    EXPECT_EQ(failed, 3u);

    client->disconnect();
    server->close();
}

// ---------------------------------------------------------------------------
// Timeout / disconnect / remote-close lifecycle
// ---------------------------------------------------------------------------

TEST_F(Http3LoopbackTest, RequestTimeoutReturnsTimeoutResponse) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/stall", [](auto) {
        // Intentionally keep the context open to exercise the client timeout path.
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    std::atomic<bool>  done{false};
    qb::http::Response response;
    auto               client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    client->set_request_timeout(kStallTimeout);

    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri(https_origin(port) + "/stall")}, [&](qb::http::Response res) {
        response = std::move(res);
        done     = true;
    }));

    pump([&] { return done.load(); });

    ASSERT_TRUE(done.load());
    EXPECT_EQ(response.status(), qb::http::status::REQUEST_TIMEOUT);
    EXPECT_EQ(client->get_active_request_count(), 0u);

    client->disconnect();
    server->close();
}

TEST_F(Http3LoopbackTest, ManualDisconnectFailsActiveRequestImmediately) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/stall", [](auto) {
        // Keep the request active until the client disconnects.
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    std::atomic<bool>  done{false};
    qb::http::Response response;
    auto               client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    client->set_request_timeout(10s);

    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/stall")}, [&](qb::http::Response res) {
        response = std::move(res);
        done     = true;
    }));

    pump([&] { return client->get_active_request_count() == 1u; });
    ASSERT_EQ(client->get_active_request_count(), 1u);

    client->disconnect();

    ASSERT_TRUE(done.load());
    EXPECT_EQ(response.status(), qb::http::status::SERVICE_UNAVAILABLE);
    EXPECT_NE(response.body().as<std::string>().find("disconnect"), std::string::npos);
    EXPECT_EQ(client->get_active_request_count(), 0u);

    auto [total, successful, failed] = client->get_stats();
    EXPECT_EQ(total, 1u);
    EXPECT_EQ(successful, 0u);
    EXPECT_EQ(failed, 1u);

    server->close();
}

TEST_F(Http3LoopbackTest, ManualDisconnectFailsBatchOncePerRequest) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/stall/:id", [](auto) {
        // Keep all batch streams active until the client disconnects.
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    std::atomic<bool>               done{false};
    std::vector<qb::http::Response> responses;
    auto                            client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    client->set_request_timeout(10s);

    std::vector<qb::http::Request> requests;
    requests.emplace_back(qb::io::uri("/stall/0"));
    requests.emplace_back(qb::io::uri("/stall/1"));

    ASSERT_TRUE(client->push_requests(std::move(requests), [&](std::vector<qb::http::Response> res) {
        responses = std::move(res);
        done      = true;
    }));

    pump([&] { return client->get_active_request_count() == 2u; });
    ASSERT_EQ(client->get_active_request_count(), 2u);

    client->disconnect();

    ASSERT_TRUE(done.load());
    ASSERT_EQ(responses.size(), 2u);
    EXPECT_EQ(responses[0].status(), qb::http::status::SERVICE_UNAVAILABLE);
    EXPECT_EQ(responses[1].status(), qb::http::status::SERVICE_UNAVAILABLE);

    auto [total, successful, failed] = client->get_stats();
    EXPECT_EQ(total, 2u);
    EXPECT_EQ(successful, 0u);
    EXPECT_EQ(failed, 2u);

    server->close();
}

TEST_F(Http3LoopbackTest, RemoteConnectionCloseFailsActiveRequestWithoutGhostReconnect) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/stall", [](auto) {
        // Keep the request active until the server closes the connection.
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    std::atomic<bool>  done{false};
    qb::http::Response response;
    auto               client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    client->set_request_timeout(10s);

    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/stall")}, [&](qb::http::Response res) {
        response = std::move(res);
        done     = true;
    }));

    pump([&] { return client->get_active_request_count() == 1u; });
    ASSERT_EQ(client->get_active_request_count(), 1u);

    server->close();
    pump([&] { return done.load(); });

    ASSERT_TRUE(done.load());
    EXPECT_EQ(response.status(), qb::http::status::SERVICE_UNAVAILABLE);
    EXPECT_EQ(client->get_active_request_count(), 0u);
    EXPECT_FALSE(client->is_connected());
    EXPECT_FALSE(client->is_connecting());

    auto [total, successful, failed] = client->get_stats();
    EXPECT_EQ(total, 1u);
    EXPECT_EQ(successful, 0u);
    EXPECT_EQ(failed, 1u);

    client->disconnect();
}

// ---------------------------------------------------------------------------
// Concurrency limit + connect-timeout
// ---------------------------------------------------------------------------

TEST_F(Http3LoopbackTest, MaxConcurrentStreamsQueuesPendingRequests) {
    const auto                                                                 port   = next_port();
    auto                                                                       server = qb::http3::make_server();
    std::vector<std::shared_ptr<qb::http::Context<qb::http3::DefaultSession>>> held_contexts;
    server->router().get("/hold/:id", [&held_contexts](auto ctx) { held_contexts.push_back(ctx); });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    std::atomic<int>                done{0};
    std::vector<qb::http::Response> responses(2); // before the client, which answers what it still holds when it is destroyed
    auto                            client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    client->set_max_concurrent_streams(1);
    client->set_request_timeout(10s);

    for (int i = 0; i < 2; ++i) {
        ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/hold/" + std::to_string(i))}, [&, i](qb::http::Response res) {
            responses[static_cast<std::size_t>(i)] = std::move(res);
            ++done;
        }));
    }

    pump([&] { return held_contexts.size() == 1u && client->get_active_request_count() == 1u; });
    ASSERT_EQ(held_contexts.size(), 1u);
    EXPECT_EQ(client->get_active_request_count(), 1u);
    EXPECT_EQ(done.load(), 0);

    held_contexts.front()->response().status() = qb::http::status::OK;
    held_contexts.front()->response().body()   = "first";
    held_contexts.front()->complete();

    pump([&] { return done.load() == 1 && held_contexts.size() == 2u; });
    ASSERT_EQ(done.load(), 1);
    ASSERT_EQ(held_contexts.size(), 2u);
    EXPECT_EQ(responses[0].status(), qb::http::status::OK);
    EXPECT_EQ(responses[0].body().as<std::string>(), "first");
    EXPECT_EQ(client->get_active_request_count(), 1u);

    held_contexts.back()->response().status() = qb::http::status::OK;
    held_contexts.back()->response().body()   = "second";
    held_contexts.back()->complete();

    pump([&] { return done.load() == 2; });
    ASSERT_EQ(done.load(), 2);
    EXPECT_EQ(responses[1].status(), qb::http::status::OK);
    EXPECT_EQ(responses[1].body().as<std::string>(), "second");
    EXPECT_EQ(client->get_active_request_count(), 0u);

    client->disconnect();
    server->close();
}

TEST_F(Http3LoopbackTest, RequestTimeoutIncludesPendingBehindConcurrencyLimit) {
    const auto                                                                 port   = next_port();
    auto                                                                       server = qb::http3::make_server();
    std::vector<std::shared_ptr<qb::http::Context<qb::http3::DefaultSession>>> held_contexts;
    int                                                                        holds = 0, opened = 0;
    server->router().get("/hold/:id", [&held_contexts](auto ctx) { held_contexts.push_back(ctx); });
    server->router().get("/holds", [&](auto ctx) {
        held_contexts.push_back(ctx);
        ++holds;
    });
    server->router().get("/waits", [&](auto ctx) {
        held_contexts.push_back(ctx);
        ++opened;
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    std::atomic<int>                done{0};
    std::vector<qb::http::Response> responses(2); // before the client, which answers what it still holds when it is destroyed
    qb::http::Response              waited;
    bool                            heard  = false;
    auto                            client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    client->set_max_concurrent_streams(1);
    client->set_request_timeout(kHeldTimeout);
    ASSERT_TRUE(connected(*client));

    for (int i = 0; i < 2; ++i) {
        ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/hold/" + std::to_string(i))}, [&, i](qb::http::Response res) {
            responses[static_cast<std::size_t>(i)] = std::move(res);
            ++done;
        }));
    }

    pump([&] { return done.load() == 2; });

    ASSERT_EQ(done.load(), 2);
    EXPECT_GE(held_contexts.size(), 1u) << "the server never held the first request";
    EXPECT_LE(held_contexts.size(), 2u);
    EXPECT_EQ(responses[0].status(), qb::http::status::REQUEST_TIMEOUT);
    EXPECT_EQ(responses[1].status(), qb::http::status::REQUEST_TIMEOUT);
    EXPECT_EQ(client->get_active_request_count(), 0u);

    auto [total, successful, failed] = client->get_stats();
    EXPECT_EQ(total, 2u);
    EXPECT_EQ(successful, 0u);
    EXPECT_EQ(failed, 2u);

    // Pushed together, the second was given the stream the first one left and timed out in it, at once. One that waits for
    // the whole of its timeout is answered where it waits, the stream it waits for still held.
    client->set_request_timeout(30s);
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/holds")}, [](qb::http::Response) {}));
    ASSERT_TRUE(pump([&] { return holds == 1; })) << "the server never held the request that keeps the only stream";
    client->set_request_timeout(kStallTimeout);
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/waits")}, [&](qb::http::Response res) {
        waited = std::move(res);
        heard  = true;
    }));
    ASSERT_TRUE(pump([&] { return heard; }));
    EXPECT_EQ(waited.status(), qb::http::status::REQUEST_TIMEOUT);
    EXPECT_EQ(client->get_active_request_count(), 1u) << "the request before it still has the only stream";
    EXPECT_EQ(opened, 0) << "it was never opened";

    client->disconnect();
    server->close();
}

TEST_F(Http3LoopbackTest, ConnectTimeoutFailsQueuedRequest) {
    // No server: bind an ephemeral port but never listen on it, so connect times out.
    std::atomic<bool> connected_callback{false};
    bool              connected = true;
    std::string       error;
    auto              client = qb::http3::make_client(https_origin(next_port()));
    client->set_verify_peer(false);
    client->set_connect_timeout(kStallTimeout);

    ASSERT_TRUE(client->connect([&](bool ok, std::string const &message) {
        connected          = ok;
        error              = message;
        connected_callback = true;
    }));

    pump([&] { return connected_callback.load(); });

    ASSERT_TRUE(connected_callback.load());
    EXPECT_FALSE(connected);
    EXPECT_NE(error.find("timeout"), std::string::npos);
    EXPECT_FALSE(client->is_connected());
}

TEST_F(Http3LoopbackTest, ConnectTimeoutFailsImplicitQueuedRequest) {
    std::atomic<bool>  done{false};
    qb::http::Response response;
    auto               client = qb::http3::make_client(https_origin(next_port()));
    client->set_verify_peer(false);
    client->set_connect_timeout(kStallTimeout);

    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/never")}, [&](qb::http::Response res) {
        response = std::move(res);
        done     = true;
    }));

    pump([&] { return done.load(); });

    ASSERT_TRUE(done.load());
    EXPECT_EQ(response.status(), qb::http::status::SERVICE_UNAVAILABLE);
    EXPECT_NE(response.body().as<std::string>().find("timeout"), std::string::npos);
    EXPECT_FALSE(client->is_connected());
}

// ---------------------------------------------------------------------------
// Awaiter / coroutine API parity + connection reuse
// ---------------------------------------------------------------------------

TEST_F(Http3LoopbackTest, AwaiterApiMatchesCallbackApi) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/await", [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().set_header("x-protocol", "HTTP/3");
        ctx->response().body() = "await-h3";
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    auto client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    auto response = qb::http::run_sync(client->push_request(qb::http::Request{qb::io::uri("/await")}));

    EXPECT_EQ(response.status(), qb::http::status::OK);
    EXPECT_EQ(response.header("x-protocol"), "HTTP/3");
    EXPECT_EQ(response.body().as<std::string>(), "await-h3");

    client->disconnect();
    server->close();
}

TEST_F(Http3LoopbackTest, CoAwaitConnectAndPushRequestInsideCoroutine) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().post("/data", [](auto ctx) {
        ctx->response().status() = qb::http::status::CREATED;
        ctx->response().set_header("x-protocol", "HTTP/3");
        ctx->response().body() = ctx->request().body().template as<std::string>();
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    bool               connected = false;
    qb::http::Response captured;
    auto               client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    auto connect_and_post = [&]() -> qb::io::async::task<void> {
        auto result = co_await client->connect();
        connected   = result.ok;
        if (!connected) {
            co_return;
        }

        qb::http::Request request{qb::http::method::POST, qb::io::uri("/data")};
        request.set_header("content-type", "text/plain");
        request.body() = "payload-h3-coro";
        captured       = co_await client->push_request(std::move(request));
        co_return;
    };
    qb::io::async::run_sync(connect_and_post());
    ASSERT_TRUE(connected);
    EXPECT_EQ(captured.status(), qb::http::status::CREATED);
    EXPECT_EQ(captured.header("x-protocol"), "HTTP/3");
    EXPECT_EQ(captured.body().as<std::string>(), "payload-h3-coro");

    client->disconnect();
    server->close();
}

TEST_F(Http3LoopbackTest, ServerCleansClosedConnectionsAndAcceptsNewClient) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/again", [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = "again";
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    {
        auto client = qb::http3::make_client(https_origin(port));
        client->set_verify_peer(false);
        auto response = qb::http::run_sync(client->push_request(qb::http::Request{qb::io::uri("/again")}));
        ASSERT_EQ(response.status(), qb::http::status::OK);
        client->disconnect();
    }

    pump([&] {
        qb::io::async::run(EVRUN_NOWAIT);
        return server->stats().active_connections == 0u;
    });

    EXPECT_EQ(server->stats().active_connections, 0u);
    EXPECT_TRUE(server->is_open());

    auto second = qb::http3::make_client(https_origin(port));
    second->set_verify_peer(false);
    auto response = qb::http::run_sync(second->push_request(qb::http::Request{qb::io::uri("/again")}));

    EXPECT_EQ(response.status(), qb::http::status::OK);
    EXPECT_EQ(response.body().as<std::string>(), "again");

    second->disconnect();
    server->close();
}

TEST_F(Http3LoopbackTest, CustomSessionServerUsesSameRouterApi) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server<CustomHttp3Session>();
    server->router().get("/custom", [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().set_header("x-session", "custom");
        ctx->response().body() = "custom-h3";
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    std::atomic<bool>  done{false};
    qb::http::Response response;
    auto               client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri(https_origin(port) + "/custom")}, [&](qb::http::Response res) {
        response = std::move(res);
        done     = true;
    }));

    pump([&] { return done.load(); });

    ASSERT_TRUE(done.load());
    EXPECT_EQ(response.status(), qb::http::status::OK);
    EXPECT_EQ(response.header("x-session"), "custom");
    EXPECT_EQ(response.body().as<std::string>(), "custom-h3");

    client->disconnect();
    server->close();
}

TEST_F(Http3LoopbackTest, MultipleConnectCallbacksShareOneHandshake) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/ready", [](auto ctx) {
        ctx->response().body() = "ready";
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    std::atomic<int> callbacks{0};
    bool             first_ok  = false;
    bool             second_ok = false;
    auto             client    = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    ASSERT_TRUE(client->connect([&](bool ok, std::string const &) {
        first_ok = ok;
        ++callbacks;
    }));
    ASSERT_TRUE(client->connect([&](bool ok, std::string const &) {
        second_ok = ok;
        ++callbacks;
    }));

    pump([&] { return callbacks.load() == 2; });

    EXPECT_EQ(callbacks.load(), 2);
    EXPECT_TRUE(first_ok);
    EXPECT_TRUE(second_ok);
    EXPECT_TRUE(client->is_connected());

    auto connected = qb::http::run_sync(client->connect());
    EXPECT_TRUE(connected);

    client->disconnect();
    server->close();
}

TEST_F(Http3LoopbackTest, SequentialRequestsReuseOneConnection) {
    const auto port   = next_port();
    auto       server = std::make_unique<ReuseHttp3Server>();
    server->router().get("/seq/:id", [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = ctx->path_param("id");
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    // before the client: a request the loop below gave up on is answered by the disconnect() that ends the case
    bool               done = false;
    qb::http::Response response;
    auto               client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    auto first_response = qb::http::run_sync(client->push_request(qb::http::Request{qb::io::uri("/seq/first")}));
    ASSERT_EQ(first_response.status(), qb::http::status::OK);
    EXPECT_EQ(first_response.body().as<std::string>(), "first");
    ASSERT_EQ(server->connected_events.load(), 1);
    ASSERT_TRUE(client->is_connected());

    auto second_response = qb::http::run_sync(client->push_request(qb::http::Request{qb::io::uri("/seq/second")}));
    EXPECT_EQ(second_response.status(), qb::http::status::OK);
    EXPECT_EQ(second_response.body().as<std::string>(), "second");
    EXPECT_EQ(server->connected_events.load(), 1);
    EXPECT_TRUE(client->is_connected());

    int completed = 2;
    for (int i = 0; i < 128; ++i) {
        done          = false;
        response      = qb::http::Response{};
        bool accepted = false;
        try {
            accepted = client->push_request(qb::http::Request{qb::io::uri("/seq/" + std::to_string(i))}, [&](qb::http::Response result) {
                response = std::move(result);
                done     = true;
            });
        } catch (std::exception const &error) {
            ADD_FAILURE() << "stream " << i << " could not open: " << error.what();
            break;
        }
        if (!accepted) {
            ADD_FAILURE() << "stream " << i << " was rejected";
            break;
        }
        if (!pump([&] { return done; })) {
            break;
        }
        if (response.status() != qb::http::status::OK || response.body().as<std::string>() != std::to_string(i) || !client->is_connected()) {
            ADD_FAILURE() << "request " << i << " failed after " << completed << " responses on one connection";
            break;
        }
        ++completed;
    }
    EXPECT_EQ(completed, 130);
    EXPECT_EQ(server->connected_events.load(), 1) << "the stream quota must renew without reconnecting";

    client->disconnect();
    server->close();
}

TEST_F(Http3LoopbackTest, MultipleClientsCanUseOneServerConcurrently) {
    const auto       port   = next_port();
    auto             server = qb::http3::make_server();
    std::atomic<int> server_requests{0};
    server->router().get("/client/:id", [&server_requests](auto ctx) {
        ++server_requests;
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = ctx->path_param("id");
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    std::vector<qb::http::Response>                 responses(3);
    std::atomic<int>                                done{0};
    std::vector<std::shared_ptr<qb::http3::Client>> clients; // last: each answers what it still holds when it is destroyed

    for (int i = 0; i < 3; ++i) {
        auto client = qb::http3::make_client(https_origin(port));
        client->set_verify_peer(false);
        ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/client/" + std::to_string(i))}, [&, i](qb::http::Response response) {
            responses[static_cast<std::size_t>(i)] = std::move(response);
            ++done;
        }));
        clients.push_back(std::move(client));
    }

    pump([&] { return done.load() == 3; });

    ASSERT_EQ(done.load(), 3);
    for (std::size_t i = 0; i < responses.size(); ++i) {
        EXPECT_EQ(responses[i].status(), qb::http::status::OK);
        EXPECT_EQ(responses[i].body().as<std::string>(), std::to_string(i));
    }
    EXPECT_EQ(server_requests.load(), 3);

    for (auto &client : clients) {
        client->disconnect();
    }
    server->close();
}

// ---------------------------------------------------------------------------
// Body / content-length / header limits  (WEAK negatives pinned to 413 / 502)
// ---------------------------------------------------------------------------

TEST_F(Http3LoopbackTest, ServerRejectsRequestBodyOverLimit) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->set_max_body_size(8);
    server->router().post("/limited", [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = std::to_string(ctx->request().body().size());
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    std::atomic<bool>  done{false};
    qb::http::Response response;
    auto               client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    qb::http::Request request{qb::http::method::POST, qb::io::uri("/limited")};
    request.body() = std::string(64, 'x');

    ASSERT_TRUE(client->push_request(std::move(request), [&](qb::http::Response res) {
        response = std::move(res);
        done     = true;
    }));

    pump([&] { return done.load(); });

    ASSERT_TRUE(done.load());
    // The request declares 64 bytes against a cap of 8: the server answers 413 Content Too Large on the
    // stream as soon as the header section is read, then STOP_SENDING(H3_NO_ERROR) asks the client to stop
    // sending the rest (RFC 9114 section 4.1.1) -- the answer HTTP/1.1 and HTTP/2 give (Huly QB-168).
    // Until 3.3 the stream was reset (H3_REQUEST_CANCELLED) and the client surfaced a 502.
    EXPECT_EQ(response.status(), qb::http::status::PAYLOAD_TOO_LARGE);
    EXPECT_EQ(client->get_active_request_count(), 0u);
    EXPECT_TRUE(server->is_open());

    auto second = qb::http3::make_client(https_origin(port));
    second->set_verify_peer(false);
    qb::http::Request ok_request{qb::http::method::POST, qb::io::uri("/limited")};
    ok_request.body() = "ok";
    auto ok_response  = qb::http::run_sync(second->push_request(std::move(ok_request)));
    EXPECT_EQ(ok_response.status(), qb::http::status::OK);
    EXPECT_EQ(ok_response.body().as<std::string>(), "2");

    client->disconnect();
    second->disconnect();
    server->close();
}

// The server's request limits (`set_request_limits`, Huly QB-94) over a real QUIC connection: a `:path` and a
// field value exactly at their limits are served, one byte over each is answered on its stream -- 414, 431 --
// and the same client serves the next request.
TEST_F(Http3LoopbackTest, ServerAnswersRequestsOverItsLimits) {
    const auto               port   = next_port();
    auto                     server = qb::http3::make_server();
    qb::http::request_limits limits;
    limits.max_url_length          = 64;
    limits.max_header_value_length = 64;
    server->set_request_limits(limits);
    server->router().get("/limits", [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = "ok";
        ctx->complete();
    });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    auto client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    const auto send = [&](qb::http::Request request) {
        return qb::http::run_sync(client->push_request(std::move(request)));
    };
    const auto target = [](std::size_t size) {
        std::string t = "/limits?q=";
        t += std::string(size - t.size(), 'a');
        return qb::io::uri(t);
    };

    EXPECT_EQ(send(qb::http::Request{target(64)}).status(), qb::http::status::OK);
    EXPECT_EQ(send(qb::http::Request{target(65)}).status(), qb::http::status::URI_TOO_LONG);
    qb::http::Request at_limit{qb::io::uri("/limits")};
    at_limit.set_header("x-v", std::string(64, 'v'));
    EXPECT_EQ(send(std::move(at_limit)).status(), qb::http::status::OK);
    qb::http::Request over{qb::io::uri("/limits")};
    over.set_header("x-v", std::string(65, 'v'));
    EXPECT_EQ(send(std::move(over)).status(), qb::http::status::REQUEST_HEADER_FIELDS_TOO_LARGE);
    EXPECT_EQ(send(qb::http::Request{qb::io::uri("/limits")}).status(), qb::http::status::OK) << "the connection serves the next request";
    EXPECT_TRUE(server->is_open());

    client->disconnect();
    server->close();
}

// What the limit refuses is a STREAM. The connection carries the client's other exchanges, and an
// oversized upload used to take all of them down: the callback that saw the overflow failed, which
// made the HTTP/3 engine's read fail, and the read's answer to that is CONNECTION_CLOSE. Here the
// refused request is settled (413 on its stream, Huly QB-168; a 502 stream reset until 3.3), and the
// SAME connection -- never reconnected, its peak of one connection on the server proves it -- serves
// the next request.
TEST_F(Http3LoopbackTest, BodyOverLimitRefusesTheStreamNotTheConnection) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->set_max_body_size(8);
    server->router().post("/limited", [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = "accepted";
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    // before the client, not in post(): an answer that comes once post() has given up waiting is still written here
    std::atomic<bool>  done{false};
    qb::http::Response response;
    auto               client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    auto post = [&](std::size_t size) {
        qb::http::Request request{qb::http::method::POST, qb::io::uri("/limited")};
        request.body() = std::string(size, 'x');
        done           = false;
        response       = qb::http::Response{};
        EXPECT_TRUE(client->push_request(std::move(request), [&](qb::http::Response res) {
            response = std::move(res);
            done     = true;
        }));
        pump([&] { return done.load(); });
        EXPECT_TRUE(done.load());
        return response;
    };

    EXPECT_EQ(post(64).status(), qb::http::status::PAYLOAD_TOO_LARGE);

    // Let a CONNECTION_CLOSE arrive if one was sent: it is what this test exists to refuse.
    run_loop_for(150ms);
    EXPECT_TRUE(client->is_connected()) << "the refused upload closed the whole connection";

    const auto accepted = post(4);
    EXPECT_EQ(accepted.status(), qb::http::status::OK);
    EXPECT_EQ(accepted.body().as<std::string>(), "accepted");
    EXPECT_EQ(server->stats().active_connections, 1u);

    client->disconnect();
    server->close();
}

TEST_F(Http3LoopbackTest, ClientRejectsResponseBodyOverLimit) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/too-large", [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = std::string(64, 'r');
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    std::atomic<bool>  done{false};
    qb::http::Response response;
    auto               client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    client->set_max_body_size(8);

    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/too-large")}, [&](qb::http::Response res) {
        response = std::move(res);
        done     = true;
    }));

    pump([&] { return done.load(); });

    ASSERT_TRUE(done.load());
    EXPECT_EQ(response.status(), qb::http::status::BAD_GATEWAY); // 502 (was EXPECT_NE OK)
    EXPECT_EQ(client->get_active_request_count(), 0u);

    client->disconnect();
    server->close();
}

// A request's content-length is its body's, as the HTTP/2 client writes it (Huly QB-1191): a declared one the body
// contradicts is left out -- the request was failed with 503 before it left, and HTTP/2 sent it.
TEST_F(Http3LoopbackTest, ClientSendsTheContentLengthOfTheBody) {
    const auto       port   = next_port();
    auto             server = qb::http3::make_server();
    std::atomic<int> server_requests{0};
    server->router().post("/length", [&server_requests](auto ctx) {
        ++server_requests;
        // What the server read: the content-length field, then the body it framed.
        ctx->response().body() = std::string(ctx->request().header("content-length")) + ":" + ctx->request().body().template as<std::string>();
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    auto client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    qb::http::Request request{qb::http::method::POST, qb::io::uri("/length")};
    request.set_header("content-length", "1");
    request.body() = "abc";

    auto response = qb::http::run_sync(client->push_request(std::move(request)));

    EXPECT_EQ(response.status(), qb::http::status::OK);
    EXPECT_EQ(server_requests.load(), 1);
    EXPECT_EQ(response.body().as<std::string>(), "3:abc");

    client->disconnect();
    server->close();
}

// A declared content-length with whitespace around the number is left out like any declared one, and the body's
// written (Huly QB-1191: the request was failed with 503 before it left).
TEST_F(Http3LoopbackTest, ClientWritesTheBodysContentLengthOverOneWithOWS) {
    const auto       port   = next_port();
    auto             server = qb::http3::make_server();
    std::atomic<int> server_requests{0};
    server->router().post("/length-ows", [&server_requests](auto ctx) {
        ++server_requests;
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body() = std::string(ctx->request().header("content-length")) + ":" + ctx->request().body().template as<std::string>();
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    auto client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    qb::http::Request request{qb::http::method::POST, qb::io::uri("/length-ows")};
    request.set_header("content-length", " 3\t");
    request.body() = "abc";

    auto response = qb::http::run_sync(client->push_request(std::move(request)));

    EXPECT_EQ(response.status(), qb::http::status::OK);
    EXPECT_EQ(server_requests.load(), 1);
    EXPECT_EQ(response.body().as<std::string>(), "3:abc");

    client->disconnect();
    server->close();
}

// The server refuses to SEND a response whose body does not match its content-length (the
// outgoing validation of submit_response) and resets the stream with H3_REQUEST_CANCELLED (Huly QB-1241), so the
// client settles the exchange as a 502 -- a stream reset, never a connection close (Huly QB-234;
// RFC 9114 section 4.1.1). The connection carries the client's other exchanges: the SAME one --
// never reconnected: still connected after a settle, one connection on the server -- serves the next request.
TEST_F(Http3LoopbackTest, ClientRejectsResponseContentLengthMismatch) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/bad-length", [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().set_header("content-length", "1");
        ctx->response().body() = "abc";
        ctx->complete();
    });
    server->router().get("/good-length", [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = "accepted";
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    std::atomic<bool>  done{false};
    qb::http::Response response;
    std::atomic<bool>  next_done{false};
    qb::http::Response next;
    auto               client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/bad-length")}, [&](qb::http::Response res) {
        response = std::move(res);
        done     = true;
    }));

    pump([&] { return done.load(); });

    ASSERT_TRUE(done.load());
    EXPECT_EQ(response.status(), qb::http::status::BAD_GATEWAY); // 502 (was EXPECT_NE OK)

    // Let a CONNECTION_CLOSE arrive if one was sent: it is what this test exists to refuse.
    run_loop_for(150ms);
    EXPECT_TRUE(client->is_connected()) << "the refused response closed the whole connection";

    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/good-length")}, [&](qb::http::Response res) {
        next      = std::move(res);
        next_done = true;
    }));
    pump([&] { return next_done.load(); });
    ASSERT_TRUE(next_done.load());
    EXPECT_EQ(next.status(), qb::http::status::OK);
    EXPECT_EQ(next.body().as<std::string>(), "accepted");
    EXPECT_EQ(server->stats().active_connections, 1u) << "the follow-up went over a new connection";

    client->disconnect();
    server->close();
}

TEST_F(Http3LoopbackTest, ClientRejectsOversizedOutgoingHeader) {
    const auto       port   = next_port();
    auto             server = qb::http3::make_server();
    std::atomic<int> server_requests{0};
    server->router().get("/guarded", [&server_requests](auto ctx) {
        ++server_requests;
        ctx->response().body() = "unexpected";
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    auto client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    qb::http::Request request{qb::io::uri("/guarded")};
    request.set_header("x-too-large", std::string(qb::http::protocol_limits::MAX_HEADER_VALUE_LENGTH + 1, 'v'));

    auto response = qb::http::run_sync(client->push_request(std::move(request)));

    // A value past the bound is one HTTP/1.1 cannot write: the request is refused 400, naming the field (Huly QB-1191:
    // 503, naming none).
    EXPECT_EQ(response.status(), qb::http::status::BAD_REQUEST);
    EXPECT_NE(response.body().as<std::string>().find("`x-too-large`"), std::string::npos) << response.body().as<std::string>();
    EXPECT_EQ(server_requests.load(), 0);

    auto [total, successful, failed] = client->get_stats();
    EXPECT_EQ(total, 1u);
    EXPECT_EQ(successful, 0u);
    EXPECT_EQ(failed, 1u);

    client->disconnect();
    server->close();
}

// A field HTTP/1.1 cannot write never leaves the client: its request is refused 400, naming the field, as on the two
// other clients (Huly QB-1191: it was failed with 503, then left out). Nothing of it reaches the server.
TEST_F(Http3LoopbackTest, ClientRefusesARequestWithAnInvalidOutgoingHeaderField) {
    const auto       port   = next_port();
    auto             server = qb::http3::make_server();
    std::atomic<int> server_requests{0};
    server->router().get("/guarded-invalid", [&server_requests](auto ctx) {
        ++server_requests;
        // What reached the server of the field: nothing, whichever name the injection aimed at.
        ctx->response().body() = std::string(ctx->request().header("x-injected")) + "|" + std::string(ctx->request().header("injected"));
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    auto client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    qb::http::Request request{qb::io::uri("/guarded-invalid")};
    request.set_header("x-injected", "safe\r\nInjected: bad");

    auto response = qb::http::run_sync(client->push_request(std::move(request)));

    EXPECT_EQ(response.status(), qb::http::status::BAD_REQUEST);
    EXPECT_EQ(server_requests.load(), 0);
    EXPECT_EQ(response.body().as<std::string>(), "HTTP/3 request header field `x-injected` cannot be sent: its value carries CR");

    client->disconnect();
    server->close();
}

TEST_F(Http3LoopbackTest, ServerResetsStreamForOversizedOutgoingHeader) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/bad-response", [](auto ctx) {
        ctx->response().set_header("x-too-large", std::string(qb::http::protocol_limits::MAX_HEADER_VALUE_LENGTH + 1, 'v'));
        ctx->response().body() = "not sent";
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    auto client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    auto response = qb::http::run_sync(client->push_request(qb::http::Request{qb::io::uri("/bad-response")}));

    EXPECT_EQ(response.status(), qb::http::status::BAD_GATEWAY);
    EXPECT_TRUE(server->is_open());

    client->disconnect();
    server->close();
}

TEST_F(Http3LoopbackTest, ServerRejectsInvalidOutgoingHeaderField) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/bad-response-field", [](auto ctx) {
        ctx->response().set_header("x-injected", "safe\r\nInjected: bad");
        ctx->response().body() = "not sent";
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    auto client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    auto response = qb::http::run_sync(client->push_request(qb::http::Request{qb::io::uri("/bad-response-field")}));

    EXPECT_EQ(response.status(), qb::http::status::BAD_GATEWAY);
    EXPECT_TRUE(server->is_open());

    client->disconnect();
    server->close();
}

// ---------------------------------------------------------------------------
// Graceful shutdown
// ---------------------------------------------------------------------------

TEST_F(Http3LoopbackTest, GracefulShutdownClosesCurrentConnectionOnly) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/ping", [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = "pong-before-shutdown";
        ctx->complete();
    });
    server->router().get("/again", [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = "new-connection-ok";
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    auto client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    auto response = qb::http::run_sync(client->push_request(qb::http::Request{qb::io::uri("/ping")}));
    ASSERT_EQ(response.status(), qb::http::status::OK);
    ASSERT_TRUE(client->is_connected());

    server->graceful_shutdown();
    pump([&] { return !client->is_connected(); });
    EXPECT_FALSE(client->is_connected());

    auto second_client = qb::http3::make_client(https_origin(port));
    second_client->set_verify_peer(false);
    auto second = qb::http::run_sync(second_client->push_request(qb::http::Request{qb::io::uri("/again")}));
    EXPECT_EQ(second.status(), qb::http::status::OK);
    EXPECT_EQ(second.body().as<std::string>(), "new-connection-ok");

    client->disconnect();
    second_client->disconnect();
    server->close();
}

TEST_F(Http3LoopbackTest, GracefulShutdownWaitsForActiveAsyncContext) {
    const auto                                                    port   = next_port();
    auto                                                          server = qb::http3::make_server();
    std::shared_ptr<qb::http::Context<qb::http3::DefaultSession>> held_context;
    server->router().get("/delayed", [&](auto ctx) { held_context = ctx; });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    std::atomic<bool>  done{false};
    qb::http::Response response;
    auto               client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/delayed")}, [&](qb::http::Response res) {
        response = std::move(res);
        done     = true;
    }));

    pump([&] { return held_context != nullptr; });
    ASSERT_NE(held_context, nullptr);
    ASSERT_TRUE(client->is_connected());

    // Graceful shutdown must NOT complete the in-flight request: the connection
    // stays up and the callback stays pending. Pump for a stable settle window
    // (replacing the original magic for(i<20)) and assert non-completion.
    server->graceful_shutdown();
    run_loop_for(200ms);
    EXPECT_TRUE(client->is_connected());
    EXPECT_FALSE(done.load());

    held_context->response().status() = qb::http::status::OK;
    held_context->response().body()   = "delayed-ok";
    held_context->complete();
    held_context.reset();

    pump([&] { return done.load() && !client->is_connected(); });
    ASSERT_TRUE(done.load());
    EXPECT_EQ(response.status(), qb::http::status::OK);
    EXPECT_EQ(response.body().as<std::string>(), "delayed-ok");
    EXPECT_FALSE(client->is_connected());

    client->disconnect();
    server->close();
}

TEST_F(Http3LoopbackTest, PendingGoawayCallbackMayDisconnectDuringNativeRead) {
    const auto                                                    port   = next_port();
    auto                                                          server = qb::http3::make_server();
    std::shared_ptr<qb::http::Context<qb::http3::DefaultSession>> held_context;
    int                                                           pending_route_calls = 0, late_route_calls = 0;
    server->router().get("/hold", [&](auto ctx) { held_context = ctx; });
    server->router().get("/pending", [&](auto ctx) {
        ++pending_route_calls;
        ctx->text("unexpected pending response");
    });
    server->router().get("/late", [&](auto ctx) {
        ++late_route_calls;
        ctx->text("unexpected late response");
    });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    // What the callbacks capture is declared before the client: it answers what it still holds when it is destroyed.
    int                             active_calls = 0, pending_calls = 0;
    std::size_t                     states_before_disconnect = 0, states_inside_disconnect_callback = 0;
    bool                            connected_after_disconnect = true, reentrant_connect_started = false, reentrant_connect_succeeded = false;
    int                             reentrant_connect_calls = 0, reentrant_connect_calls_inside = -1;
    int                             late_calls = 0, late_batch_calls = 0;
    qb::http3::request_id           late_request_id = 1;
    qb::http::Response              late_response;
    std::vector<qb::http::Response> late_batch_responses;
    qb::http::Response              active_response, pending_response;

    auto client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    client->set_max_concurrent_streams(1);
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/hold")}, [&](qb::http::Response response) {
        ++active_calls;
        active_response = std::move(response);
    }));
    ASSERT_TRUE(pump([&] { return held_context != nullptr; }));
    ASSERT_TRUE(client->is_connected());

    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/pending")}, [&](qb::http::Response response) {
        ++pending_calls;
        pending_response         = std::move(response);
        states_before_disconnect = client->get_stream_state_count();
        client->disconnect(); // executes from nghttp3's GOAWAY callback
        states_inside_disconnect_callback = client->get_stream_state_count();
        connected_after_disconnect        = client->is_connected();
        reentrant_connect_started         = client->connect([&](bool ok, std::string const &) {
            ++reentrant_connect_calls;
            reentrant_connect_succeeded = ok;
        });
        reentrant_connect_calls_inside    = reentrant_connect_calls;
        late_request_id                   = client->push_request_with_id(qb::http::Request{qb::io::uri("/late")}, [&](qb::http::Response late) {
            ++late_calls;
            late_response = std::move(late);
        });
        std::vector<qb::http::Request> late_batch;
        late_batch.emplace_back(qb::io::uri("/late"));
        EXPECT_TRUE(client->push_requests(std::move(late_batch), [&](std::vector<qb::http::Response> late) {
            ++late_batch_calls;
            late_batch_responses = std::move(late);
        }));
    }));
    EXPECT_EQ(pending_calls, 0);
    EXPECT_EQ(pending_route_calls, 0);

    server->graceful_shutdown();
    ASSERT_TRUE(pump([&] { return pending_calls == 1 && active_calls == 1 && !client->is_connected(); }));
    EXPECT_EQ(pending_calls, 1);
    EXPECT_EQ(active_calls, 1);
    EXPECT_EQ(pending_response.status(), qb::http::status::SERVICE_UNAVAILABLE);
    EXPECT_NE(pending_response.body().as<std::string>().find("shutting down"), std::string::npos);
    EXPECT_EQ(active_response.status(), qb::http::status::SERVICE_UNAVAILABLE);
    EXPECT_GT(states_before_disconnect, 0u) << "the callback must run while an HTTP/3 stream still exists";
    EXPECT_GT(states_inside_disconnect_callback, 0u) << "native GOAWAY reading must retain the HTTP/3 connection through the callback";
    EXPECT_FALSE(connected_after_disconnect) << "disconnect must mark the client logically down before teardown";
    EXPECT_TRUE(reentrant_connect_started) << "a handshake asked on nghttp3's active stack waits for the teardown: it is accepted";
    EXPECT_EQ(reentrant_connect_calls_inside, 0) << "the callback of a connect() is never called inside the call";
    EXPECT_EQ(late_request_id, 0u);
    EXPECT_EQ(late_calls, 1);
    EXPECT_EQ(late_response.status(), qb::http::status::SERVICE_UNAVAILABLE);
    EXPECT_EQ(late_response.body().as<std::string>(), "HTTP/3 client disconnect");
    EXPECT_EQ(late_batch_calls, 1);
    ASSERT_EQ(late_batch_responses.size(), 1u);
    EXPECT_EQ(late_batch_responses[0].status(), qb::http::status::SERVICE_UNAVAILABLE);
    EXPECT_EQ(late_batch_responses[0].body().as<std::string>(), "HTTP/3 client disconnect");
    EXPECT_EQ(client->get_stream_state_count(), 0u) << "deferred teardown must finish after the native read returns";
    EXPECT_EQ(pending_route_calls, 0);
    EXPECT_EQ(late_route_calls, 0);
    // The teardown done, the attempt the callback asked for has started. No pass of the loop since: the disconnect() below
    // gives it up, and its callback hears that, once.
    EXPECT_TRUE(client->is_connecting());
    EXPECT_EQ(reentrant_connect_calls, 0);
    client->disconnect();
    EXPECT_EQ(reentrant_connect_calls, 1);
    EXPECT_FALSE(reentrant_connect_succeeded);
    EXPECT_FALSE(client->is_connecting());

    held_context.reset();
    server->close();
}

TEST_F(Http3LoopbackTest, ResponseCallbackMayReleaseLastClientOwnerDuringNativeRead) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/drop-owner", [](auto ctx) { ctx->text("delivered"); });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    int                              calls                  = 0;
    bool                             alive_after_owner_drop = false;
    std::weak_ptr<qb::http3::Client> weak_client; // before the client, which answers what it still holds when it is destroyed
    auto                             client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    weak_client = client;
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/drop-owner")}, [&](qb::http::Response response) {
        ++calls;
        EXPECT_EQ(response.status(), qb::http::status::OK);
        EXPECT_EQ(response.body().as<std::string>(), "delivered");
        if (!weak_client.expired()) // not under the client's destructor (a case that failed): nothing left to drop
            client.reset();
        alive_after_owner_drop = !weak_client.expired();
    }));

    ASSERT_TRUE(pump([&] { return calls == 1; }));
    EXPECT_EQ(calls, 1);
    EXPECT_TRUE(alive_after_owner_drop) << "the native read must keep the client alive through callback return";
    EXPECT_TRUE(weak_client.expired()) << "the endpoint event stack must release its temporary owner afterward";
    server->close();
}

// A failure callback of an explicit disconnect() asks for the next connection and pushes a request. The request is refused,
// as during any close: by the client itself and under one of its callbacks, so on the client's turn, not inside the push
// (Huly QB-1246). The connect() is accepted and waits for the close: its callback is not called inside the call -- it heard
// `false` there -- and hears the outcome of the attempt started once the close has run.
TEST_F(Http3LoopbackTest, ExplicitDisconnectStartsTheConnectItsFailureCallbackAsks) {
    const auto                                                    port   = next_port();
    auto                                                          server = qb::http3::make_server();
    std::shared_ptr<qb::http::Context<qb::http3::DefaultSession>> held_context;
    int                                                           late_route_calls = 0;
    server->router().get("/hold", [&](auto ctx) { held_context = ctx; });
    server->router().get("/late", [&](auto ctx) {
        ++late_route_calls;
        ctx->text("unexpected");
    });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    // What the callbacks capture is declared before the client: it answers what it still holds when it is destroyed.
    int                   failed_calls = 0, connect_calls = 0, connect_calls_inside = -1, late_calls = 0;
    bool                  connected_in_callback = true, connect_started = false, connect_succeeded = false;
    qb::http3::request_id late_id = 1;
    auto                  client  = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/hold")}, [&](qb::http::Response response) {
        ++failed_calls;
        EXPECT_EQ(response.status(), qb::http::status::SERVICE_UNAVAILABLE);
        connected_in_callback = client->is_connected();
        connect_started       = client->connect([&](bool ok, std::string const &) {
            ++connect_calls;
            connect_succeeded = ok;
        });
        connect_calls_inside  = connect_calls;
        late_id               = client->push_request_with_id(qb::http::Request{qb::io::uri("/late")}, [&](qb::http::Response late) {
            ++late_calls;
            EXPECT_EQ(late.status(), qb::http::status::SERVICE_UNAVAILABLE);
        });
    }));
    ASSERT_TRUE(pump([&] { return held_context != nullptr; }));
    ASSERT_TRUE(client->is_connected());

    client->disconnect();
    EXPECT_EQ(failed_calls, 1);
    EXPECT_FALSE(connected_in_callback);
    EXPECT_TRUE(connect_started);
    EXPECT_EQ(connect_calls_inside, 0) << "the callback of a connect() is never called inside the call";
    EXPECT_EQ(connect_calls, 0) << "nor by the close it waits for";
    EXPECT_EQ(late_id, 0u);
    EXPECT_EQ(late_calls, 0) << "the refusal of a push made from a callback was heard inside the push";
    EXPECT_EQ(late_route_calls, 0);
    EXPECT_FALSE(client->is_connected());
    EXPECT_TRUE(client->is_connecting()) << "the close done, the connect() the callback asked for has started";
    ASSERT_TRUE(pump([&] { return connect_calls == 1; }));
    EXPECT_EQ(late_calls, 1) << "the refusal kept for the client's turn is heard once";
    EXPECT_TRUE(connect_succeeded);
    EXPECT_TRUE(client->is_connected());
    EXPECT_EQ(late_route_calls, 0);
    client->disconnect();
    EXPECT_EQ(connect_calls, 1);
    held_context.reset();
    server->close();
}

namespace qb::http3 {

/// What no call of the client's public surface reaches, reached by hand, as the one friend the client declares for it:
/// the addresses of a lookup and the time it took, an attempt started with nothing left of the connect timeout, the
/// count of attempts, the timer of a request.
struct ClientTestPeer {
    /// connect() past its lookup: the addresses a name resolved to are the test's own (no resolver gives two loopback
    /// addresses of which the first is silent, and none is asked for a name that does not exist), and so is the moment
    /// the lookup began.
    static bool
    dial(Client &client, std::vector<qb::io::endpoint> candidates, ConnectionCallback callback,
         std::chrono::steady_clock::time_point began = std::chrono::steady_clock::now()) {
        return client.dial(std::move(candidates), callback ? std::make_unique<Client::connect_place>(std::move(callback)) : nullptr,
                           client.deadline_from(began));
    }
    /// start_attempt() with nothing left of the connect timeout -- where the timer of a share that fired at the deadline
    /// finds it --: how many of @p candidates it dialled.
    static std::size_t
    dialled_with_no_time_left(Client &client, std::vector<qb::io::endpoint> candidates) {
        client._connect_candidates = std::move(candidates);
        client._connect_next       = 0;
        client._is_connecting      = true;
        client._connect_deadline   = std::chrono::steady_clock::now() - std::chrono::milliseconds(1);
        static_cast<void>(client.start_attempt());
        const auto dialled = client._connect_next;
        client.disconnect();
        return dialled;
    }
    /// How many attempts the client has started, over its life.
    static std::uint64_t
    attempts(Client const &client) {
        return client._connect_attempt;
    }
    /// The timer of the one request the client holds, waiting or in flight, set to fire in @p delay; false without one.
    static bool
    time_in(Client &client, qb::duration delay) {
        auto *const request =
            client._active_requests.empty() ? client._pending_requests.first() : client._active_requests.begin()->second.get();
        if (!request || !request->timer)
            return false;
        request->timer->setTimeout(delay);
        return true;
    }
    /// What the client's log gives as the reason its last connect() could start no attempt.
    static const char *
    why_nothing_started(Client const &client) {
        return client.why_nothing_started();
    }
};

/// The server's graceful shutdown as the server records it, read by hand as the one friend the server declares.
struct ServerTestPeer {
    /// The instant the first connection waiting for its final GOAWAY is due at, as the notice recorded it; none when no
    /// connection waits.
    template <typename Derived, typename Session>
    static std::optional<qb::mono_time>
    first_final_goaway_due(internal::server<Derived, Session> const &server) {
        if (server._noticed_connections.empty())
            return std::nullopt;
        return server._noticed_connections.next_due();
    }
    /// Whether every connection's final GOAWAY was asked of its engine (the shutdown set) and the stream carrying it
    /// acknowledged whole by the peer -- what a shutdown waits for besides its request streams --; false with none.
    template <typename Derived, typename Session>
    static bool
    final_goaways_acknowledged(internal::server<Derived, Session> const &server) {
        if (server._connections.empty())
            return false;
        for (auto const &[connection_id, engine] : server._connections)
            if (server._shutdown_connections.find(connection_id) == server._shutdown_connections.end()
                || !engine->control_stream_acknowledged())
                return false;
        return true;
    }
};

} // namespace qb::http3

namespace http3_client_redial_test {

// A client the test takes the connection from in the middle of its own read -- what a close the transport delivers
// re-entrantly is, while nghttp3 reads. The teardown is then deferred to the end of that read.
struct LosingClient : qb::http3::Client {
    using qb::http3::Client::Client;

    void
    lose_connection() {
        qb::io::async::quic::event::connection_closed lost;
        lost.reason_phrase = "lost in the middle of a read";
        dispatch(lost);
    }
};

// The callback a program dials again from: on `false`, connect() again -- bounded here, so that a client that answers
// inside the call is measured by its depth, not by the stack it overflows.
struct Redial {
    qb::http3::Client *client = nullptr; ///< set once the client exists: a Redial is declared before it, and outlives it
    int                dials = 0, heard_true = 0, heard_false = 0, depth = 0, deepest = 0, cap = 64;
    bool               no_address = false; ///< dials past the lookup, with no address: a name that resolved to nothing

    bool
    dial() {
        ++dials;
        qb::http3::ConnectionCallback heard = [this](bool ok, std::string const &) {
            deepest = std::max(deepest, ++depth);
            ++(ok ? heard_true : heard_false);
            if (!ok && dials < cap) {
                static_cast<void>(dial());
            }
            --depth;
        };
        return no_address ? qb::http3::ClientTestPeer::dial(*client, {}, std::move(heard)) : client->connect(std::move(heard));
    }
};

} // namespace http3_client_redial_test

using http3_client_redial_test::LosingClient;
using http3_client_redial_test::Redial;

// A callback that dials again on `false`, asked from a response callback that has just disconnected -- the native read is
// on the stack, the close deferred. The connect() waits for that close and its callback hears the new connection: it was
// answered `false` inside the call, and dialled again from there, without end (Huly QB-1246).
TEST_F(Http3LoopbackTest, ARedialAskedDuringADeferredCloseConnectsOnceTheCloseHasRun) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    Redial             redial;
    int                first_calls = 0, second_calls = 0;
    bool               dial_accepted = false;
    qb::http::Response second;
    auto               client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    redial.client = client.get();
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/ok")}, [&](qb::http::Response response) {
        ++first_calls;
        EXPECT_EQ(response.status(), qb::http::status::OK);
        client->disconnect(); // from nghttp3's read: deferred
        dial_accepted = redial.dial();
    }));
    ASSERT_TRUE(pump([&] { return first_calls == 1 && redial.heard_true + redial.heard_false != 0; }));
    EXPECT_TRUE(dial_accepted);
    EXPECT_EQ(redial.dials, 1);
    EXPECT_EQ(redial.deepest, 1) << "the callback of a connect() is never called inside the call";
    EXPECT_EQ(redial.heard_true, 1);
    EXPECT_EQ(redial.heard_false, 0);
    ASSERT_TRUE(client->is_connected());

    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/ok")}, [&](qb::http::Response response) {
        ++second_calls;
        second = std::move(response);
    }));
    ASSERT_TRUE(pump([&] { return second_calls == 1; }));
    EXPECT_EQ(second.status(), qb::http::status::OK) << "the connection the redial asked for carries the next request";
    client->disconnect();
    server->close();
}

// The same of a connection LOST during the read -- the close the transport delivers there is deferred to the end of that
// read, as an explicit one is. The teardown done, the redial connects; a request in flight whose failure callback throws
// does not keep it from starting.
TEST_F(Http3LoopbackTest, ARedialAskedOfAConnectionLostDuringItsReadConnectsOnceTheTeardownHasRun) {
    for (const bool a_failure_callback_throws : {false, true}) {
        SCOPED_TRACE(a_failure_callback_throws ? "a request in flight, whose failure callback throws" : "nothing else in flight");
        const auto                                                    port   = next_port();
        auto                                                          server = qb::http3::make_server();
        std::shared_ptr<qb::http::Context<qb::http3::DefaultSession>> held_context;
        server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
        server->router().get("/hold", [&](auto ctx) { held_context = ctx; });
        server->router().compile();
        ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

        Redial redial;
        int    held_calls = 0, first_calls = 0;
        bool   dial_accepted = false;
        auto   losing        = std::make_shared<LosingClient>(qb::io::uri(https_origin(port)));
        auto  *client        = losing.get();
        client->set_verify_peer(false);
        client->set_auto_reconnect(false); // nothing but the redial asks for the next connection
        redial.client = client;
        if (a_failure_callback_throws) {
            ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/hold")}, [&](qb::http::Response) {
                ++held_calls;
                throw std::runtime_error("the failure callback of a request in flight");
            }));
            ASSERT_TRUE(pump([&] { return held_context != nullptr; }));
        }
        ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/ok")}, [&](qb::http::Response response) {
            ++first_calls;
            EXPECT_EQ(response.status(), qb::http::status::OK);
            losing->lose_connection(); // from nghttp3's read: the teardown is deferred
            dial_accepted = redial.dial();
        }));
        for (loop_budget time(30s); redial.heard_true + redial.heard_false == 0 && time.left();) {
            try {
                if (!qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT)) {
                    std::this_thread::sleep_for(1ms);
                }
            } catch (std::runtime_error const &) {
                // what the failure callback threw, where the loop lets it out
            }
        }
        EXPECT_EQ(first_calls, 1);
        EXPECT_EQ(held_calls, a_failure_callback_throws ? 1 : 0);
        EXPECT_TRUE(dial_accepted);
        EXPECT_EQ(redial.dials, 1);
        EXPECT_EQ(redial.deepest, 1) << "the callback of a connect() is never called inside the call";
        EXPECT_EQ(redial.heard_true, 1);
        EXPECT_EQ(redial.heard_false, 0);
        EXPECT_TRUE(client->is_connected());
        client->disconnect();
        held_context.reset();
        server->close();
    }
}

// A connect() the client accepted while a close was deferred, then a disconnect(): the last word is the disconnect().
// The connect() is given up -- its callback hears `false` once, from the close -- and no connection starts.
TEST_F(Http3LoopbackTest, ADisconnectAfterAConnectAskedDuringACloseGivesThatConnectUp) {
    const auto                                                    port   = next_port();
    auto                                                          server = qb::http3::make_server();
    std::shared_ptr<qb::http::Context<qb::http3::DefaultSession>> held_context;
    server->router().get("/hold", [&](auto ctx) { held_context = ctx; });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    int  failed_calls = 0, connect_calls = 0, connect_calls_inside = -1;
    bool connect_accepted = false, connect_succeeded = true;
    auto client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/hold")}, [&](qb::http::Response) {
        ++failed_calls;
        connect_accepted     = client->connect([&](bool ok, std::string const &) {
            ++connect_calls;
            connect_succeeded = ok;
        });
        connect_calls_inside = connect_calls;
        client->disconnect();
    }));
    ASSERT_TRUE(pump([&] { return held_context != nullptr; }));

    client->disconnect();
    EXPECT_EQ(failed_calls, 1);
    EXPECT_TRUE(connect_accepted);
    EXPECT_EQ(connect_calls_inside, 0);
    EXPECT_EQ(connect_calls, 1) << "a connect() given up hears, once, from the close that gave it up";
    EXPECT_FALSE(connect_succeeded);
    EXPECT_FALSE(client->is_connecting()) << "and nothing connects for it";
    run_loop_for(100ms);
    EXPECT_FALSE(client->is_connecting());
    EXPECT_FALSE(client->is_connected());
    EXPECT_EQ(connect_calls, 1);
    held_context.reset();
    server->close();
}

// The same of a connection lost during the read: the connect() asked of it there, then a disconnect().
TEST_F(Http3LoopbackTest, ADisconnectAfterAConnectAskedOfAConnectionLostDuringItsReadGivesThatConnectUp) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    int  response_calls = 0, connect_calls = 0, connect_calls_inside = -1;
    bool connect_accepted = false, connect_succeeded = true;
    auto losing = std::make_shared<LosingClient>(qb::io::uri(https_origin(port)));
    losing->set_verify_peer(false);
    losing->set_auto_reconnect(false);
    ASSERT_TRUE(losing->push_request(qb::http::Request{qb::io::uri("/ok")}, [&](qb::http::Response) {
        ++response_calls;
        losing->lose_connection(); // from nghttp3's read: the teardown is deferred
        connect_accepted     = losing->connect([&](bool ok, std::string const &) {
            ++connect_calls;
            connect_succeeded = ok;
        });
        connect_calls_inside = connect_calls;
        losing->disconnect();
    }));
    ASSERT_TRUE(pump([&] { return response_calls == 1 && connect_calls != 0; }));
    EXPECT_TRUE(connect_accepted);
    EXPECT_EQ(connect_calls_inside, 0);
    EXPECT_EQ(connect_calls, 1) << "a connect() given up hears, once, from the close that gave it up";
    EXPECT_FALSE(connect_succeeded);
    run_loop_for(100ms);
    EXPECT_FALSE(losing->is_connecting()) << "and nothing connects for it";
    EXPECT_FALSE(losing->is_connected());
    EXPECT_EQ(connect_calls, 1);
    server->close();
}

// The same, the disconnect() made from ANOTHER callback: the failure callback of a request that was in flight when the
// connection was lost. The connect() asked of the lost connection waits for the end of its teardown, and that callback
// runs in that teardown, with no read on the stack: its disconnect() is the close itself, and the caller's last word. The
// connect() is given up -- its callback hears `false` once --: disconnect() never starts a connect() asked before it (one
// its own callbacks ask starts at its end). It started this one itself: it returned with an attempt under way, and the
// callback heard `true` (Huly QB-1246).
TEST_F(Http3LoopbackTest, ADisconnectFromAFailureCallbackGivesUpTheConnectAskedOfTheLostConnection) {
    const auto                                                    port   = next_port();
    auto                                                          server = qb::http3::make_server();
    std::shared_ptr<qb::http::Context<qb::http3::DefaultSession>> held_context;
    server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
    server->router().get("/hold", [&](auto ctx) { held_context = ctx; });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    int  response_calls = 0, held_calls = 0, connect_calls = 0;
    bool connect_accepted = false, connect_succeeded = true, connecting_after_disconnect = true;
    auto losing = std::make_shared<LosingClient>(qb::io::uri(https_origin(port)));
    losing->set_verify_peer(false);
    losing->set_auto_reconnect(false);
    ASSERT_TRUE(losing->push_request(qb::http::Request{qb::io::uri("/hold")}, [&](qb::http::Response response) {
        ++held_calls;
        EXPECT_EQ(response.status(), qb::http::status::SERVICE_UNAVAILABLE);
        losing->disconnect(); // from a failure callback of the teardown: no read on the stack, the close itself
        connecting_after_disconnect = losing->is_connecting();
    }));
    ASSERT_TRUE(pump([&] { return held_context != nullptr; }));
    ASSERT_TRUE(losing->push_request(qb::http::Request{qb::io::uri("/ok")}, [&](qb::http::Response) {
        ++response_calls;
        losing->lose_connection(); // from nghttp3's read: the teardown is deferred
        connect_accepted = losing->connect([&](bool ok, std::string const &) {
            ++connect_calls;
            connect_succeeded = ok;
        });
    }));
    ASSERT_TRUE(pump([&] { return response_calls == 1 && held_calls == 1 && connect_calls != 0; }));
    EXPECT_TRUE(connect_accepted);
    EXPECT_EQ(connect_calls, 1) << "a connect() given up hears, once, from the close that gave it up";
    EXPECT_FALSE(connect_succeeded);
    EXPECT_FALSE(connecting_after_disconnect) << "disconnect() returned with a connection attempt under way";
    run_loop_for(100ms);
    EXPECT_FALSE(losing->is_connecting()) << "and nothing connects for it";
    EXPECT_FALSE(losing->is_connected());
    EXPECT_EQ(connect_calls, 1);
    held_context.reset();
    server->close();
}

namespace http3_client_redial_test {

/// What the coroutine below got past its connect() with, shared with the case that reads it.
struct ConnectAwaited {
    qb::http3::ConnectResult result{true, "not completed"};
    int                      completions = 0;
};

/// A coroutine that awaits connect(), and counts how many times it got past it. It holds the client weakly and its state
/// by value: a case that fails returns -- its client destroyed with it -- before the coroutine has first run, or while
/// it is parked, and the coroutine then runs on a turn of the loop of a later case. Reaching the case's locals, or its
/// client, from there wrote into a dead frame and called into a freed client, and ended the binary with that case.
qb::io::async::task<void>
await_connect(std::weak_ptr<qb::http3::Client> owner, std::shared_ptr<ConnectAwaited> state) {
    auto client = owner.lock();
    if (!client)
        co_return;                       // the case and its client are gone: nobody asks
    auto connecting = client->connect(); // an awaiter, which asks connect() once awaited, through a weak reference
    client.reset();                      // the case owns the client: a parked coroutine does not keep it alive
    state->result = co_await connecting;
    ++state->completions;
}

} // namespace http3_client_redial_test

// connect() awaited for an attempt that cannot start -- an address the network refuses at once: the broadcast address,
// which needs no lookup, and which an endpoint's socket never asks to send to --: the awaiter completes once, `false`,
// with the reason, on a later turn of the loop, as for any attempt that failed.
TEST_F(Http3LoopbackTest, AConnectAwaitedForAnAttemptThatCannotStartCompletesFalseOnce) {
    auto awaited = std::make_shared<http3_client_redial_test::ConnectAwaited>();
    auto client  = qb::http3::make_client("https://255.255.255.255:" + std::to_string(next_port()));
    qb::io::async::coro_scheduler().spawn(http3_client_redial_test::await_connect(client, awaited));
    ASSERT_TRUE(pump([&] { return awaited->completions != 0; }));
    run_loop_for(50ms);
    EXPECT_EQ(awaited->completions, 1);
    EXPECT_FALSE(awaited->result.ok);
    EXPECT_EQ(awaited->result.error_message, "Unable to start QUIC connection");
    EXPECT_FALSE(client->is_connecting());
}

// The same attempt on a client with no shared owner -- a plain object, not make_client()'s --: no later turn can be asked
// for it, so its connect() returns `false` and its callback hears it, once, inside the call, as in 3.3.0 (Huly QB-1284).
TEST_F(Http3LoopbackTest, AClientWithNoSharedOwnerIsToldOnceInsideTheCallOfAnAttemptThatCannotStart) {
    qb::http3::Client        plain{"https://255.255.255.255:" + std::to_string(next_port())};
    std::vector<std::string> told;
    EXPECT_FALSE(plain.connect([&](bool ok, std::string const &error) {
        EXPECT_FALSE(ok);
        told.push_back(error);
    }));
    EXPECT_EQ(told, std::vector<std::string>{"Unable to start QUIC connection"});
    EXPECT_FALSE(plain.is_connecting());
    const auto settle = std::chrono::steady_clock::now() + 50ms;
    while (std::chrono::steady_clock::now() < settle) {
        qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT);
    }
    EXPECT_EQ(told.size(), 1u) << "told again by the loop";
}

// The call that runs a callback goes on with its client: one the callback destroys directly, no shared owner holding it, is
// undefined behaviour, and a Debug build of the module says so (Huly QB-1363). std::exit() from the callback is legal.
TEST(Http3LoopbackDeathTest, AClientDestroyedByItsOwnCallbackStopsADebugBuildAndExitDoesNot) {
    qb::io::async::init(); // the thread's loop, as in any program that has a client
    auto plain = std::make_unique<qb::http3::Client>("https://255.255.255.255:1");
#ifndef NDEBUG
    EXPECT_DEATH((void) plain->connect([&plain](bool, std::string const &) { plain.reset(); }), "destroyed by its own callback");
#endif
    EXPECT_EXIT(
        {
            static auto kept = std::move(plain);
            (void) kept->connect([](bool, std::string const &) { std::exit(0); });
        },
        ::testing::ExitedWithCode(0), "");
}

// The awaiter of the coroutine connect() asks connect() when it is awaited. Awaited from a callback of a close -- a
// coroutine resumed by a loop pumped there, or started by hand, as here -- it completes `false`, "HTTP/3 connection is
// closing", without waiting for a connection, and nothing is queued for it: connect(callback) queues an attempt for the
// end of that close, which cannot come before the callback returns. It waited for that attempt. That `false` is an
// answer the client gives by itself: under a callback it is given on the client's turn, not inside the await -- it was
// completed inline, ahead of whatever the client owed (Huly QB-1246).
TEST_F(Http3LoopbackTest, AConnectAwaitedDuringACloseCompletesFalseOnTheClientsTurn) {
    const auto                                                    port   = next_port();
    auto                                                          server = qb::http3::make_server();
    std::shared_ptr<qb::http::Context<qb::http3::DefaultSession>> held_context;
    server->router().get("/hold", [&](auto ctx) { held_context = ctx; });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    int                                                                 failed_calls = 0;
    std::optional<qb::http3::ConnectResult>                             inside, at_the_turn;
    std::unique_ptr<qb::http::async::awaiter<qb::http3::ConnectResult>> awaited; // before the client: its callback holds it
    auto                                                                client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/hold")}, [&](qb::http::Response) {
        ++failed_calls;
        awaited.reset(new auto(client->connect()));
        awaited->await_suspend(std::noop_coroutine()); // what `co_await` does first: the awaiter asks connect() now
        inside = awaited->await_resume();              // what it holds when await_suspend() returns: nothing yet
    }));
    ASSERT_TRUE(pump([&] { return held_context != nullptr; }));

    client->disconnect();
    EXPECT_EQ(failed_calls, 1);
    ASSERT_TRUE(inside.has_value());
    EXPECT_EQ(inside->error_message, "") << "the awaiter was completed inside the await, under a callback of the client";
    EXPECT_FALSE(client->is_connecting()) << "nothing was queued for the awaiter";
    qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT); // one loop turn: one turn of the client
    at_the_turn = awaited->await_resume();
    EXPECT_FALSE(at_the_turn->ok);
    EXPECT_EQ(at_the_turn->error_message, "HTTP/3 connection is closing");
    run_loop_for(100ms);
    EXPECT_FALSE(client->is_connecting());
    EXPECT_FALSE(client->is_connected());
    held_context.reset();
    server->close();
}

// The same from the response callback of a read that lost its connection: the teardown waits for the end of that read,
// and the awaiter answers `false` on the client's turn. It waited for the teardown's attempt (Huly QB-1246).
TEST_F(Http3LoopbackTest, AConnectAwaitedDuringAReadThatLostItsConnectionCompletesFalseOnTheClientsTurn) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    int                                                                 response_calls = 0;
    std::optional<qb::http3::ConnectResult>                             inside, at_the_turn;
    std::unique_ptr<qb::http::async::awaiter<qb::http3::ConnectResult>> awaited; // before the client: its callback holds it
    auto losing = std::make_shared<LosingClient>(qb::io::uri(https_origin(port)));
    losing->set_verify_peer(false);
    losing->set_auto_reconnect(false);
    ASSERT_TRUE(losing->push_request(qb::http::Request{qb::io::uri("/ok")}, [&](qb::http::Response) {
        ++response_calls;
        losing->lose_connection(); // from nghttp3's read: the teardown is deferred
        awaited.reset(new auto(losing->connect()));
        awaited->await_suspend(std::noop_coroutine());
        inside = awaited->await_resume(); // nothing yet: its answer is the client's own, kept for the client's turn
    }));
    ASSERT_TRUE(pump([&] { return response_calls == 1; }));
    ASSERT_TRUE(inside.has_value());
    EXPECT_EQ(inside->error_message, "") << "the awaiter was completed inside the await, under a callback of the client";
    for (int turn = 0; turn < 3; ++turn) {
        qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT); // the client's turn
    }
    at_the_turn = awaited->await_resume();
    EXPECT_FALSE(at_the_turn->ok);
    EXPECT_EQ(at_the_turn->error_message, "HTTP/3 connection is closing");
    run_loop_for(100ms);
    EXPECT_FALSE(losing->is_connecting()) << "nothing was queued for the awaiter";
    EXPECT_FALSE(losing->is_connected());
    server->close();
}

// The same through run_sync(): a coroutine the callback blocks on, the loop pumped until it completes. It returns at
// once, `false`. With nothing left for the connection to deliver -- the loop run until it is quiet --, it never returned:
// the connect() it asked was queued for the end of the close, and the pump it ran could not get there (Huly QB-1246; it
// answered `false` at once in 3.3.0). A watchdog ends the process, saying so, instead of letting the test hang.
TEST_F(Http3LoopbackTest, ARunSyncOfConnectFromAFailureCallbackOfACloseReturnsFalseAtOnce) {
    const auto                                                    port   = next_port();
    auto                                                          server = qb::http3::make_server();
    std::shared_ptr<qb::http::Context<qb::http3::DefaultSession>> held_context;
    server->router().get("/hold", [&](auto ctx) { held_context = ctx; });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    int                      failed_calls = 0;
    bool                     returned     = false;
    qb::http3::ConnectResult result{true, "not returned"};
    auto                     client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/hold")}, [&](qb::http::Response) {
        ++failed_calls;
        qb::http::test::watchdog bound("run_sync(connect()) from a failure callback of disconnect()", 5s);
        result   = qb::io::async::run_sync(client->connect());
        returned = true;
    }));
    ASSERT_TRUE(pump([&] { return held_context != nullptr; }));
    run_loop_for(100ms); // what the connection still had to deliver is read

    client->disconnect();
    EXPECT_EQ(failed_calls, 1);
    EXPECT_TRUE(returned);
    EXPECT_FALSE(result.ok);
    EXPECT_EQ(result.error_message, "HTTP/3 connection is closing");
    EXPECT_FALSE(client->is_connecting()) << "nothing was queued for it";
    held_context.reset();
    server->close();
}

// The same while the connection still has data to deliver -- the close made as soon as the request was routed: the loop
// run_sync() pumps delivers it. It returns at once, `false`, and nothing connects. The data's read completed the close
// from inside the close, and the attempt connect() then started was the one the awaiter heard: `true`, for a connection
// the close, resumed, then ended -- in 3.3.0 as well (Huly QB-1246).
TEST_F(Http3LoopbackTest, ARunSyncOfConnectFromAFailureCallbackOfACloseReturnsFalseWhileItsConnectionStillDeliversData) {
    const auto                                                    port   = next_port();
    auto                                                          server = qb::http3::make_server();
    std::shared_ptr<qb::http::Context<qb::http3::DefaultSession>> held_context;
    server->router().get("/hold", [&](auto ctx) { held_context = ctx; });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    int                      failed_calls = 0;
    bool                     returned     = false;
    qb::http3::ConnectResult result{true, "not returned"};
    auto                     client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/hold")}, [&](qb::http::Response) {
        ++failed_calls;
        qb::http::test::watchdog bound("run_sync(connect()) from a failure callback of disconnect()", 5s);
        result   = qb::io::async::run_sync(client->connect());
        returned = true;
    }));
    ASSERT_TRUE(pump([&] { return held_context != nullptr; }));

    client->disconnect();
    EXPECT_EQ(failed_calls, 1);
    EXPECT_TRUE(returned);
    EXPECT_FALSE(result.ok);
    EXPECT_EQ(result.error_message, "HTTP/3 connection is closing");
    EXPECT_FALSE(client->is_connecting()) << "nothing was queued for it";
    run_loop_for(100ms);
    EXPECT_FALSE(client->is_connected());
    EXPECT_FALSE(client->is_connecting());
    held_context.reset();
    server->close();
}

// run_sync(client->connect()) from the failure callback of a request whose connection was lost during the read of
// another -- the teardown deferred to the end of that read -- returns at once, `false`, and nothing connects for it. The
// teardown ran that callback inside the endpoint's dispatch: the attempt connect() then started could not be heard -- the
// endpoint delivers its `connected` once that dispatch has returned --, and with no connect timeout run_sync() never
// returned, the server answering (Huly QB-1246; in 3.3.0 as well).
TEST_F(Http3LoopbackTest, ARunSyncOfConnectFromAFailureCallbackOfAConnectionLostDuringAReadReturnsFalseAtOnce) {
    const auto                                                    port   = next_port();
    auto                                                          server = qb::http3::make_server();
    std::shared_ptr<qb::http::Context<qb::http3::DefaultSession>> held_context;
    server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
    server->router().get("/hold", [&](auto ctx) { held_context = ctx; });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    int                      failed_calls = 0, ok_calls = 0;
    bool                     returned = false;
    qb::http3::ConnectResult result{true, "not returned"};
    auto                     losing = std::make_shared<LosingClient>(qb::io::uri(https_origin(port)));
    losing->set_verify_peer(false);
    losing->set_auto_reconnect(false);
    losing->set_connect_timeout(qb::duration::zero());
    ASSERT_TRUE(losing->push_request(qb::http::Request{qb::io::uri("/hold")}, [&](qb::http::Response) {
        ++failed_calls;
        qb::http::test::watchdog bound("run_sync(connect()) from a failure callback of a connection lost during a read", 5s);
        result   = qb::io::async::run_sync(losing->connect());
        returned = true;
    }));
    ASSERT_TRUE(pump([&] { return held_context != nullptr; }));
    ASSERT_TRUE(losing->push_request(qb::http::Request{qb::io::uri("/ok")}, [&](qb::http::Response) {
        ++ok_calls;
        losing->lose_connection(); // from nghttp3's read: the teardown runs at its end
    }));
    ASSERT_TRUE(pump([&] { return failed_calls != 0; }));
    EXPECT_EQ(ok_calls, 1);
    EXPECT_EQ(failed_calls, 1);
    EXPECT_TRUE(returned);
    EXPECT_FALSE(result.ok);
    EXPECT_EQ(result.error_message, "HTTP/3 connection is closing");
    run_loop_for(100ms);
    EXPECT_FALSE(losing->is_connecting()) << "nothing was queued for it";
    held_context.reset();
    server->close();
}

// The same from the failure callback of a request whose connection the server closed, its close read with no read on the
// stack: the teardown runs in the endpoint's dispatch of that close. It returns at once, `false`. The attempt it started
// -- a server back on the port -- was never heard: run_sync() never returned (Huly QB-1246; in 3.3.0 as well).
TEST_F(Http3LoopbackTest, ARunSyncOfConnectFromAFailureCallbackOfAConnectionTheServerClosedReturnsFalseAtOnce) {
    const auto                                                    port   = next_port();
    auto                                                          server = qb::http3::make_server();
    std::shared_ptr<qb::http::Context<qb::http3::DefaultSession>> held_context;
    server->router().get("/hold", [&](auto ctx) { held_context = ctx; });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    int                      failed_calls = 0;
    bool                     returned     = false;
    qb::http3::ConnectResult result{true, "not returned"};
    auto                     client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    client->set_auto_reconnect(false);
    client->set_connect_timeout(qb::duration::zero());
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/hold")}, [&](qb::http::Response) {
        ++failed_calls;
        qb::http::test::watchdog bound("run_sync(connect()) from a failure callback of a connection the server closed", 5s);
        result   = qb::io::async::run_sync(client->connect());
        returned = true;
    }));
    ASSERT_TRUE(pump([&] { return held_context != nullptr; }));

    held_context.reset();
    server->close(); // the connection's close is on its way to the client
    auto again = qb::http3::make_server();
    again->router().get("/hold", [](auto ctx) { ctx->text("again"); });
    again->router().compile();
    ASSERT_TRUE(again->listen(qb::io::uri(https_origin(port)), cert_path(), key_path())) << "the port could not be taken back";
    ASSERT_TRUE(pump([&] { return failed_calls != 0; }));
    EXPECT_EQ(failed_calls, 1);
    EXPECT_TRUE(returned);
    EXPECT_FALSE(result.ok);
    EXPECT_EQ(result.error_message, "HTTP/3 connection is closing");
    run_loop_for(100ms);
    EXPECT_FALSE(client->is_connecting()) << "nothing was queued for it";
    again->close();
}

// run_sync(client->connect()) from the failure callback of a request whose connection closed during its own submission
// -- the transport closes it under the upload's sends, on a connection that is up -- returns at once, `false`, and nothing
// connects for it: that callback answers a connection that has just ended, as every failure's does. It ran after the
// teardown's callbacks, outside their count: run_sync() started the next attempt there and returned its outcome, `true`
// with the server answering. One rule for every close and failure (Huly QB-1246).
TEST_F(Http3LoopbackTest, ARunSyncOfConnectFromTheFailureCallbackOfARequestWhoseSubmissionClosedItsConnectionReturnsFalseAtOnce) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().post("/upload", [](auto ctx) { ctx->text("unexpected"); });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    int                      calls    = 0;
    bool                     returned = false;
    std::string              answer;
    qb::http3::ConnectResult result{true, "not returned"};
    auto                     client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    client->set_auto_reconnect(false);
    client->set_request_timeout(qb::duration::zero());
    auto settings                     = client->settings();
    settings.max_pending_stream_bytes = 16 * 1024;
    client->set_settings(settings);
    client->set_backend(overfilled_by_an_upload()); // a send of the upload below closes the transport
    ASSERT_TRUE(client->connect(nullptr));
    ASSERT_TRUE(pump([&] { return client->is_connected(); }));
    qb::http::Request upload{qb::http::method::POST, qb::io::uri("/upload")};
    upload.body() = std::string(256 * 1024, 'x');
    ASSERT_TRUE(client->push_request(std::move(upload), [&](qb::http::Response response) {
        ++calls;
        answer = response.body().as<std::string>();
        qb::http::test::watchdog bound("run_sync(connect()) from a failure callback of a submission that closed its connection", 5s);
        result   = qb::io::async::run_sync(client->connect());
        returned = true;
    }));
    ASSERT_TRUE(pump([&] { return calls != 0; }));
    EXPECT_EQ(calls, 1);
    EXPECT_EQ(answer, "HTTP/3 connection closed during request submission") << "the submission's own answer";
    EXPECT_TRUE(returned);
    EXPECT_FALSE(result.ok);
    // "At once" is held by the facts, not by a time: only the refusal under a failure callback answers "HTTP/3
    // connection is closing"; an attempt that went on answers `true` or "HTTP/3 connection timeout", and one that hung
    // ends the process at the watchdog. A bound of 1 s told nothing more, and a loaded host could miss it.
    EXPECT_EQ(result.error_message, "HTTP/3 connection is closing");
    run_loop_for(100ms);
    EXPECT_FALSE(client->is_connecting()) << "nothing was queued for it";
    EXPECT_FALSE(client->is_connected());
    server->close();
}

// An attempt that cannot start -- a name that resolves to no address -- is a connection that failed, heard as one: through
// the callback, on a later turn of the loop, as on the HTTP/1.1 and HTTP/2 clients. connect() returns true. It returned
// false and ran the failure of what waited from inside the call (and, before that, called its own callback there): a
// callback that dials again on `false`, and a request whose callback pushes it back, were then called from inside their
// own call, without end (Huly QB-1246). Here both relaunch at every failure, and each is heard one loop turn at a time:
// never nested, and done at its count. No name is looked up: the redials go past the lookup with the answer it gives
// for a name that does not exist, no address; the requests are pushed to an address the network refuses at once.
TEST_F(Http3LoopbackTest, AnAttemptThatCannotStartIsHeardThroughTheLoopAndARelaunchIsNeverNested) {
    Redial redial;
    redial.cap        = 6;
    redial.no_address = true;
    // Before the client, which answers what it still holds when it is destroyed: a case that fails returns with requests
    // owed, and their callbacks are run then.
    int                   pushes = 0, answers = 0, depth = 0, deepest = 0;
    std::function<void()> push;
    auto                  client = qb::http3::make_client("https://255.255.255.255:" + std::to_string(next_port()));
    redial.client                = client.get();
    EXPECT_TRUE(redial.dial());
    EXPECT_EQ(redial.heard_true + redial.heard_false, 0) << "the callback was called inside connect()";
    EXPECT_TRUE(client->is_connecting());
    ASSERT_TRUE(pump([&] { return redial.heard_false == 6; }));
    EXPECT_EQ(redial.dials, 6);
    EXPECT_EQ(redial.heard_true, 0);
    EXPECT_EQ(redial.deepest, 1) << "a redial was answered from inside its own connect()";
    EXPECT_FALSE(client->is_connecting());

    // A request whose callback pushes it back at every failure: one failure a loop turn, the callback never under itself.
    push = [&] {
        ++pushes;
        client->push_request(qb::http::Request{qb::io::uri("/")}, [&](qb::http::Response answered) {
            deepest = std::max(deepest, ++depth);
            ++answers;
            EXPECT_NE(answered.status(), qb::http::status::OK);
            if (pushes < 6) {
                push();
            }
            --depth;
        });
    };
    push();
    EXPECT_EQ(answers, 0) << "a request the client cannot connect for was answered inside its push";
    ASSERT_TRUE(pump([&] { return answers == 6; }));
    EXPECT_EQ(pushes, 6);
    EXPECT_EQ(deepest, 1) << "a request pushed back from its failure callback was answered from inside its own push";
}

// A callback that pushes its request back at every failure -- it never gives up -- is never called from inside its own
// push, and ends by itself (Huly QB-1246). During a disconnect() a push is refused at once, by the client itself: under
// a callback of this client that refusal is kept for the client's turn. Answered inside the push, the callback was
// called from inside its own push without end (the case stops such a run at 64 so that it fails and keeps its stack).
// Two rounds: the request in flight fails with the close, the push its callback makes is refused and heard a turn
// later -- the close has run by then, so the push made there connects and is served.
TEST_F(Http3LoopbackTest, ARequestPushedBackAtEveryFailureOfADisconnectIsNeverAnsweredFromInsideItsOwnPush) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/stall", [](auto) {});
    server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    int                                      pushes = 0, failures = 0, served = 0, depth = 0, deepest = 0;
    std::function<void(std::string const &)> push;
    auto                                     client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    push = [&](std::string const &path) {
        ++pushes;
        client->push_request(qb::http::Request{qb::io::uri(path)}, [&](qb::http::Response response) {
            deepest = std::max(deepest, ++depth);
            if (response.status() == qb::http::status::OK) {
                ++served;
            } else {
                ++failures;
                if (deepest < 64) {
                    push("/ok"); // always: nothing here counts the attempts
                }
            }
            --depth;
        });
    };
    for (int round = 1; round <= 2; ++round) {
        SCOPED_TRACE(round);
        const int failed_before = failures;
        push("/stall");
        ASSERT_TRUE(pump([&] { return client->get_active_request_count() == 1; }));
        client->disconnect();
        EXPECT_EQ(failures - failed_before, 1)
            << "the request in flight is heard inside the close; the refusal of the push its callback made is not";
        ASSERT_TRUE(pump([&] { return served == round || deepest >= 64; }));
        EXPECT_EQ(served, round) << "the request pushed once the close had run was not served";
        EXPECT_EQ(failures - failed_before, 2);
    }
    EXPECT_EQ(pushes, 6) << "two rounds: the request in flight, the one refused during the close, the one served";
    EXPECT_EQ(deepest, 1) << "a request pushed back from its failure callback was answered from inside its own push";
    client->disconnect();
    server->close();
}

// A refusal kept for the client's turn is heard exactly once (Huly QB-1246), whatever happens before that turn. The
// callback that earned it may run the loop: that loop turn is the client's turn, the refusal is heard there, and not
// again once the callback has returned. A callback heard on the client's turn may run the loop as well: what it earned
// is heard once, in that turn or in the next. And the client may be destroyed before any turn: its destructor delivers
// what is still owed, and the turn that was asked finds nothing left.
TEST_F(Http3LoopbackTest, ARefusalKeptForItsTurnIsHeardExactlyOnce) {
    for (const std::string_view then :
         {"its callback runs the loop", "a callback heard on the client's turn runs the loop", "the client is destroyed before the turn"}) {
        SCOPED_TRACE(then);
        int earned = 0, kept_heard = 0, heard_inside_the_push = -1, heard_under_the_callback = -1; // before the client
        // `earn` too, and what it calls: the destructor runs these callbacks, and `client` is empty by then.
        qb::http3::Client *raw       = nullptr; // set once the client exists
        const auto         elsewhere = [] {
            return qb::http::Request{qb::io::uri("https://other.invalid/")};
        }; // refused at once
        const auto earn = [&] {
            ++earned;
            raw->push_request(elsewhere(), [&](qb::http::Response) { ++kept_heard; }); // kept: pushed from a callback
            heard_inside_the_push = kept_heard;
            if (then != "the client is destroyed before the turn") {
                for (int pass = 0; pass < 4; ++pass) {
                    qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT);
                }
            }
            heard_under_the_callback = kept_heard;
        };
        auto client = qb::http3::make_client(https_origin(next_port())); // never connected
        raw         = client.get();
        if (then == "a callback heard on the client's turn runs the loop") {
            raw->push_request(elsewhere(), [&](qb::http::Response) {                 // answered inside the program's push
                raw->push_request(elsewhere(), [&](qb::http::Response) { earn(); }); // kept, and heard on the client's turn
            });
            EXPECT_EQ(earned, 0);
            ASSERT_TRUE(pump([&] { return earned == 1; }));
        } else {
            raw->push_request(elsewhere(), [&](qb::http::Response) { earn(); }); // answered inside the program's push
        }
        EXPECT_EQ(earned, 1);
        EXPECT_EQ(heard_inside_the_push, 0) << "a refusal of a push made from a callback was heard inside the push";
        if (then == "its callback runs the loop") {
            EXPECT_EQ(heard_under_the_callback, 1) << "the loop turns the callback ran did not hear the refusal kept for the client's turn";
        }
        if (then == "the client is destroyed before the turn") {
            EXPECT_EQ(kept_heard, 0);
            client.reset();
            EXPECT_EQ(kept_heard, 1) << "the destructor did not deliver the refusal still owed its turn";
        }
        run_loop_for(100ms);
        EXPECT_EQ(kept_heard, 1) << "a refusal kept for the client's turn is heard once, and once only";
        if (then == "a callback heard on the client's turn runs the loop") {
            RecordProperty("heard_under_a_callback_of_the_turn", heard_under_the_callback); // 0 or 1: in that turn, or the next
        }
    }
}

// A push the client refuses at once is answered inside the push when the program makes it, and that answer may drop the
// last reference to the client (Huly QB-1246): the client lives to the end of the refusal. It was destroyed inside the
// answer, and the refusal then went on counting on it -- a write into freed memory. No connection, no timer, and no weak
// reference either, which would keep the storage: nothing else holds the client here.
TEST_F(Http3LoopbackTest, APushRefusedAtOnceWhoseCallbackDropsTheLastReferenceEndsCleanly) {
    struct Told : qb::http3::Client {
        int &destroyed;
        Told(std::string const &origin, int &count)
            : qb::http3::Client(origin)
            , destroyed(count) {}
        ~Told() {
            ++destroyed;
        }
    };
    for (const std::string_view refusal : {"another origin", "the pending bound"}) {
        SCOPED_TRACE(refusal);
        int         destroyed = 0, destroyed_under_the_callback = -1;
        int         answers = 0; // before the client, as what its callback writes
        auto        client  = std::make_shared<Told>(https_origin(next_port()), destroyed);
        auto *const raw     = client.get();
        if (refusal == "the pending bound") {
            client->set_max_pending_requests(0);
        }
        const bool accepted = raw->push_request(qb::http::Request{qb::io::uri(refusal == "another origin" ? "https://other.invalid/" : "/")},
                                                [&](qb::http::Response response) {
                                                    ++answers;
                                                    EXPECT_NE(response.status(), qb::http::status::OK);
                                                    if (destroyed == 0) // the last reference -- not under its destructor
                                                        client.reset();
                                                    destroyed_under_the_callback = destroyed;
                                                });
        EXPECT_EQ(answers, 1);
        EXPECT_EQ(destroyed_under_the_callback, 0) << "the client was destroyed under the callback of its own refusal"; // in any build
        EXPECT_EQ(accepted, refusal == "another origin") << "the bound refuses by its return value too";
        EXPECT_EQ(destroyed, 1) << "something else held the client";
    }
}

// The callback of a close may run the loop (Huly QB-1246): each loop turn it runs is a turn of the client, which hears
// what is owed as that turn starts and no more. Here the callback pushes its request back at every failure -- it never
// gives up --, and the one the close calls runs four loop turns: each hears one kept refusal, a single call under it,
// and keeps the refusal of the push that callback makes for the next. Heard there as a plain call, each was answered
// inside its own push -- three deep and more, without end where the loop delivers what it keeps (the case stops such a
// run at its sixty-fourth failure). Every push is answered once, and the request pushed once the close has run is
// served.
TEST_F(Http3LoopbackTest, ARequestPushedBackUnderACallbackOfACloseThatRunsTheLoopIsHeardOneATurn) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/stall", [](auto) {});
    server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    int                                      pushes = 0, failures = 0, served = 0, depth = 0, deepest = 0, under_the_close = -1;
    std::function<void(std::string const &)> push;
    auto                                     client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    push = [&](std::string const &path) {
        ++pushes;
        client->push_request(qb::http::Request{qb::io::uri(path)}, [&](qb::http::Response response) {
            deepest = std::max(deepest, ++depth);
            if (response.status() == qb::http::status::OK) {
                ++served;
            } else {
                const int mine = ++failures;
                if (failures < 64) {
                    push("/ok"); // always: nothing here counts the attempts
                }
                if (mine == 1) { // the callback the close calls: it runs the loop
                    for (int pass = 0; pass < 4; ++pass) {
                        qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT);
                    }
                    under_the_close = failures - 1; // heard under its loop turns
                }
            }
            --depth;
        });
    };
    push("/stall");
    ASSERT_TRUE(pump([&] { return client->get_active_request_count() == 1; }));
    client->disconnect();
    EXPECT_EQ(under_the_close, 4) << "one kept refusal for each loop turn the callback of the close ran";
    EXPECT_EQ(deepest, 2) << "a kept refusal heard in a turn answered, inside the push, the request its callback pushed back";
    ASSERT_TRUE(pump([&] { return served == 1 || failures >= 64; }));
    EXPECT_EQ(served, 1) << "the request pushed once the close had run was not served";
    EXPECT_EQ(failures, 6) << "the request in flight, four refusals under the close, one after it";
    EXPECT_EQ(failures + served, pushes) << "a push was not answered once";
    EXPECT_EQ(deepest, 2);
    client->disconnect();
    server->close();
}

// The batch form of the rule (Huly QB-1246): a batch whose members are all refused at once -- every one for another
// origin here -- is one refusal. Answered inside the push the program makes, and on the loop's next turn when that push is
// made from inside the answer of another. It was answered inside every push: a callback that pushes its batch back at
// every refusal was called from inside its own push, ten deep here, without end otherwise.
TEST_F(Http3LoopbackTest, ABatchPushedBackAtEveryRefusalIsNeverAnsweredFromInsideItsOwnPush) {
    int                   pushes = 0, calls = 0, depth = 0, deepest = 0;
    std::function<void()> push;
    auto                  client = qb::http3::make_client(https_origin(next_port())); // never connected
    push                         = [&] {
        ++pushes;
        std::vector<qb::http::Request> two;
        two.emplace_back(qb::io::uri("https://other.invalid/a"));
        two.emplace_back(qb::io::uri("https://other.invalid/b"));
        EXPECT_TRUE(client->push_requests(std::move(two), [&](std::vector<qb::http::Response> responses) {
            deepest = std::max(deepest, ++depth);
            ++calls;
            EXPECT_EQ(responses.size(), 2u);
            for (auto const &response : responses) {
                EXPECT_EQ(response.status(), qb::http::status::BAD_REQUEST);
            }
            if (pushes < 10) {
                push();
            }
            --depth;
        }));
    };
    push();
    EXPECT_EQ(calls, 1) << "the batch the program pushes is answered inside its push";
    ASSERT_TRUE(pump([&] { return calls == 10; }));
    run_loop_for(50ms);
    EXPECT_EQ(calls, 10);
    EXPECT_EQ(pushes, 10);
    EXPECT_EQ(deepest, 1) << "a batch pushed back from its own callback was answered from inside that push";
    EXPECT_FALSE(client->is_connecting());
}

namespace http3_client_order_test {

/// A coroutine that earns a refusal -- kept for the client's turn when it runs under a callback of the client --, then
/// awaits a push of its own, or a batch, and says when it got past it.
qb::io::async::task<void>
refused_then_awaits(qb::http3::Client &client, std::vector<int> &order, int kept, int done, bool batch) {
    client.push_request(qb::http::Request{qb::io::uri("https://other.invalid/")},
                        [&order, kept](qb::http::Response) { order.push_back(kept); });
    if (batch) {
        std::vector<qb::http::Request> two;
        two.emplace_back(qb::io::uri("/stall"));
        two.emplace_back(qb::io::uri("/stall"));
        static_cast<void>(co_await client.push_requests(std::move(two)));
    } else {
        static_cast<void>(co_await client.push_request(qb::http::Request{qb::io::uri("/stall")}));
    }
    order.push_back(done);
}

/// The same, awaiting connect(): from a callback of a close it completes `false` at once -- behind what is owed.
qb::io::async::task<void>
refused_then_connects(qb::http3::Client &client, std::vector<int> &order, int kept, int done) {
    client.push_request(qb::http::Request{qb::io::uri("https://other.invalid/")},
                        [&order, kept](qb::http::Response) { order.push_back(kept); });
    const auto connected = co_await client.connect();
    order.push_back(connected ? -done : done);
}

} // namespace http3_client_order_test

// The answers come in the order the client came to owe them (Huly QB-1246): one queue, oldest first, heard on the
// client's turn. While a refusal is kept for that turn, every answer that comes after it takes its place behind it --
// the refusal of a push the program makes next, an empty batch, the failures of a disconnect() the same callback
// calls, the `false` of a connect() that close gives up, a coroutine push completed at once, a response. Each of those
// was given at once, ahead of the refusal still waiting for its turn.
TEST_F(Http3LoopbackTest, ARefusalKeptIsHeardBeforeAnyAnswerGivenAfterIt) {
    const auto elsewhere = [] {
        return qb::http::Request{qb::io::uri("https://other.invalid/")};
    }; // refused at once: 400
    const auto settle = [] {
        run_loop_for(50ms);
    };
    {
        SCOPED_TRACE("a refusal of the program's next push");
        std::vector<int> order; // declared before the client: its destructor may still hear a refusal
        auto             client = qb::http3::make_client(https_origin(next_port())); // never connected
        client->push_request(elsewhere(), [&](qb::http::Response) {
            order.push_back(1);
            client->push_request(elsewhere(), [&](qb::http::Response) { order.push_back(2); }); // kept: pushed from a callback
        });
        EXPECT_EQ(order, (std::vector<int>{1}));
        client->push_request(elsewhere(), [&](qb::http::Response) { order.push_back(3); }); // behind what is owed
        EXPECT_EQ(order, (std::vector<int>{1})) << "an answer was given inside the push with another one owed before it";
        settle();
        EXPECT_EQ(order, (std::vector<int>{1, 2, 3}));
    }
    {
        SCOPED_TRACE("an empty batch the same callback pushes");
        std::vector<int> order; // declared before the client: its destructor may still hear a refusal
        auto             client = qb::http3::make_client(https_origin(next_port())); // never connected
        client->push_request(elsewhere(), [&](qb::http::Response) {
            order.push_back(1);
            client->push_request(elsewhere(), [&](qb::http::Response) { order.push_back(2); }); // kept
            client->push_requests({}, [&](std::vector<qb::http::Response>) { order.push_back(4); });
        });
        EXPECT_EQ(order, (std::vector<int>{1})) << "an empty batch was answered under a callback of this client";
        settle();
        EXPECT_EQ(order, (std::vector<int>{1, 2, 4}));
    }
    {
        SCOPED_TRACE("the failures of a disconnect() the same callback calls");
        std::vector<int> order; // declared before the client: its destructor may still hear a refusal
        const auto       port   = next_port();
        auto             server = qb::http3::make_server();
        server->router().get("/stall", [](auto) {});
        server->router().compile();
        ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
        auto client = qb::http3::make_client(https_origin(port));
        client->set_verify_peer(false);
        client->push_request(qb::http::Request{qb::io::uri("/stall")}, [&](qb::http::Response) { order.push_back(9); }); // in flight
        ASSERT_TRUE(pump([&] { return client->get_active_request_count() == 1; }));
        client->push_request(elsewhere(), [&](qb::http::Response) {
            order.push_back(1);
            client->push_request(elsewhere(), [&](qb::http::Response) { order.push_back(2); }); // kept
            client->disconnect();                                                               // fails the request in flight
        });
        EXPECT_EQ(order, (std::vector<int>{1})) << "the failure of the close overtook the refusal owed before it";
        settle();
        EXPECT_EQ(order, (std::vector<int>{1, 2, 9}));
        server->close();
    }
    {
        SCOPED_TRACE("the `false` of a connect() the close gives up");
        std::vector<int> order; // declared before the client: its destructor may still hear a refusal
        auto             client = qb::http3::make_client(https_origin(next_port())); // nobody answers there
        client->set_verify_peer(false);
        ASSERT_TRUE(client->connect([&](bool ok, std::string const &) {
            EXPECT_FALSE(ok);
            order.push_back(7);
        }));
        ASSERT_TRUE(client->is_connecting());
        client->push_request(elsewhere(), [&](qb::http::Response) {
            order.push_back(1);
            client->push_request(elsewhere(), [&](qb::http::Response) { order.push_back(2); }); // kept
            client->disconnect();                                                               // gives the connect() up
        });
        EXPECT_EQ(order, (std::vector<int>{1})) << "the callback of the connect() overtook the refusal owed before it";
        settle();
        EXPECT_EQ(order, (std::vector<int>{1, 2, 7}));
    }
    {
        SCOPED_TRACE("the coroutine pushes a callback of a close completes at once");
        std::vector<int> order; // declared before the client: its destructor may still hear a refusal
        const auto       port   = next_port();
        auto             server = qb::http3::make_server();
        server->router().get("/stall", [](auto) {});
        server->router().compile();
        ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
        auto client = qb::http3::make_client(https_origin(port));
        client->set_verify_peer(false);
        client->push_request(qb::http::Request{qb::io::uri("/stall")}, [&](qb::http::Response) { // in flight: fails with the close
            order.push_back(9);
            qb::http::test::watchdog bound("run_sync() of a push from the callback of a close", 10s);
            // Each coroutine earns a refusal (3, then 5), kept for the client's turn, and awaits a push the close completes
            // at once: completed behind that refusal, by a loop turn run_sync() runs, it gets past its await after it.
            qb::io::async::run_sync(http3_client_order_test::refused_then_awaits(*client, order, 3, 10, false));
            qb::io::async::run_sync(http3_client_order_test::refused_then_awaits(*client, order, 5, 11, true));
            // And one that awaits connect(): its `false` at once is an answer the client gives by itself too (7, then 12).
            qb::io::async::run_sync(http3_client_order_test::refused_then_connects(*client, order, 7, 12));
        });
        ASSERT_TRUE(pump([&] { return client->get_active_request_count() == 1; }));
        client->disconnect();
        EXPECT_EQ(order, (std::vector<int>{9, 3, 10, 5, 11, 7, 12}))
            << "a coroutine push or connect() completed at once overtook the refusal owed before it";
        settle();
        EXPECT_EQ(order, (std::vector<int>{9, 3, 10, 5, 11, 7, 12}));
        server->close();
    }
    {
        SCOPED_TRACE("a response that comes while the callback runs the loop");
        std::vector<int> order; // declared before the client: its destructor may still hear a refusal
        const auto       port   = next_port();
        auto             server = qb::http3::make_server();
        server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
        server->router().compile();
        ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
        auto client = qb::http3::make_client(https_origin(port));
        client->set_verify_peer(false);
        ASSERT_TRUE(client->connect(nullptr));
        ASSERT_TRUE(pump([&] { return client->is_connected(); }));
        client->push_request(qb::http::Request{qb::io::uri("/ok")}, [&](qb::http::Response response) { // its response is on its way
            EXPECT_EQ(response.status(), qb::http::status::OK);
            order.push_back(9);
        });
        client->push_request(elsewhere(), [&](qb::http::Response) {
            order.push_back(1);
            client->push_request(elsewhere(), [&](qb::http::Response) { order.push_back(2); }); // kept
            for (loop_budget time(30s); order.size() < 3 && time.left();) {
                qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT); // the loop turns of this callback: the client's turn, and the response
            }
        });
        EXPECT_EQ(order, (std::vector<int>{1, 2, 9})) << "the response overtook the refusal owed before it";
        client->disconnect();
        server->close();
    }
}

namespace http3_client_lifetime_test {

/// A client that tells when it is destroyed.
struct Told : qb::http3::Client {
    int &destroyed;
    Told(std::string const &origin, int &count)
        : qb::http3::Client(origin)
        , destroyed(count) {}
    ~Told() {
        ++destroyed;
    }
};

} // namespace http3_client_lifetime_test

// A batch refused whole -- every member for another origin -- has its one answer given inside the push the program makes,
// and that answer may drop the last reference to the client (Huly QB-1246): the client lives to the end of that push.
// Destroyed inside the answer, the push went on in freed memory. Both ways of owning the client: one allocation with its
// count, and apart from it.
TEST_F(Http3LoopbackTest, ABatchRefusedWholeWhoseCallbackDropsTheLastReferenceEndsCleanly) {
    using http3_client_lifetime_test::Told;
    for (const std::string_view owned : {"one allocation", "apart"}) {
        SCOPED_TRACE(owned);
        int         destroyed = 0, destroyed_under_the_callback = -1, answers = 0;
        const auto  origin = https_origin(next_port());
        auto        client = owned == "apart" ? std::shared_ptr<Told>(new Told(origin, destroyed)) : std::make_shared<Told>(origin, destroyed);
        auto *const raw    = client.get();
        std::vector<qb::http::Request> two;
        two.emplace_back(qb::io::uri("https://other.invalid/a"));
        two.emplace_back(qb::io::uri("https://other.invalid/b"));
        const bool accepted = raw->push_requests(std::move(two), [&](std::vector<qb::http::Response> responses) {
            ++answers;
            EXPECT_EQ(responses.size(), 2u);
            if (destroyed == 0) // the last reference -- not under the client's destructor (a case that failed)
                client.reset();
            destroyed_under_the_callback = destroyed;
        });
        EXPECT_TRUE(accepted);
        EXPECT_EQ(answers, 1);
        EXPECT_EQ(destroyed_under_the_callback, 0) << "the client was destroyed under the callback of its own refusal"; // in any build
        EXPECT_EQ(destroyed, 1) << "something else held the client";
    }
}

// The callback of an answer heard on the client's turn may drop the last reference to the client (Huly QB-1246): the
// client lives to the end of that turn, through everything else the turn hears. Here an empty batch is pushed while a
// refusal is owed, and takes its place behind it: the turn hears the refusal, whose callback drops the client, then the
// batch. Heard by a destroyed client -- its destructor delivering what was still owed --, the batch's callback read a
// count of destructions of one. Read in any build. Both ways of owning the client -- with the storage of the object in
// the control block, which a weak reference keeps, and apart from it, which a sanitizer then sees freed.
TEST_F(Http3LoopbackTest, AnEmptyBatchPushedWithARefusalOwedWhoseCallbackDropsTheLastReferenceEndsCleanly) {
    using http3_client_lifetime_test::Told;
    for (const std::string_view owned : {"in one block", "apart"}) {
        SCOPED_TRACE(owned);
        int         destroyed = 0, destroyed_when_the_batch_heard = -1, kept_heard = 0, batch_heard = 0;
        const auto  origin = https_origin(next_port());
        auto        client = owned == "apart" ? std::shared_ptr<Told>(new Told(origin, destroyed)) : std::make_shared<Told>(origin, destroyed);
        auto *const raw    = client.get();
        const auto  elsewhere = [] {
            return qb::http::Request{qb::io::uri("https://other.invalid/")};
        }; // refused at once
        raw->push_request(elsewhere(), [&, raw, elsewhere](qb::http::Response) { // by value: declared after the client
            raw->push_request(elsewhere(), [&](qb::http::Response) {             // kept for its turn
                ++kept_heard;
                if (destroyed == 0) // the last reference -- not under the client's destructor (a case that failed)
                    client.reset();
            });
        });
        EXPECT_EQ(kept_heard, 0);
        raw->push_requests({}, [&](std::vector<qb::http::Response>) {
            ++batch_heard;
            destroyed_when_the_batch_heard = destroyed;
        });
        EXPECT_EQ(kept_heard + batch_heard, 0) << "an answer was given inside the push of the batch, with another owed before it";
        run_loop_for(50ms);
        EXPECT_EQ(kept_heard, 1);
        EXPECT_EQ(batch_heard, 1);
        EXPECT_EQ(destroyed_when_the_batch_heard, 0) << "the batch's callback was called by a destroyed client";
        EXPECT_EQ(destroyed, 1);
    }
}

// The same at the client's destruction, where no later turn exists (Huly QB-1246): a request pushed from a callback the
// destructor runs is answered inside its push, and one pushed from inside THAT answer is refused by the return value
// alone, its callback destroyed unheard. Three pushes, two answers, never deeper than two.
TEST_F(Http3LoopbackTest, ARequestPushedBackFromTheDestructorsCallbacksEndsAtItsSecondPush) {
    const auto            silent = next_port();
    int                   pushes = 0, answers = 0, depth = 0, deepest = 0;
    std::vector<bool>     accepted;
    qb::http3::Client    *raw = nullptr;
    std::function<void()> push;
    push = [&] {
        const auto index = static_cast<std::size_t>(pushes++); // a push returns after the ones its callback makes
        accepted.resize(index + 1);
        accepted[index] = raw->push_request(qb::http::Request{qb::io::uri("/")}, [&](qb::http::Response response) {
            deepest = std::max(deepest, ++depth);
            ++answers;
            EXPECT_NE(response.status(), qb::http::status::OK);
            if (deepest < 64) {
                push();
            }
            --depth;
        });
    };
    {
        auto client = qb::http3::make_client(https_origin(silent));
        client->set_verify_peer(false);
        raw = client.get();
        push(); // queued behind a connection nobody answers
        ASSERT_TRUE(client->is_connecting());
    } // destroyed with that request waiting
    EXPECT_EQ(pushes, 3);
    EXPECT_EQ(answers, 2);
    EXPECT_EQ(deepest, 2);
    EXPECT_EQ(accepted, (std::vector<bool>{true, true, false}));
}

// An answer the client gives by itself waits for the client's turn under any callback of this client, with nothing owed
// too (Huly QB-1246): given inside the call, the callback of a `connect()`, of an empty batch or of a cancelled request
// ran under the callback that made the call.
TEST_F(Http3LoopbackTest, AnAnswerTheClientGivesByItselfIsNotGivenUnderACallbackOfThisClient) {
    for (const std::string_view call :
         {"an empty batch", "a connect() on a connected client", "the cancellation of a queued request",
          "the cancellation of a request in flight"}) {
        SCOPED_TRACE(call);
        const auto port   = next_port();
        auto       server = qb::http3::make_server();
        server->router().get("/stall", [](auto) {});
        server->router().compile();
        ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

        int  heard = 0, heard_inside_the_call = -1; // before the client: its callbacks count here
        auto client = qb::http3::make_client(https_origin(port));
        client->set_verify_peer(false);
        ASSERT_TRUE(client->connect(nullptr));
        ASSERT_TRUE(pump([&] { return client->is_connected(); }));
        if (call == "the cancellation of a queued request") {
            client->set_max_concurrent_streams(1); // the one stream is taken: the next request waits in the queue
            client->push_request(qb::http::Request{qb::io::uri("/stall")}, [](qb::http::Response) {});
            ASSERT_TRUE(pump([&] { return client->get_active_request_count() == 1; }));
        }
        client->push_request(qb::http::Request{qb::io::uri("https://other.invalid/")}, [&](qb::http::Response) {
            // Answered inside the program's push: one callback of this client on the stack, and nothing owed.
            if (call == "an empty batch") {
                EXPECT_TRUE(client->push_requests({}, [&](std::vector<qb::http::Response>) { ++heard; }));
            } else if (call == "a connect() on a connected client") {
                EXPECT_TRUE(client->connect([&](bool, std::string const &) { ++heard; }));
            } else {
                const auto pushed = client->push_request_with_id(qb::http::Request{qb::io::uri("/stall")}, [&](qb::http::Response response) {
                    EXPECT_EQ(response.status(), qb::http::status::CLIENT_CLOSED_REQUEST);
                    ++heard;
                });
                EXPECT_NE(pushed, 0u);
                EXPECT_TRUE(client->cancel_request(pushed));
            }
            heard_inside_the_call = heard;
        });
        EXPECT_EQ(heard_inside_the_call, 0) << "an answer the client gives by itself was given under a callback of this client";
        run_loop_for(50ms);
        EXPECT_EQ(heard, 1);
        client->disconnect();
        server->close();
    }
}

// The failures of a disconnect() are answers the client gives by itself, as a cancellation's is: the program asked for
// them (Huly QB-1246). Called from a callback of this client, disconnect() gives them on the client's turn -- the
// failure of a request, the answer of a batch, the `false` of a connect() still waiting --; called with no callback on
// the stack and nothing owed, inside the call, as before. They were the loop's answers, given inside the call whoever
// made it -- 3.3.0 gave them so too --: an answer of the client ran inside another with no loop turn of the program's.
TEST_F(Http3LoopbackTest, TheFailuresOfADisconnectACallbackCallsAreHeardOnTheClientsTurn) {
    for (const std::string_view what : {"a request in flight", "a batch in flight", "a request in the queue", "a connect() still waiting"}) {
        SCOPED_TRACE(what);
        const auto port   = next_port();
        auto       server = qb::http3::make_server();
        server->router().get("/stall", [](auto) {});
        server->router().compile();
        const bool nobody_answers = what == "a connect() still waiting" || what == "a request in the queue";
        if (!nobody_answers) { // else nobody answers at that port: the connect() waits, and the request behind it
            ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
        }
        int  heard = 0, heard_inside_the_call = -1; // before the client: its callbacks count here
        auto client = qb::http3::make_client(https_origin(port));
        client->set_verify_peer(false);
        const auto start = [&] {
            if (what == "a request in flight" || what == "a request in the queue") {
                client->push_request(qb::http::Request{qb::io::uri("/stall")}, [&](qb::http::Response) { ++heard; });
            } else if (what == "a batch in flight") {
                std::vector<qb::http::Request> two;
                two.emplace_back(qb::io::uri("/stall"));
                two.emplace_back(qb::io::uri("/stall"));
                client->push_requests(std::move(two), [&](std::vector<qb::http::Response> responses) {
                    EXPECT_EQ(responses.size(), 2u);
                    ++heard;
                });
            } else {
                EXPECT_TRUE(client->connect([&](bool ok, std::string const &) {
                    EXPECT_FALSE(ok);
                    ++heard;
                }));
            }
        };
        const auto under_way = [&] {
            return nobody_answers ? client->is_connecting() : client->get_active_request_count() == (what == "a batch in flight" ? 2u : 1u);
        };
        start();
        ASSERT_TRUE(pump(under_way));
        client->push_request(qb::http::Request{qb::io::uri("https://other.invalid/")}, [&](qb::http::Response) { // answered inside the push
            client->disconnect();
            heard_inside_the_call = heard;
        });
        EXPECT_EQ(heard_inside_the_call, 0) << "an answer of a disconnect() was heard under the callback that called it";
        EXPECT_EQ(heard, 0);
        ASSERT_TRUE(pump([&] { return heard == 1; }));
        start(); // and with no callback on the stack and nothing owed: inside the call
        ASSERT_TRUE(pump(under_way));
        client->disconnect();
        EXPECT_EQ(heard, 2) << "the program's own disconnect() did not answer inside the call";
        server->close();
    }
}

// Ten requests in flight whose callbacks each push their request back and call disconnect(), in either order, while the
// program calls disconnect() once (Huly QB-1246): one failure is heard inside that call, one deep, and every other
// answer -- the nine other failures, and the refusal of each push made during the close -- on the client's turn.
TEST_F(Http3LoopbackTest, TenRequestsThatPushBackAndDisconnectAreNeverCalledUnderOneAnother) {
    for (const std::string_view first : {"push back, then disconnect()", "disconnect(), then push back"}) {
        SCOPED_TRACE(first);
        const auto port   = next_port();
        auto       server = qb::http3::make_server();
        server->router().get("/stall", [](auto) {});
        server->router().compile();
        ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

        int                   calls = 0, depth = 0, deepest = 0; // before the client
        bool                  stop = false;
        std::function<void()> push; // before the client too: its callbacks call it
        auto                  client = qb::http3::make_client(https_origin(port));
        client->set_verify_peer(false);
        ASSERT_TRUE(client->connect(nullptr));
        ASSERT_TRUE(pump([&] { return client->is_connected(); }));
        push = [&] {
            client->push_request(qb::http::Request{qb::io::uri("/stall")}, [&](qb::http::Response response) {
                EXPECT_NE(response.status(), qb::http::status::OK);
                deepest = std::max(deepest, ++depth);
                if (!stop && ++calls < 2000) {
                    if (first == "push back, then disconnect()") {
                        push();
                        client->disconnect();
                    } else {
                        client->disconnect();
                        push();
                    }
                }
                --depth;
            });
        };
        for (int i = 0; i < 10; ++i) {
            push();
        }
        ASSERT_TRUE(pump([&] { return client->get_active_request_count() == 10; }));
        client->disconnect(); // the program's own
        EXPECT_EQ(calls, 1) << "one failure inside the program's disconnect(): the others wait behind the refusal its callback earned";
        EXPECT_EQ(deepest, 1);
        run_loop_for(100ms);
        stop = true;
        EXPECT_GE(calls, 10);
        EXPECT_EQ(deepest, 1) << "a callback of the client was called under another one";
        run_loop_for(50ms);
        client->disconnect();
        server->close();
    }
}

// An answer the client gives by itself is given inside the call while the client is destroyed, where no turn is left to
// keep it for (Huly QB-1246): an empty batch pushed from a callback the destructor runs.
TEST_F(Http3LoopbackTest, AnEmptyBatchPushedFromACallbackTheDestructorRunsIsAnsweredInsideThePush) {
    int answers = 0, batches = 0, batches_inside_the_push = -1;
    {
        auto client = qb::http3::make_client(https_origin(next_port())); // nobody answers there
        client->set_verify_peer(false);
        client->push_request(qb::http::Request{qb::io::uri("/")}, [&, raw = client.get()](qb::http::Response) { // fails with the client
            ++answers;
            EXPECT_TRUE(raw->push_requests({}, [&](std::vector<qb::http::Response> responses) {
                EXPECT_TRUE(responses.empty());
                ++batches;
            }));
            batches_inside_the_push = batches;
        });
        ASSERT_TRUE(client->is_connecting()); // queued behind a connection nobody answers
    } // destroyed with that request waiting
    EXPECT_EQ(answers, 1);
    EXPECT_EQ(batches_inside_the_push, 1) << "an answer was kept for a turn that a client being destroyed does not have";
    EXPECT_EQ(batches, 1);
}

// Two refusals owed their turn when the client is destroyed with no turn left (Huly QB-1246): the destructor hears
// both, in order and alike. Each is a callback the destructor runs, so the request each pushes back is answered inside
// that push, 503, and accepted.
TEST_F(Http3LoopbackTest, TwoRefusalsOwedWhenTheClientIsDestroyedAreHeardAlike) {
    int               kept = 0, answers = 0;
    std::vector<int>  order;
    std::vector<bool> accepted;
    {
        const auto elsewhere = [] {
            return qb::http::Request{qb::io::uri("https://other.invalid/")};
        }; // refused at once; before the client, whose destructor runs the callbacks that call it
        auto        client = qb::http3::make_client(https_origin(next_port())); // never connected
        auto *const raw    = client.get();
        raw->push_request(elsewhere(), [&, raw](qb::http::Response) {
            for (int i = 1; i <= 2; ++i) {
                raw->push_request(elsewhere(), [&, raw, i](qb::http::Response) { // kept for the client's turn
                    ++kept;
                    order.push_back(i);
                    accepted.push_back(raw->push_request(elsewhere(), [&, i](qb::http::Response response) {
                        EXPECT_EQ(response.status(), qb::http::status::SERVICE_UNAVAILABLE);
                        ++answers;
                        order.push_back(10 * i);
                    }));
                });
            }
        });
        EXPECT_EQ(kept, 0) << "a refusal of a push made from a callback was heard inside the push";
    } // destroyed with both owed, and no turn of the loop
    EXPECT_EQ(kept, 2);
    EXPECT_EQ(answers, 2) << "a push made from a callback the destructor runs was not answered";
    EXPECT_EQ(accepted, (std::vector<bool>{true, true}));
    EXPECT_EQ(order, (std::vector<int>{1, 10, 2, 20})) << "each refusal owed, then the answer of the push its callback made";
}

// A callback the destructor hears -- the answer of what is still owed when the client is destroyed -- may run the loop
// (Huly QB-1246). The turn that was asked for that answer is still in the loop's queue, and the loop the callback runs
// reaches it: it finds no client to hear for, and touches nothing. What the callback pushes then is answered as from
// any callback the destructor runs: inside the push, and by the return value alone from inside that answer. And a
// response on its way when the client is destroyed may come in that loop: its request hears once, the response or the
// close. The client is owned apart from its control block, so that a sanitizer sees the object freed.
TEST_F(Http3LoopbackTest, ACallbackTheDestructorHearsThatRunsTheLoopEndsCleanly) {
    using http3_client_lifetime_test::Told;
    for (const std::string_view with : {"nothing else under way", "a response on its way"}) {
        SCOPED_TRACE(with);
        const auto port   = next_port();
        auto       server = qb::http3::make_server();
        server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
        server->router().compile();
        ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

        int                   destroyed = 0, kept = 0, answers = 0, first = 0;      // before the client: its callbacks count here
        int                   destroyed_when_heard = -1;                            // 1: heard by the destructor, the object's end begun
        int                   second = 0, second_under_the_first = 0, in_first = 0; // a second answer owed behind the first
        std::vector<bool>     accepted;
        std::shared_ptr<Told> client(new Told(https_origin(port), destroyed));
        auto *const           raw = client.get();
        raw->set_verify_peer(false);
        const auto elsewhere = [] {
            return qb::http::Request{qb::io::uri("https://other.invalid/")};
        }; // refused at once
        if (with == "a response on its way") {
            ASSERT_TRUE(raw->connect(nullptr));
            ASSERT_TRUE(pump([&] { return raw->is_connected(); }));
            raw->push_request(qb::http::Request{qb::io::uri("/ok")}, [&](qb::http::Response response) { // submitted at once: in flight
                ++first;
                EXPECT_EQ(response.status(), qb::http::status::OK) << "the case proves nothing: the response on its way did not come";
            });
        }
        raw->push_request(elsewhere(), [&, raw](qb::http::Response) {     // answered inside the program's push
            raw->push_request(elsewhere(), [&, raw](qb::http::Response) { // kept: the destructor's
                ++kept;
                in_first             = 1;
                destroyed_when_heard = destroyed;
                run_loop_for(100ms); // the turn that was asked runs here, and what the connection brings
                EXPECT_TRUE(pump([raw] { return raw->get_active_request_count() == 0; }, 5s))
                    << "the case proves nothing: the response on its way did not come here";
                const bool outer = raw->push_request(qb::http::Request{qb::io::uri("/ok")}, [&, raw](qb::http::Response response) {
                    EXPECT_EQ(response.status(), qb::http::status::SERVICE_UNAVAILABLE);
                    ++answers;
                    accepted.push_back(raw->push_request(qb::http::Request{qb::io::uri("/ok")}, [&](qb::http::Response) { ++answers; }));
                });
                accepted.push_back(outer);
                in_first = 0;
            });
            raw->push_request(elsewhere(), [&](qb::http::Response) { // kept behind it: the destructor's too, once the first has returned
                ++second;
                second_under_the_first += in_first;
            });
        });
        EXPECT_EQ(kept, 0) << "a refusal of a push made from a callback was heard inside the push";
        client.reset(); // the last reference, with those answers owed and their turn asked: no loop turn since
        EXPECT_EQ(destroyed, 1);
        EXPECT_EQ(kept, 1);
        EXPECT_EQ(destroyed_when_heard, 1) << "the answer owed was not heard by the destructor: the case shows nothing";
        EXPECT_EQ(answers, 1)
            << "a push made from a callback the destructor runs is answered inside it; one made from inside that answer is not";
        EXPECT_EQ(accepted, (std::vector<bool>{false, true}));
        EXPECT_EQ(second, 1) << "the second answer owed is heard once";
        EXPECT_EQ(second_under_the_first, 0) << "the turn that was asked heard for a client being destroyed, inside the loop its callback ran";
        run_loop_for(100ms);
        EXPECT_EQ(kept, 1) << "the turn that was asked heard for a client that is gone";
        EXPECT_EQ(second, 1);
        EXPECT_EQ(answers, 1);
        EXPECT_EQ(first, with == "a response on its way" ? 1 : 0) << "the request in flight when the client was destroyed hears once";
        server->close();
    }
}

namespace http3_client_relaunch_test {

/// A callback that pushes its request back at every refusal -- it never gives up -- and then does one thing more.
struct Relaunch {
    int                                pushes = 0, calls = 0, depth = 0, deepest = 0, cap = 200;
    int                                loop_turns         = 0; ///< the loop turns this callback is running, one inside the other
    int                                deepest_loop_turns = 0; ///< the most of them a call found on the stack
    int                                under_another      = 0; ///< calls made under another one with no such turn between the two
    std::function<void()>              then;                   ///< what the callback does once it has pushed its request back
    std::shared_ptr<qb::http3::Client> client;                 ///< last, so destroyed first: its destructor still calls `then`

    void
    push() {
        ++pushes;
        client->push_request(qb::http::Request{qb::io::uri("https://other.invalid/")}, [this](qb::http::Response response) {
            EXPECT_EQ(response.status(), qb::http::status::BAD_REQUEST);
            deepest            = std::max(deepest, ++depth);
            deepest_loop_turns = std::max(deepest_loop_turns, loop_turns);
            under_another += depth != loop_turns + 1;
            if (++calls < cap) {
                push(); // refused at once -- another origin --, and kept for the client's turn: pushed from a callback
                then();
            }
            --depth;
        });
    }

    void
    run_the_loop() {
        ++loop_turns;
        for (int pass = 0; pass < 4; ++pass) {
            qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT);
        }
        --loop_turns;
    }
};

} // namespace http3_client_relaunch_test

// A callback that pushes its request back at every refusal, and then makes a call the client answers by itself -- an
// empty batch, a connect() on a client that is connected, the cancellation of a request that waits in the queue or is
// in flight --, is never called under itself (Huly QB-1246). Such an answer takes its place behind the refusal kept
// for the client's turn. Given inside the call, it heard that refusal first: the callback was called from inside the
// call it had just made, one frame deeper at every refusal -- two hundred deep here, all of them inside the push the
// program made (twenty for the requests in flight, each of which takes a stream).
TEST_F(Http3LoopbackTest, ARequestPushedBackThenACallTheClientAnswersByItselfIsNeverAnsweredUnderItsCallback) {
    using http3_client_relaunch_test::Relaunch;
    for (const std::string_view call :
         {"an empty batch", "a connect() on a connected client", "the cancellation of a queued request",
          "the cancellation of a request in flight"}) {
        SCOPED_TRACE(call);
        const auto port   = next_port();
        auto       server = qb::http3::make_server();
        server->router().get("/stall", [](auto) {});
        server->router().compile();
        int      answered = 0, answered_under_the_callback = 0; // before the client: its callbacks count here
        Relaunch r;
        r.client = qb::http3::make_client(https_origin(port));
        r.client->set_verify_peer(false);
        if (call == "an empty batch") {
            r.then = [&] {
                EXPECT_TRUE(r.client->push_requests({}, [&](std::vector<qb::http::Response> responses) {
                    EXPECT_TRUE(responses.empty());
                    ++answered;
                    answered_under_the_callback += r.depth != 0;
                }));
            };
        } else if (call == "a connect() on a connected client") {
            ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
            ASSERT_TRUE(r.client->connect(nullptr));
            ASSERT_TRUE(pump([&] { return r.client->is_connected(); }));
            r.then = [&] {
                EXPECT_TRUE(r.client->connect([&](bool ok, std::string const &) {
                    EXPECT_TRUE(ok);
                    ++answered;
                    answered_under_the_callback += r.depth != 0;
                }));
            };
        } else {
            if (call == "the cancellation of a request in flight") {
                ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
                ASSERT_TRUE(r.client->connect(nullptr));
                ASSERT_TRUE(pump([&] { return r.client->is_connected(); }));
                r.cap = 20;
            } // else nobody answers at that port: a request pushed there waits in the queue
            r.then = [&] {
                const auto pushed = r.client->push_request_with_id(qb::http::Request{qb::io::uri("/stall")}, [&](qb::http::Response response) {
                    EXPECT_EQ(response.status(), qb::http::status::CLIENT_CLOSED_REQUEST);
                    ++answered;
                    answered_under_the_callback += r.depth != 0;
                });
                EXPECT_NE(pushed, 0u);
                EXPECT_EQ(r.client->get_active_request_count(), call == "the cancellation of a request in flight" ? 1u : 0u);
                EXPECT_TRUE(r.client->cancel_request(pushed));
            };
        }
        r.push();
        EXPECT_EQ(r.calls, 1) << "the push the program makes is refused inside it, and nothing else is heard there";
        EXPECT_EQ(answered, 0) << "an answer the client gives by itself was given under a callback of this client";
        qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT); // one loop turn: one turn of the client
        EXPECT_EQ(r.calls, 2) << "a turn of the client hears what was owed as it started, and no more";
        EXPECT_EQ(answered, 1);
        ASSERT_TRUE(pump([&] { return r.calls == r.cap; }));
        run_loop_for(50ms);
        EXPECT_EQ(r.calls, r.cap);
        EXPECT_EQ(r.pushes, r.cap) << "every push is answered once";
        EXPECT_EQ(answered, r.cap - 1) << "one for each call that pushed back";
        EXPECT_EQ(answered_under_the_callback, 0);
        EXPECT_EQ(r.deepest, 1) << "the callback was called from inside a call it made";
        r.client->disconnect();
        server->close();
    }
}

// The same callback while ten other requests of the client time out in the queue, in two shapes (Huly QB-1246).
// Returning once it has pushed back, it is never called inside another call of this client: every call is exactly one
// deep, whatever the loop brings in between -- the ten timeouts, and the refusals that keep coming. Running the loop
// itself once it has pushed back -- qb::io::async::run() here; run_once(), run_until() and run_sync() are such turns
// too --, it receives inside that loop whatever the client owes, the refusal it has just earned included: it recurses
// once for each refusal, and that recursion is the program's. So that shape checks an invariant, not a depth: every
// call finds on the stack the loop turns this callback is itself running, and one call more. The invariant also held
// on the code before the one queue, whose nesting went through the same loop turns: this is no witness of what
// changed -- the shapes that run no loop are. Every push is answered once in both shapes: the ten the timeouts make,
// and one for each call before the sixtieth.
TEST_F(Http3LoopbackTest, ARequestPushedBackWhileOthersTimeOutIsCalledUnderItselfOnlyThroughTheLoopTurnsItsCallbackRuns) {
    using http3_client_relaunch_test::Relaunch;
    for (const bool runs_the_loop : {false, true}) {
        SCOPED_TRACE(runs_the_loop ? "the callback runs the loop" : "the callback returns");
        int      timed_out = 0; // before the client: its callbacks count here
        Relaunch r;
        r.client = qb::http3::make_client(https_origin(next_port())); // nobody answers there: the requests wait behind a connection
        r.client->set_verify_peer(false);
        r.client->set_connect_timeout(20s);
        r.client->set_request_timeout(150ms);
        r.cap  = 60;
        r.then = [&] {
            if (runs_the_loop) {
                r.run_the_loop();
            }
        };
        for (int i = 0; i < 10; ++i) {
            r.client->push_request(qb::http::Request{qb::io::uri("/stall")}, [&](qb::http::Response response) {
                EXPECT_EQ(response.status(), qb::http::status::REQUEST_TIMEOUT);
                ++timed_out; // runs no loop turn, and is not counted in the depth: the callback that pushes back is
                r.push();
            });
        }
        ASSERT_TRUE(pump([&] { return timed_out == 10 && r.calls == r.pushes && r.calls >= r.cap; }));
        run_loop_for(50ms);
        EXPECT_EQ(timed_out, 10);
        EXPECT_EQ(r.pushes, 69) << "the ten the timeouts made, and one for each of the fifty-nine calls that pushed back";
        EXPECT_EQ(r.calls, 69) << "every push is answered once";
        EXPECT_EQ(r.under_another, 0) << "a call of the callback found something else on the stack than the loop turns it runs itself";
        EXPECT_EQ(r.deepest, r.deepest_loop_turns + 1);
        if (runs_the_loop) {
            RecordProperty("deepest", r.deepest); // measured, not asserted: the recursion of the program, which the loop it runs allows
            RecordProperty("deepest_loop_turns", r.deepest_loop_turns);
        } else {
            EXPECT_EQ(r.deepest_loop_turns, 0);
            EXPECT_EQ(r.deepest, 1) << "a callback that runs no loop turn was called inside another call of this client";
        }
        r.client->disconnect();
    }
}

// A member of a batch refused where it is submitted has its own answer, whatever becomes of the batch, and is counted
// once (Huly QB-1246): its answer is recorded in the batch when it is given. Pushed from a callback of the client, that
// refusal was kept for the client's turn; the client closed before the turn, the close answered the batch for every
// member -- this one with the text of the close, counted as failed a second time.
TEST_F(Http3LoopbackTest, ABatchMemberRefusedBeforeACloseKeepsItsOwnAnswerAndIsCountedOnce) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/stall", [](auto) {});
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    int                             batch_calls = 0; // before the client: its callbacks count here
    std::vector<qb::http::Response> heard;
    auto                            client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    ASSERT_TRUE(client->connect(nullptr));
    ASSERT_TRUE(pump([&] { return client->is_connected(); }));
    const auto [total_before, served_before, failed_before] = client->get_stats();
    client->push_request(qb::http::Request{qb::io::uri("https://other.invalid/")}, [&](qb::http::Response) { // a callback of the client
        std::vector<qb::http::Request> two;
        two.emplace_back(qb::http::method::POST, qb::io::uri("/refused")); // a field no trailer section may carry: refused where submitted
        two.back().trailers().set_header("content-length", "7");
        two.back().body() = "payload";
        two.emplace_back(qb::io::uri("/stall")); // in flight when the client closes
        EXPECT_TRUE(client->push_requests(std::move(two), [&](std::vector<qb::http::Response> responses) {
            ++batch_calls;
            heard = std::move(responses);
        }));
        client->disconnect();
    });
    run_loop_for(50ms);
    EXPECT_EQ(batch_calls, 1);
    ASSERT_EQ(heard.size(), 2u);
    EXPECT_EQ(heard[0].status(), qb::http::status::BAD_REQUEST);
    EXPECT_EQ(heard[0].body().as<std::string>(), "HTTP/3 request trailer field `content-length` cannot be sent: a trailer section must not "
                                                 "carry it (framing, connection, routing, proxy authentication)")
        << "the member refused before the close lost its own answer";
    EXPECT_EQ(heard[1].body().as<std::string>(), "HTTP/3 client disconnect");
    const auto [total, served, failed] = client->get_stats();
    EXPECT_EQ(total - total_before, 3u);
    EXPECT_EQ(served, served_before);
    EXPECT_EQ(failed - failed_before, 3u) << "the request for another origin and the two members, each once";
    server->close();
}

// The coroutine push_request() and push_requests() take the rule of the coroutine connect() (Huly QB-1246): awaited
// from a callback of a failure, they complete at once, 503 "HTTP/3 connection is closing". The callback form queues the
// request behind the next attempt, whose `connected` the endpoint delivers only once its dispatch has returned: a
// run_sync() of the coroutine form there waited for that attempt's connect timeout -- it answered "HTTP/3 connection
// timeout" -- or for the request's.
TEST_F(Http3LoopbackTest, ARunSyncOfAPushFromACallbackOfAnAttemptThatTimedOutIsAnsweredAtOnce) {
    const auto                      silent = next_port();
    int                             failed = 0;
    qb::http::Response              single;
    std::vector<qb::http::Response> batch; // before the client, which answers the connect() it still holds when it is destroyed
    auto                            client = qb::http3::make_client(https_origin(silent));
    client->set_verify_peer(false);
    client->set_connect_timeout(300ms);
    client->set_request_timeout(2s);
    ASSERT_TRUE(client->connect([&](bool ok, std::string const &) {
        EXPECT_FALSE(ok);
        ++failed;
        client->set_connect_timeout(3s); // what a coroutine that waits for the next attempt waits for: it is told that timeout
        qb::http::test::watchdog bound("run_sync(push_request()) from the callback of an attempt that timed out", 10s);
        single = qb::io::async::run_sync(client->push_request(qb::http::Request{qb::io::uri("/")}));
        std::vector<qb::http::Request> two;
        two.emplace_back(qb::io::uri("/"));
        two.emplace_back(qb::io::uri("/"));
        batch = qb::io::async::run_sync(client->push_requests(std::move(two)));
    }));
    ASSERT_TRUE(pump([&] { return failed != 0; }));
    EXPECT_EQ(failed, 1);
    EXPECT_EQ(single.status(), qb::http::status::SERVICE_UNAVAILABLE);
    EXPECT_EQ(single.body().as<std::string>(), "HTTP/3 connection is closing");
    ASSERT_EQ(batch.size(), 2u);
    EXPECT_EQ(batch[0].body().as<std::string>(), "HTTP/3 connection is closing");
    EXPECT_EQ(batch[1].body().as<std::string>(), "HTTP/3 connection is closing");
    EXPECT_FALSE(client->is_connecting()) << "nothing was queued for it";
    client->disconnect();
}

// A host name connects (Huly QB-1246): the client resolves it -- `localhost`, the loopback address of the family the URI
// names -- and hands the QUIC endpoint the address, the name staying the one sent as SNI. Until 3.4 the endpoint was
// handed the name, which it takes for an address: connect() answered that nothing could start.
TEST_F(Http3LoopbackTest, AHostNameIsResolvedAndItsRequestServed) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/named", [](auto ctx) { ctx->text("by name"); });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    int                connected = -1;
    qb::http::Response response;
    bool               answered = false;
    auto               client   = qb::http3::make_client("https://localhost:" + std::to_string(port));
    client->set_verify_peer(false);
    client->set_connect_timeout(5s);
    ASSERT_TRUE(client->connect([&](bool ok, std::string const &) { connected = ok ? 1 : 0; }));
    ASSERT_TRUE(pump([&] { return connected != -1; }));
    ASSERT_EQ(connected, 1) << "a host name did not connect";
    client->push_request(qb::http::Request{qb::io::uri("/named")}, [&](qb::http::Response res) {
        response = std::move(res);
        answered = true;
    });
    ASSERT_TRUE(pump([&] { return answered; }));
    EXPECT_EQ(response.status(), qb::http::status::OK);
    EXPECT_EQ(response.body().as<std::string>(), "by name");
    client->disconnect();
    server->close();
}

// An address that does not answer gives way to the next (Huly QB-1246): QUIC has no refusal to hear, so each address has
// its share of the connect timeout -- the TCP connector's rule, half of what is left for the first of two, two seconds at
// least -- and the next is dialled when it ends, without a word to the callbacks. The first address here is a loopback
// port nothing is bound to, the second the server's.
TEST_F(Http3LoopbackTest, AnAddressThatDoesNotAnswerGivesWayToTheNextWithinTheConnectTimeout) {
    const auto port   = next_port();
    const auto silent = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/second", [](auto ctx) { ctx->text("second address"); });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    int                calls = 0, connected = -1;
    qb::http::Response response;
    bool               answered = false;
    auto               client   = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    client->set_connect_timeout(5s);
    const auto began = std::chrono::steady_clock::now();
    ASSERT_TRUE(qb::http3::ClientTestPeer::dial(*client, {qb::io::endpoint("127.0.0.1", silent), qb::io::endpoint("127.0.0.1", port)},
                                                [&](bool ok, std::string const &) {
                                                    ++calls;
                                                    connected = ok ? 1 : 0;
                                                }));
    // The first address has half of the connect timeout, 2.5 s; QUIC's own bound would give it up a second later.
    ASSERT_TRUE(pump([&] { return calls != 0; }, 2900ms)) << "the second address was not dialled at the end of the first one's share";
    const auto took = std::chrono::steady_clock::now() - began;
    EXPECT_EQ(calls, 1);
    ASSERT_EQ(connected, 1) << "the second address was never dialled";
    EXPECT_GE(took, 2s) << "the first address was given up before its share";
    client->push_request(qb::http::Request{qb::io::uri("/second")}, [&](qb::http::Response res) {
        response = std::move(res);
        answered = true;
    });
    ASSERT_TRUE(pump([&] { return answered; }));
    EXPECT_EQ(response.status(), qb::http::status::OK);
    client->disconnect();
    server->close();
}

// The control: one address that does not answer has the whole connect timeout, and fails at it.
TEST_F(Http3LoopbackTest, ALoneAddressThatDoesNotAnswerFailsAtTheConnectTimeout) {
    const auto  silent = next_port();
    int         calls = 0, connected = -1;
    std::string error;
    auto        client = qb::http3::make_client(https_origin(silent));
    client->set_verify_peer(false);
    client->set_connect_timeout(600ms);
    const auto began = std::chrono::steady_clock::now();
    ASSERT_TRUE(client->connect([&](bool ok, std::string const &message) {
        ++calls;
        connected = ok ? 1 : 0;
        error     = message;
    }));
    ASSERT_TRUE(pump([&] { return calls != 0; }));
    EXPECT_EQ(connected, 0);
    EXPECT_EQ(error, "HTTP/3 connection timeout");
    EXPECT_GE(std::chrono::steady_clock::now() - began, 550ms);
}

namespace http3_client_submit_test {

// A client whose transport hands an exception to a submission. The QUIC endpoint runs two of its virtual hooks inside
// the send a submission makes -- the end of its drain, and the close it delivers when the transport ends under it --,
// and what one of them throws leaves through submit_request(): an allocation does the same from anywhere under it.
struct CutShort : qb::http3::Client {
    using qb::http3::Client::Client;
    enum class at { nowhere, the_end_of_a_send, a_close, a_close_it_then_disconnects };
    at   throws                 = at::nowhere;
    bool disconnects_at_a_close = false; ///< calls disconnect() from the close a send delivers, and throws nothing
    int  skip                   = 0;     ///< at the_end_of_a_send: the sends let through first
    int  times =
        1; ///< at the_end_of_a_send: the sends in a row it throws at -- a hook that goes on throwing, as an allocation that goes on failing
    int         thrown                = 0; ///< how many times it threw
    std::size_t in_flight_when_thrown = 0; ///< the requests in flight when it first threw

    void
    dispatch(qb::io::async::quic::event::connection_closed const &ev) override {
        qb::http3::Client::dispatch(ev); // under a submission: the teardown is deferred to its end
        if (std::exchange(disconnects_at_a_close, false)) {
            disconnect(); // deferred to the end of the submission, and the last word: an explicit close
        }
        if (throws == at::a_close || throws == at::a_close_it_then_disconnects) {
            const bool disconnects = throws == at::a_close_it_then_disconnects;
            throws                 = at::nowhere;
            if (disconnects) {
                disconnect(); // deferred too, and the last word: an explicit close
            }
            if (thrown++ == 0) {
                in_flight_when_thrown = get_active_request_count();
            }
            throw std::runtime_error("thrown inside a submission");
        }
    }

protected:
    void
    after_dispatch_events() override {
        if (throws == at::the_end_of_a_send) {
            if (skip > 0) {
                --skip;
                return;
            }
            if (--times <= 0) {
                throws = at::nowhere;
            }
            if (thrown++ == 0) {
                in_flight_when_thrown = get_active_request_count();
            }
            throw std::runtime_error("thrown inside a submission");
        }
    }
};

/// The hooks of the cases below. Each cuts a submission short, and the connection ends with it, whichever: the two last
/// overfill the transport's queue under the send first, so that the transport is lost under the submission.
struct Hook {
    std::string_view name;
    CutShort::at     where;
    int              times;
    bool             overflows;
};
inline constexpr Hook k_hooks[] = {
    {"thrown at the end of a send", CutShort::at::the_end_of_a_send, 1, false},
    {"thrown at the end of a send and again at the close that follows", CutShort::at::the_end_of_a_send, 2, false},
    {"thrown once the send lost its connection", CutShort::at::a_close, 1, true},
    {"thrown once the send lost its connection and a disconnect() was called", CutShort::at::a_close_it_then_disconnects, 1, true},
};

/// A coroutine that awaits a push the hook cuts short -- armed here, so that the send it throws at is that push's --,
/// then a request the server never answers: what each gave it. It holds the client weakly, locked only to build each
/// awaiter (which asks the client through a weak reference of its own once awaited): a case that fails returns while the
/// coroutine is parked, and a coroutine that kept the client alive pushed its second request on a later case's loop turn,
/// whose failure answered the case's other requests into its dead frame.
qb::io::async::task<void>
awaits_two(std::weak_ptr<CutShort> owner, qb::http::Request first, Hook hook, std::shared_ptr<std::vector<std::string>> said) {
    auto client = owner.lock();
    if (!client)
        co_return; // the case and its client are gone: nobody asks
    client->throws  = hook.where;
    client->times   = hook.times;
    auto first_push = client->push_request(std::move(first));
    client.reset(); // the case owns the client: a parked coroutine does not keep it alive
    try {
        const auto response = co_await first_push;
        said->push_back("first: " + std::to_string(static_cast<int>(response.status().code())));
    } catch (std::exception const &e) {
        said->push_back(std::string("first threw: ") + e.what());
    }
    client = owner.lock();
    if (!client)
        co_return;
    auto second_push = client->push_request(qb::http::Request{qb::io::uri("/stall")});
    client.reset();
    const auto second = co_await second_push;
    said->push_back("second: " + std::to_string(static_cast<int>(second.status().code())));
}

class TableSession;
/// An HTTP/3 server that advertises a QPACK dynamic table, as most servers do and no qb server does: the encoder of a
/// client that talks to it uses the table, and its encoder stream carries instructions. A type of its own, so that the
/// engine built for it -- and for no other owner -- can be given that one setting (the constructor below).
class TableServer : public qb::http3::use<TableServer>::server<TableSession> {};
class TableSession : public qb::http3::use<TableSession>::session<TableServer> {
public:
    using Base = qb::http3::use<TableSession>::session<TableServer>;
    explicit TableSession(TableServer &server)
        : Base(server) {}
};

/// A body no two offsets of which read alike over a short span: a run of bytes sent twice, or missing, shows.
inline std::string
pattern(std::size_t const size, unsigned const salt) {
    std::string out(size, '\0');
    unsigned    x = 2463534242u ^ (salt * 2654435761u);
    for (std::size_t i = 0; i < size; ++i) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        out[i] = static_cast<char>('a' + (x % 26));
    }
    return out;
}

/// A request the engine refuses where it is submitted, with no exception, a stream opened and reset for it: more regular
/// fields than qb::http::protocol_limits::MAX_HEADERS_COUNT, a bound HTTP/1.1 does not hold, 503. It was a trailer field
/// a trailer section must not carry, now refused for its field, 400, before a stream is opened (Huly QB-1246).
inline qb::http::Request
unsendable() {
    qb::http::Request request{qb::io::uri("/ok")};
    for (std::size_t i = 0; i <= qb::http::protocol_limits::MAX_HEADERS_COUNT; ++i) {
        request.set_header("x-n" + std::to_string(i), "1");
    }
    return request;
}

/// Targets no client may send: a query that carries SP, a control byte or DEL as written (the path of a URI holds path
/// characters only: such a byte there fails the parse, and the URI names no target).
struct UnsendableTarget {
    std::string_view what;
    std::string      target;
};
inline const UnsendableTarget k_unsendable_targets[] = {
    {"LF in the query", std::string("/ok?q=a\nb")},
    {"CR in the query", std::string("/ok?q=a\rb")},
    {"0x1F in the query", std::string("/ok?q=a\x1F") + "b"},
    {"DEL in the query", std::string("/ok?q=a\x7F") + "b"},
    {"SP in the query", std::string("/ok?q=a b")},
    {"LF in the path", std::string("/ok/a\nb")},
    {"CR in the path", std::string("/ok/a\rb")},
    {"0x1F in the path", std::string("/ok/a\x1F") + "b"},
    {"DEL in the path", std::string("/ok/a\x7F") + "b"},
    {"SP in the path", std::string("/ok/a b")},
};

} // namespace http3_client_submit_test

namespace qb::protocol::http3 {
/// The engine of http3_client_submit_test::TableServer: the library's constructor, with a dynamic table of 4096 octets
/// advertised where the library pins none. An explicit specialization for that one owner: no other engine is touched.
template <>
inline connection<qb::http3::internal::server<http3_client_submit_test::TableServer, http3_client_submit_test::TableSession>>::connection(
    qb::http3::internal::server<http3_client_submit_test::TableServer, http3_client_submit_test::TableSession> &owner,
    std::uint64_t connection_id, role r)
    : _owner(owner)
    , _role(r)
    , _connection_id(connection_id)
    , _ledger(transport_settings(owner)) {
    nghttp3_settings settings;
    nghttp3_settings_default(&settings);
    settings.qpack_blocked_streams     = 32;
    settings.qpack_max_dtable_capacity = 4096; // the one difference
    settings.max_field_section_size    = detail::max_field_section_size;
    const auto cb                      = callbacks();
    if (nghttp3_conn_server_new(&_conn, &cb, &settings, nghttp3_mem_default(), _anchor.get()) != 0) {
        throw std::runtime_error("nghttp3_conn_server_new failed");
    }
}
} // namespace qb::protocol::http3

// A submission that an exception cuts short inside the call of the program that made it has one outcome: the exception
// (Huly QB-1246). Everything that call pushed is taken back unanswered -- the request, or the whole batch, the members
// already in flight too, and the batch's callback is never called --, the close the submission deferred is finished,
// and the exception leaves the call. Every other request that close ends is answered once. It is the rule of an
// initiating function that throws: its completion handler is never invoked.
// The request was first destroyed unheard, and a close deferred to the end of that submission never run: the client
// stayed "connected" to a transport that was gone. Then the request was answered AND the exception left the call: a
// coroutine caught the exception, awaited its next request, and was resumed at once by the answer of the first, with a
// 200 nobody sent.
TEST_F(Http3LoopbackTest, ASubmissionCutShortInsideThePushThatMadeItHasTheExceptionForItsOneOutcome) {
    using namespace http3_client_submit_test;
    for (const auto &hook : k_hooks) {
        for (const std::string_view form :
             {"push_request()", "push_requests(), at its first member", "push_requests(), at its second member", "co_await push_request()"}) {
            SCOPED_TRACE(hook.name);
            SCOPED_TRACE(form);
            int         own = 0, other = 0, served = 0; // declared before the client: its destructor may still answer
            std::string other_said;
            const auto  said_by_the_coroutine = std::make_shared<std::vector<std::string>>(); // shared: the coroutine may outlive a failed case
            auto       &said                  = *said_by_the_coroutine;
            const auto  port                  = next_port();
            auto        server                = qb::http3::make_server();
            server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
            server->router().get("/stall", [](auto) {});
            server->router().post("/upload", [](auto ctx) { ctx->text("uploaded"); });
            server->router().compile();
            ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

            auto client = std::make_shared<CutShort>(qb::io::uri(https_origin(port)));
            client->set_verify_peer(false);
            client->set_request_timeout(400ms);
            if (hook.overflows) {
                auto quic                     = client->settings();
                quic.max_pending_stream_bytes = 16 * 1024;
                client->set_settings(quic);
                client->set_backend(overfilled_by_an_upload()); // a send of the upload below closes the transport
            }
            ASSERT_TRUE(client->connect(nullptr));
            ASSERT_TRUE(pump([&] { return client->is_connected(); }));
            client->set_request_timeout(qb::duration::zero());
            client->push_request(qb::http::Request{qb::io::uri("/stall")}, [&](qb::http::Response response) { // another request, in flight
                ++other;
                other_said = response.body().as<std::string>();
            });
            ASSERT_TRUE(pump([&] { return client->get_active_request_count() == 1; }));

            qb::http::Request upload{qb::http::method::POST, qb::io::uri("/upload")};
            upload.body()            = std::string(hook.overflows ? 256 * 1024 : 16, 'x');
            const bool second_member = form == "push_requests(), at its second member";
            const auto began         = std::chrono::steady_clock::now();
            if (form != "co_await push_request()") { // the coroutine arms the hook itself, at its push
                client->throws = hook.where;
                client->times  = hook.times;
                client->skip   = second_member && hook.where == CutShort::at::the_end_of_a_send ? 1 : 0; // the first member's one send
            }
            bool threw = false;
            if (form == "push_request()") {
                try {
                    client->push_request(std::move(upload), [&](qb::http::Response) { ++own; });
                } catch (std::runtime_error const &) {
                    threw = true;
                }
            } else if (form == "co_await push_request()") {
                client->set_request_timeout(300ms); // for the second request the coroutine awaits, which nobody answers
                qb::io::async::coro_scheduler().spawn(awaits_two(client, std::move(upload), hook, said_by_the_coroutine));
                ASSERT_TRUE(pump([&] { return !said.empty(); })) << "the coroutine did not get past its first co_await";
                threw = said.front() == "first threw: thrown inside a submission";
            } else {
                std::vector<qb::http::Request> two;
                if (second_member) {
                    two.emplace_back(qb::io::uri("/stall")); // in flight when the second member is cut short
                    two.push_back(std::move(upload));
                } else {
                    two.push_back(std::move(upload));
                    two.emplace_back(qb::io::uri("/stall"));
                }
                try {
                    client->push_requests(std::move(two), [&](std::vector<qb::http::Response>) { ++own; });
                } catch (std::runtime_error const &) {
                    threw = true;
                }
            }
            EXPECT_TRUE(threw) << "the exception did not leave the call";
            EXPECT_EQ(client->thrown, hook.times);
            // The other request, and for a batch cut short at its second member the first, submitted before it.
            EXPECT_EQ(client->in_flight_when_thrown, second_member ? 2u : 1u)
                << "the hook threw at another submission: the case proves nothing";
            if (form != "co_await push_request()") { // (the coroutine has gone on to its second request by now, and dialled for it)
                EXPECT_FALSE(client->is_connected()) << "a submission cut short did not end its connection";
                EXPECT_EQ(client->get_active_request_count(), 0u) << "the close left a request in flight";
                EXPECT_EQ(client->get_stream_state_count(), 0u) << "the close left the engine of the connection it ended";
            }
            EXPECT_EQ(own, 0) << "the call threw and its callback was called";
            if (form == "co_await push_request()") {
                // The second co_await gets its own answer: its request's timeout, not a wake left by the first.
                EXPECT_TRUE(pump([&] { return said.size() == 2; }, 3s));
                ASSERT_EQ(said.size(), 2u);
                EXPECT_EQ(said[1], "second: 408");
                EXPECT_GE(std::chrono::steady_clock::now() - began, 250ms) << "the second co_await was resumed before its request was answered";
                client->set_request_timeout(qb::duration::zero());
            }
            run_loop_for(100ms);
            EXPECT_EQ(own, 0) << "what the call pushed was answered on a later turn";
            EXPECT_EQ(other, 1) << "the other request is answered once, by the close: " << other_said;

            // And the client goes on: a request is served, on a new connection where the old one went.
            client->push_request(qb::http::Request{qb::io::uri("/ok")},
                                 [&](qb::http::Response response) { served += response.status() == qb::http::status::OK ? 1 : 0; });
            EXPECT_TRUE(pump([&] { return served == 1; }, 3s)) << "the client was left unable to serve a request";
            EXPECT_EQ(client->get_active_request_count(), 0u)
                << "something the call pushed was still queued, and was sent with the next request";
            client->disconnect();
            EXPECT_EQ(own, 0);
            EXPECT_EQ(other, 1) << other_said;
            server->close();
        }
    }
}

// Cut short anywhere else, a submission answers its request, 503, exactly once, and the exception goes on to whoever
// ran the pass (Huly QB-1246): the loop submitting a request that waited -- here for a stream, which a timeout frees --,
// or a call the program made for another request -- here a cancellation, which frees the stream too. The hook throws
// once, then twice: the second time at the reset of the stream the submission had opened, which shared a `try` with
// the refusal and left the request unanswered. And it throws where the send loses its connection, with and without a
// disconnect() called there: the close is finished, the request answered once, the next one served on a new connection.
TEST_F(Http3LoopbackTest, ASubmissionCutShortWhereTheLoopOrAnotherCallMadeItAnswersItsRequestOnce) {
    using namespace http3_client_submit_test;
    for (const auto &hook : k_hooks) {
        for (const std::string_view by : {"a timer", "a cancellation of another request"}) {
            SCOPED_TRACE(hook.name);
            SCOPED_TRACE(by);
            int                   first = 0, waiting = 0, served = 0; // declared before the client: its destructor may still answer
            qb::http::Response    heard;
            std::function<void()> arm; // so is this, which the first request's callback calls: assigned once the client exists
            const auto            port   = next_port();
            auto                  server = qb::http3::make_server();
            server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
            server->router().get("/stall", [](auto) {});
            server->router().post("/upload", [](auto ctx) { ctx->text("uploaded"); });
            server->router().compile();
            ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

            auto client = std::make_shared<CutShort>(qb::io::uri(https_origin(port)));
            client->set_verify_peer(false);
            if (hook.overflows) {
                auto quic                     = client->settings();
                quic.max_pending_stream_bytes = 16 * 1024;
                client->set_settings(quic);
                client->set_backend(overfilled_by_an_upload()); // a send of the upload below closes the transport
            }
            ASSERT_TRUE(client->connect(nullptr));
            ASSERT_TRUE(pump([&] { return client->is_connected(); }));
            client->set_max_concurrent_streams(1); // one stream: the second request waits in the queue
            client->set_request_timeout(by == "a timer" ? qb::duration(250ms) : qb::duration::zero());
            arm = [&] {
                if (client.use_count() == 0)
                    return; // under the client's destructor (a case that failed): nothing left to arm
                client->throws = hook.where;
                client->times  = hook.times;
                client->skip   = hook.where == CutShort::at::the_end_of_a_send ? 1 : 0; // the reset of the stream that is freed
            };
            const auto first_id = client->push_request_with_id(qb::http::Request{qb::io::uri("/stall")}, [&](qb::http::Response) {
                ++first;
                if (by == "a timer") {
                    arm(); // from the callback of the timeout: the pass that follows submits what waited
                }
            });
            ASSERT_NE(first_id, 0u);
            client->set_request_timeout(qb::duration::zero()); // the request that waits has no deadline of its own
            qb::http::Request second{qb::io::uri("/ok")};
            if (hook.overflows) { // an upload under whose sends the transport closes
                second        = qb::http::Request{qb::http::method::POST, qb::io::uri("/upload")};
                second.body() = std::string(256 * 1024, 'x');
            }
            client->push_request(std::move(second), [&](qb::http::Response response) {
                ++waiting;
                heard = std::move(response);
            });
            ASSERT_TRUE(pump([&] { return client->get_active_request_count() == 1; }));
            ASSERT_EQ(waiting, 0);
            if (by == "a timer") {
                EXPECT_TRUE(pump([&] { return first == 1 && waiting != 0; }, 3s));
            } else {
                arm();
                EXPECT_THROW(client->cancel_request(first_id), std::runtime_error) << "the exception did not go on to the caller";
            }
            EXPECT_EQ(client->thrown, hook.times) << "the hook did not throw inside the submission: the case proves nothing";
            EXPECT_EQ(first, 1);
            EXPECT_EQ(waiting, 1) << "the request the pass was writing was not answered";
            EXPECT_EQ(heard.status(), qb::http::status::SERVICE_UNAVAILABLE);
            EXPECT_EQ(heard.body().as<std::string>(), "HTTP/3 connection closed during request submission");
            // Its stream was opened and the engine handed bytes of it to the transport before the cut: it may have been
            // processed -- `connection_closed`, never `unavailable` (Huly QB-1284).
            EXPECT_EQ(heard.failure, qb::http::client_errc::connection_closed);
            EXPECT_FALSE(client->is_connected()) << "a submission cut short did not end its connection";
            EXPECT_EQ(client->get_active_request_count(), 0u);
            run_loop_for(100ms);
            EXPECT_EQ(waiting, 1) << "it was answered twice";
            client->push_request(qb::http::Request{qb::io::uri("/ok")},
                                 [&](qb::http::Response response) { served += response.status() == qb::http::status::OK ? 1 : 0; });
            EXPECT_TRUE(pump([&] { return served == 1; }, 3s)) << "the client was left unable to serve a request";
            client->disconnect();
            EXPECT_EQ(waiting, 1);
            EXPECT_EQ(first, 1);
            server->close();
        }
    }
}

// A push whose submission loses the connection gives the failures of the client's other requests as the client's own
// answers (Huly QB-1246): made by the program with no callback on the stack and nothing owed, they are heard inside the
// push; made from a callback of this client, on the client's turn, in the order the client came to owe them -- the
// other request's failure, then the refusal of the request that was being written. They were the loop's answers: a
// push made from a callback heard the other request's failure inside it, an answer of the client under another one.
TEST_F(Http3LoopbackTest, APushWhoseSubmissionLosesTheConnectionGivesTheOtherFailuresAsTheClientsOwn) {
    using http3_client_submit_test::CutShort;
    for (const bool then_disconnects :
         {false, true}) { // the close that submission delivers calls disconnect(): an explicit close, deferred to its end
        for (const std::string_view made : {"by the program", "from a callback of the client"}) {
            SCOPED_TRACE(then_disconnects ? "the close calls disconnect()" : "the connection is lost");
            SCOPED_TRACE(made);
            const auto port   = next_port();
            auto       server = qb::http3::make_server();
            server->router().get("/stall", [](auto) {});
            server->router().post("/upload", [](auto ctx) { ctx->text("uploaded"); });
            server->router().compile();
            ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

            int                   depth = 0, deepest = 0, heard_inside_the_push = -1; // before the client: its callbacks count here
            std::vector<int>      order;
            std::string           other_said;
            std::function<void()> upload; // what a callback of the client calls: assigned once the client is there
            auto                  client = std::make_shared<CutShort>(qb::io::uri(https_origin(port)));
            client->set_verify_peer(false);
            client->set_auto_reconnect(false);
            auto quic                     = client->settings();
            quic.max_pending_stream_bytes = 16 * 1024;
            client->set_settings(quic);
            client->set_backend(overfilled_by_an_upload()); // a send of the upload below closes the transport
            ASSERT_TRUE(client->connect(nullptr));
            ASSERT_TRUE(pump([&] { return client->is_connected(); }));
            client->push_request(qb::http::Request{qb::io::uri("/stall")}, [&](qb::http::Response response) { // in flight
                other_said = response.body().as<std::string>();
                deepest    = std::max(deepest, depth + 1);
                order.push_back(1);
            });
            ASSERT_TRUE(pump([&] { return client->get_active_request_count() == 1; }));
            upload = [&] {
                qb::http::Request request{qb::http::method::POST, qb::io::uri("/upload")};
                request.body()                 = std::string(256 * 1024, 'x');
                client->disconnects_at_a_close = then_disconnects;
                client->push_request(std::move(request), [&](qb::http::Response response) {
                    EXPECT_EQ(response.body().as<std::string>(), "HTTP/3 connection closed during request submission");
                    deepest = std::max(deepest, depth + 1);
                    order.push_back(2);
                });
                heard_inside_the_push = static_cast<int>(order.size());
            };
            if (made == "by the program") {
                upload();
                EXPECT_EQ(heard_inside_the_push, 2) << "with no callback on the stack and nothing owed, inside the push";
            } else {
                client->push_request(qb::http::Request{qb::io::uri("https://other.invalid/")},
                                     [&](qb::http::Response) { // inside the program's push
                                         ++depth;
                                         upload();
                                         --depth;
                                     });
                EXPECT_EQ(heard_inside_the_push, 0) << "an answer of the client ran inside another, with no loop turn of the program's";
            }
            EXPECT_FALSE(client->is_connected());
            run_loop_for(100ms);
            EXPECT_EQ(order, (std::vector<int>{1, 2}));
            EXPECT_EQ(deepest, 1);
            EXPECT_EQ(other_said == "HTTP/3 client disconnect", then_disconnects) << other_said;
            client->disconnect();
            server->close();
        }
    }
}

// An answered request leaves no timer armed (Huly QB-1246). A request owns the timer of its timeout, and whatever gives
// its answer stops it first: a response, a cancellation, a close. It was the loop's: armed where the request was queued,
// it stayed armed for the whole request timeout whatever became of the request -- one live watcher for every request
// of the last sixty seconds, at the default. The loop's count of watchers is read with no loop turn between its two
// readings wherever the answers can be given without one (a turn lets the timers of earlier cases expire).
TEST_F(Http3LoopbackTest, AnAnsweredRequestLeavesNoTimerArmed) {
    const auto watchers = [] {
        return static_cast<std::ptrdiff_t>(qb::io::async::listener::current.size());
    };
    for (const std::string_view answered_by : {"a cancellation, in flight", "a cancellation, queued", "a close", "a response"}) {
        SCOPED_TRACE(answered_by);
        std::vector<std::ptrdiff_t> seen;           // the count as each callback reads it; declared before the client
        bool                        warm   = false; // set by a callback as well
        const auto                  port   = next_port();
        auto                        server = qb::http3::make_server();
        server->router().get("/stall", [](auto) {});
        server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
        server->router().compile();
        if (answered_by != "a cancellation, queued") {
            ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
        }
        auto client = qb::http3::make_client(https_origin(port));
        client->set_verify_peer(false);
        client->set_connect_timeout(5s);
        if (answered_by != "a cancellation, queued") {
            // connected, and one request served: what the connection itself registers is there
            client->push_request(qb::http::Request{qb::io::uri("/ok")}, [&](qb::http::Response) { warm = true; });
            ASSERT_TRUE(pump([&] { return warm; }));
        }
        const std::ptrdiff_t count = 20;
        if (answered_by == "a close") {
            client->set_max_concurrent_streams(10); // ten in flight, ten left in the queue: a close answers both kinds
        }
        const auto                         before = watchers();
        std::vector<qb::http3::request_id> ids;
        for (std::ptrdiff_t i = 0; i < count; ++i) {
            ids.push_back(client->push_request_with_id(qb::http::Request{qb::io::uri(answered_by == "a response" ? "/ok" : "/stall")},
                                                       [&](qb::http::Response) { seen.push_back(watchers()); }));
        }
        if (answered_by == "a response") {
            ASSERT_TRUE(pump([&] { return seen.size() == static_cast<std::size_t>(count); }));
            // Loop turns passed: a timer of an earlier case may have expired meanwhile, never one been added.
            EXPECT_LE(watchers(), before) << "the requests served left their timers armed";
        } else {
            if (answered_by != "a cancellation, queued") {
                const auto in_flight = static_cast<std::size_t>(answered_by == "a close" ? 10 : count);
                ASSERT_TRUE(pump([&] { return client->get_active_request_count() == in_flight; }));
            }
            const auto                  armed = watchers(); // every request has its timer
            std::vector<std::ptrdiff_t> expected;
            if (answered_by == "a close") {
                client->disconnect();
                expected.assign(static_cast<std::size_t>(count), armed - count); // all of them stopped before the first callback
            } else {
                for (const auto id : ids) {
                    EXPECT_TRUE(client->cancel_request(id));
                }
                for (std::ptrdiff_t k = 1; k <= count; ++k) {
                    expected.push_back(armed - k); // its own stopped before its callback, the others still armed
                }
                EXPECT_EQ(watchers(), armed - count) << "an answered request left its timer armed";
            }
            EXPECT_EQ(seen, expected) << "a timer was not stopped before the answer of its request";
        }
        client->disconnect();
        server->close();
    }
    {
        // A request that waited -- timed there -- and is refused where it is submitted: its timer is gone before the
        // refusal is heard, not kept with the request until then. One stream: the first request holds it, the second
        // (a trailer no section may carry) waits; cancelling the first submits the second, inside the cancellation.
        SCOPED_TRACE("a refusal where it is submitted, after a wait");
        std::ptrdiff_t at_the_refusal = -1;
        const auto     port           = next_port();
        auto           server         = qb::http3::make_server();
        server->router().get("/stall", [](auto) {});
        server->router().compile();
        ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
        auto client = qb::http3::make_client(https_origin(port));
        client->set_verify_peer(false);
        client->set_max_concurrent_streams(1);
        const auto held = client->push_request_with_id(qb::http::Request{qb::io::uri("/stall")}, [](qb::http::Response) {});
        ASSERT_TRUE(pump([&] { return client->get_active_request_count() == 1; }));
        qb::http::Request refused{qb::http::method::POST, qb::io::uri("/x")};
        refused.trailers().set_header("content-length", "7");
        refused.body() = "payload";
        client->push_request(std::move(refused), [&](qb::http::Response response) {
            EXPECT_EQ(response.body().as<std::string>(), "HTTP/3 request trailer field `content-length` cannot be sent: a trailer section must "
                                                         "not carry it (framing, connection, routing, proxy authentication)");
            at_the_refusal = watchers();
        });
        const auto armed = watchers(); // the two requests have their timers
        EXPECT_TRUE(client->cancel_request(held));
        EXPECT_EQ(at_the_refusal, armed - 2) << "the request refused where it was submitted was still timed when it heard so";
        client->disconnect();
        server->close();
    }
}

// A request is timed wherever it comes to rest (Huly QB-1246): in flight, left in the queue by a pass that could not
// submit it (the stream limit), queued behind a connection that is not there yet -- pushed alone, or as the members of
// a batch. Its timeout is no longer armed where it is queued, so each of the four places that arm it has its request
// here: `408`, at the request timeout.
TEST_F(Http3LoopbackTest, ARequestIsTimedWhereverItWaits) {
    for (const std::string_view where :
         {"in flight", "left in the queue by the stream limit", "behind a connection that is not there yet",
          "in a batch behind a connection that is not there yet"}) {
        SCOPED_TRACE(where);
        const bool               connected = !where.ends_with("behind a connection that is not there yet");
        const bool               batch     = where.starts_with("in a batch");
        std::vector<std::string> said; // declared before the client: its destructor may still answer
        const auto               port   = next_port();
        auto                     server = qb::http3::make_server();
        server->router().get("/stall", [](auto) {});
        server->router().compile();
        if (connected) {
            ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
        }
        auto client = qb::http3::make_client(https_origin(port));
        client->set_verify_peer(false);
        client->set_connect_timeout(5s);
        if (connected) {
            ASSERT_TRUE(client->connect(nullptr));
            ASSERT_TRUE(pump([&] { return client->is_connected(); }));
        }
        if (where == "left in the queue by the stream limit") {
            // The one stream is taken by a request that keeps the default timeout: it does not free the stream first.
            client->set_max_concurrent_streams(1);
            client->push_request(qb::http::Request{qb::io::uri("/stall")}, [](qb::http::Response) {});
            ASSERT_TRUE(pump([&] { return client->get_active_request_count() == 1; }));
        }
        client->set_request_timeout(200ms);
        const auto began = std::chrono::steady_clock::now();
        if (batch) {
            std::vector<qb::http::Request> two;
            two.emplace_back(qb::io::uri("/stall"));
            two.emplace_back(qb::io::uri("/stall"));
            client->push_requests(std::move(two), [&said](std::vector<qb::http::Response> responses) {
                for (auto const &response : responses) {
                    EXPECT_EQ(response.status(), qb::http::status::REQUEST_TIMEOUT);
                    said.push_back(response.body().as<std::string>());
                }
            });
        } else {
            client->push_request(qb::http::Request{qb::io::uri("/stall")}, [&said](qb::http::Response response) {
                EXPECT_EQ(response.status(), qb::http::status::REQUEST_TIMEOUT);
                said.push_back(response.body().as<std::string>());
            });
        }
        EXPECT_TRUE(pump([&] { return !said.empty(); }, 3s)) << "the request waited with no timeout armed";
        EXPECT_GE(std::chrono::steady_clock::now() - began, 150ms);
        const std::string text = where == "in flight" ? "HTTP/3 request timeout" : "HTTP/3 request timeout while pending";
        EXPECT_EQ(said, std::vector<std::string>(batch ? 2u : 1u, text));
        client->disconnect();
        server->close();
    }
}

// The connect timeout covers the lookup (Huly QB-1246): counted from the moment the lookup began, a lookup that outlasts
// it fails the connect() with nothing dialled -- heard through the callback on a later turn, "HTTP/3 connection timeout".
// The address here is one that answers: dialled, it would connect.
TEST_F(Http3LoopbackTest, ALookupThatOutlastsTheConnectTimeoutFailsTheConnectWithNothingDialled) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    int         calls = 0, connected = -1;
    std::string error;
    auto        client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    client->set_connect_timeout(200ms);
    ASSERT_TRUE(qb::http3::ClientTestPeer::dial(
        *client, {qb::io::endpoint("127.0.0.1", port)},
        [&](bool ok, std::string const &message) {
            ++calls;
            connected = ok ? 1 : 0;
            error     = message;
        },
        std::chrono::steady_clock::now() - 300ms)); // the lookup took 300 ms
    EXPECT_EQ(calls, 0) << "the callback was called inside the call";
    ASSERT_TRUE(pump([&] { return calls != 0; }));
    EXPECT_EQ(calls, 1);
    EXPECT_EQ(connected, 0) << "an address was dialled once the connect timeout had passed";
    EXPECT_EQ(error, "HTTP/3 connection timeout");
    EXPECT_FALSE(client->is_connecting());
    client->disconnect();
    server->close();
}

// Every refusal known at once goes the same way (Huly QB-1246): a request for another origin (400), one past the pending
// bound, one pushed after the server's GOAWAY and one the connection cannot take (503) are answered inside the push the
// program makes, and on the loop's next turn when the push is made from the callback of the one before. Each kind is
// pushed back twenty times: one answer a push, never nested. And none leaves a timer behind: twenty pushed by the
// program, each answered inside its push, leave the loop's count of watchers as it was -- a request refused where it is
// submitted was timed for a wait it never had. (Counted with no loop turn in between: a turn lets the timers of the cases
// before this one expire.)
TEST_F(Http3LoopbackTest, ARefusalKnownAtOnceOfARequestPushedFromACallbackWaitsATurnAndLeavesNoTimer) {
    struct Kind {
        std::string_view name, said;
    };
    for (const auto &kind :
         {Kind{"another origin", "HTTP/3 persistent client only accepts same-origin requests"},
          Kind{"past the pending bound", "HTTP/3 client pending request limit reached"},
          Kind{"after the server's GOAWAY", "HTTP/3 server is shutting down"},
          Kind{"cannot be submitted", "Failed to submit HTTP/3 request"}}) {
        SCOPED_TRACE(kind.name);
        const auto                                                                 port   = next_port();
        auto                                                                       server = qb::http3::make_server();
        std::vector<std::shared_ptr<qb::http::Context<qb::http3::DefaultSession>>> held;
        server->router().get("/hold", [&](auto ctx) { held.push_back(ctx); });
        server->router().compile();
        ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

        // All of it before the client, which answers what it still holds when it is destroyed: its callbacks write here, and
        // the one that pushes back calls `refused`.
        int                   pushes = 0, failures = 0, depth = 0, deepest = 0;
        std::string           said;
        std::function<void()> push;
        bool                  told     = false;
        int                   answered = 0;
        const auto            refused  = [&] {
            qb::http::Request request{qb::http::method::POST, qb::io::uri(kind.name == "another origin" ? "https://other.invalid/x" : "/x")};
            if (kind.name == "cannot be submitted") {
                // More regular fields than MAX_HEADERS_COUNT: the engine refuses it where it is submitted, 503 (a field of
                // trailers() no trailer section may carry is refused for its field now, 400, Huly QB-1246).
                for (std::size_t i = 0; i <= qb::http::protocol_limits::MAX_HEADERS_COUNT; ++i) {
                    request.set_header("x-n" + std::to_string(i), "1");
                }
                request.body() = "payload";
            }
            return request;
        };
        auto client = qb::http3::make_client(https_origin(port));
        client->set_verify_peer(false);
        ASSERT_TRUE(client->connect(nullptr));
        ASSERT_TRUE(pump([&] { return client->is_connected(); }));
        if (kind.name == "after the server's GOAWAY") {
            // One request in flight keeps the connection; one queued behind it is failed by the GOAWAY, which tells its arrival.
            client->set_max_concurrent_streams(1);
            client->push_request(qb::http::Request{qb::io::uri("/hold")}, [](qb::http::Response) {});
            client->push_request(qb::http::Request{qb::io::uri("/hold")}, [&](qb::http::Response) { told = true; });
            ASSERT_TRUE(pump([&] { return held.size() == 1; }));
            server->graceful_shutdown();
            ASSERT_TRUE(pump([&] { return told; }));
        }
        if (kind.name == "past the pending bound") {
            client->set_max_pending_requests(0);
        }
        {
            const auto before = qb::io::async::listener::current.size();
            for (int i = 0; i < 20; ++i) {
                client->push_request(refused(), [&](qb::http::Response response) {
                    EXPECT_NE(response.status(), qb::http::status::OK);
                    ++answered;
                });
            }
            EXPECT_EQ(answered, 20) << "a push the program makes is answered inside it";
            EXPECT_EQ(qb::io::async::listener::current.size(), before) << "a refused request left a timer armed";
        }
        push = [&] {
            ++pushes;
            client->push_request(refused(), [&](qb::http::Response response) {
                deepest = std::max(deepest, ++depth);
                ++failures;
                EXPECT_NE(response.status(), qb::http::status::OK);
                said = response.body().as<std::string>();
                if (pushes < 20) {
                    push();
                }
                --depth;
            });
        };
        push();
        EXPECT_EQ(failures, 1) << "the push the program makes is answered inside it";
        ASSERT_TRUE(pump([&] { return failures == 20; }));
        EXPECT_EQ(failures, 20);
        EXPECT_EQ(pushes, 20);
        EXPECT_EQ(deepest, 1) << "a request pushed back from its own callback was answered from inside that push";
        EXPECT_EQ(said, kind.said);
        client->disconnect();
        held.clear();
        server->close();
    }
}

// An address the network refuses at once -- the first datagram cannot be sent: no route to an address of that family, a
// host that is unreachable; here the broadcast address, which sendto() refuses on a socket that did not ask for it, and
// an endpoint's socket never asks (`endpoint::configure_socket()`): EACCES on Linux and macOS, WSAEACCES on Windows, and
// on macOS EADDRNOTAVAIL first when the interface it would leave by cannot broadcast, whatever the socket asked -- is an
// attempt that could not start (Huly QB-1246). The QUIC endpoint delivers that close inside its own connect(), and
// the client took it for the end of the connect(): its callback heard `false` inside the call, a callback that dials
// again was called from inside its own call, and the address after it was never tried. Alone, it is heard through the
// callback on a later turn, one failure a turn; before an address that answers, it gives way to it at once.
TEST_F(Http3LoopbackTest, AnAddressTheNetworkRefusesAtOnceIsHeardOnALaterTurnOrGivesWayToTheNext) {
    {
        SCOPED_TRACE("alone");
        Redial redial;
        redial.cap    = 6;
        auto client   = qb::http3::make_client("https://255.255.255.255:" + std::to_string(next_port()));
        redial.client = client.get();
        EXPECT_STREQ(qb::http3::ClientTestPeer::why_nothing_started(*client), "no UDP socket opened and bound") << "before any attempt";
        EXPECT_TRUE(redial.dial());
        // The log names what happened: a socket was opened and bound, and the network refused the datagram.
        EXPECT_STREQ(qb::http3::ClientTestPeer::why_nothing_started(*client), "the network refused the first datagram to every address");
        EXPECT_EQ(redial.heard_true + redial.heard_false, 0) << "the callback was called inside connect()";
        ASSERT_TRUE(pump([&] { return redial.heard_false == 6; }));
        EXPECT_EQ(redial.dials, 6);
        EXPECT_EQ(redial.heard_true, 0);
        EXPECT_EQ(redial.deepest, 1) << "a redial was answered from inside its own connect()";
        EXPECT_FALSE(client->is_connecting());
    }
    {
        SCOPED_TRACE("before an address that answers");
        const auto port   = next_port();
        auto       server = qb::http3::make_server();
        server->router().compile();
        ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
        int  calls = 0, connected = -1; // before the client, which answers the connect() it still holds when it is destroyed
        auto client = qb::http3::make_client(https_origin(port));
        client->set_verify_peer(false);
        client->set_connect_timeout(5s);
        ASSERT_TRUE(qb::http3::ClientTestPeer::dial(*client, {qb::io::endpoint("255.255.255.255", port), qb::io::endpoint("127.0.0.1", port)},
                                                    [&](bool ok, std::string const &) {
                                                        ++calls;
                                                        connected = ok ? 1 : 0;
                                                    }));
        EXPECT_EQ(calls, 0) << "the callback was called inside the call";
        ASSERT_TRUE(pump([&] { return calls != 0; }, 2s)) << "it waited for the share of an address that never started";
        EXPECT_EQ(calls, 1);
        EXPECT_EQ(connected, 1) << "the address after the one that could not start was never tried";
        client->disconnect();
        server->close();
    }
}

// The connect timeout is the bound of a connect() on the three clients (Huly QB-1246): QUIC's own bound on a handshake
// follows it for each attempt, as curl's ngtcp2 backend takes its from the connect timeout when one is set. A lone
// address that does not answer has the whole connect timeout. It was given up at QUIC's own handshake timeout -- ten
// seconds by default, of a connect timeout of thirty --, with QUIC's words. Two measures: the default, eleven seconds
// against QUIC's ten; and a handshake timeout the program shortened to 300 ms under a connect timeout of 1.5 s, which
// leaves the program's setting as the program set it.
TEST_F(Http3LoopbackTest, ALoneAddressThatDoesNotAnswerHasTheWholeConnectTimeoutNotQuicsOwn) {
    struct Measure {
        std::chrono::milliseconds connect_timeout, quic_handshake_timeout, at_least;
    };
    for (const auto &measure : {Measure{1500ms, 300ms, 1400ms}, Measure{11s, 0ms, 10800ms}}) {
        SCOPED_TRACE(measure.connect_timeout.count());
        int         calls = 0, connected = -1; // declared before the client
        std::string error;
        auto        client = qb::http3::make_client(https_origin(next_port())); // nobody answers
        client->set_verify_peer(false);
        client->set_connect_timeout(measure.connect_timeout);
        if (measure.quic_handshake_timeout > 0ms) {
            auto quic              = client->settings();
            quic.handshake_timeout = measure.quic_handshake_timeout;
            client->set_settings(quic);
        }
        const auto configured = client->settings().handshake_timeout;
        const auto began      = std::chrono::steady_clock::now();
        ASSERT_TRUE(client->connect([&](bool ok, std::string const &message) {
            ++calls;
            connected = ok ? 1 : 0;
            error     = message;
        }));
        ASSERT_TRUE(pump([&] { return calls != 0; }, measure.connect_timeout + 3s));
        const auto took = std::chrono::steady_clock::now() - began;
        EXPECT_EQ(connected, 0);
        EXPECT_GE(took, measure.at_least) << "the address was given up at QUIC's own handshake timeout: " << error;
        EXPECT_EQ(error, "HTTP/3 connection timeout");
        EXPECT_EQ(client->settings().handshake_timeout, configured) << "the program's QUIC settings were changed";
        client->disconnect();
    }
}

// QUIC's idle timeout bounds a handshake that hears nothing too, and the client leaves it as the program set it: a
// connect() is bounded by the connect timeout, or by QUIC's idle timeout when that is shorter (Huly QB-1246). Both are
// thirty seconds by default, and the client's own timer is due first. Here an idle timeout of one second under a connect
// timeout of four: the one attempt ends before the connect timeout, with QUIC's words, and the connect timeout adds no
// answer when its time comes. About three seconds here, not one: QUIC holds an idle timeout at three probe timeouts at
// least (RFC 9000 section 10.1), a second each before any answer has been measured.
TEST_F(Http3LoopbackTest, ALoneAddressThatDoesNotAnswerIsGivenUpAtQuicsIdleTimeoutWhenThatIsShorter) {
    int         calls = 0, connected = -1; // declared before the client
    std::string error;
    auto        client = qb::http3::make_client(https_origin(next_port())); // nobody answers
    client->set_verify_peer(false);
    client->set_connect_timeout(4s);
    auto quic         = client->settings();
    quic.idle_timeout = 1s;
    client->set_settings(quic);
    const auto began = std::chrono::steady_clock::now();
    ASSERT_TRUE(client->connect([&](bool ok, std::string const &message) {
        ++calls;
        connected = ok ? 1 : 0;
        error     = message;
    }));
    ASSERT_TRUE(pump([&] { return calls != 0; }, 3800ms)) << "the attempt lasted to the connect timeout";
    const auto took = std::chrono::steady_clock::now() - began;
    EXPECT_EQ(connected, 0);
    EXPECT_EQ(error, "QUIC idle timeout") << "the attempt did not end at QUIC's idle timeout";
    EXPECT_GE(took, 1s) << "the attempt ended before QUIC's idle timeout";
    EXPECT_FALSE(client->is_connecting());
    EXPECT_EQ(qb::http3::ClientTestPeer::attempts(*client), 1u);
    EXPECT_EQ(client->settings().idle_timeout, 1s) << "the program's QUIC settings were changed";
    const auto past_the_connect_timeout = began + 4500ms;
    while (std::chrono::steady_clock::now() < past_the_connect_timeout)
        run_loop_for(10ms);
    run_loop_for(10ms); // turns past that instant, whatever the clock read before it
    EXPECT_EQ(calls, 1) << "the connect timeout answered the connect() a second time";
    client->disconnect();
}

// With no connect timeout QUIC's own handshake timeout is the one bound, and an address it gives up leaves its place to
// the next (Huly QB-1246): that close is no answer of a peer. It was taken for the end of the connect(), which failed
// with the second address never tried. The handshake timeout is shortened here to 300 ms for the first address; the
// second, which answers, is dialled under QUIC's own ten seconds.
TEST_F(Http3LoopbackTest, WithNoConnectTimeoutAnAddressQuicGivesUpGivesWayToTheNext) {
    const auto port   = next_port();
    const auto silent = next_port();
    auto       server = qb::http3::make_server();
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    int         calls = 0, connected = -1;
    std::string error;
    auto        client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    client->set_connect_timeout(qb::duration::zero());
    auto quic              = client->settings();
    quic.handshake_timeout = 300ms;
    client->set_settings(quic);
    const auto began = std::chrono::steady_clock::now();
    ASSERT_TRUE(qb::http3::ClientTestPeer::dial(*client, {qb::io::endpoint("127.0.0.1", silent), qb::io::endpoint("127.0.0.1", port)},
                                                [&](bool ok, std::string const &message) {
                                                    ++calls;
                                                    connected = ok ? 1 : 0;
                                                    error     = message;
                                                }));
    quic.handshake_timeout = 10s;
    client->set_settings(quic); // read where an address is dialled: the first is under way
    ASSERT_TRUE(pump([&] { return calls != 0; }, 8s)) << "QUIC's bound was not the endpoint's own setting";
    const auto took = std::chrono::steady_clock::now() - began;
    EXPECT_EQ(calls, 1);
    EXPECT_EQ(connected, 1) << "QUIC's own timeout on the first address ended the connect(): " << error;
    EXPECT_GE(took, 250ms) << "the first address was given up before QUIC gave it up";
    client->disconnect();
    server->close();
}

// The connect timeout is the one of the moment the connect() began, as on HTTP/2 (Huly QB-1373). Set while the first
// address was tried, one gave a connect() that had none a deadline in the past: the next address was never dialled.
TEST_F(Http3LoopbackTest, AConnectTimeoutSetDuringAConnectIsForTheNextOne) {
    const auto port   = next_port();
    const auto silent = next_port();
    auto       server = qb::http3::make_server();
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    int         calls = 0, connected = -1;
    std::string error;
    auto        client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    client->set_connect_timeout(qb::duration::zero());
    auto quic              = client->settings();
    quic.handshake_timeout = 300ms;
    client->set_settings(quic);
    ASSERT_TRUE(qb::http3::ClientTestPeer::dial(*client, {qb::io::endpoint("127.0.0.1", silent), qb::io::endpoint("127.0.0.1", port)},
                                                [&](bool ok, std::string const &message) {
                                                    ++calls;
                                                    connected = ok ? 1 : 0;
                                                    error     = message;
                                                }));
    client->set_connect_timeout(5s);
    quic.handshake_timeout = 10s;
    client->set_settings(quic); // read where an address is dialled: the first is under way
    ASSERT_TRUE(pump([&] { return calls != 0; }, 8s));
    EXPECT_EQ(connected, 1) << "the timeout set meanwhile ended the connect() under way: " << error;
    client->disconnect();
    server->close();
}

// A refusal is an answer, and final (Huly QB-1246): an address whose server answers and is refused -- here by TLS, its
// certificate not verified -- ends the connect() there. Only an address that did not answer leaves its place to the
// next: the second address, the same server, is never dialled.
TEST_F(Http3LoopbackTest, AnAddressRefusedByTlsEndsTheConnectAndTheNextIsNotDialled) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    int         calls = 0, connected = -1;
    std::string error;
    auto        client = qb::http3::make_client(https_origin(port)); // verifies its peer: the test certificate is self-signed
    client->set_connect_timeout(10min);                              // the share of an address with it: a loop the host holds spends neither
    const auto before = qb::http3::ClientTestPeer::attempts(*client);
    ASSERT_TRUE(qb::http3::ClientTestPeer::dial(*client, {qb::io::endpoint("127.0.0.1", port), qb::io::endpoint("127.0.0.1", port)},
                                                [&](bool ok, std::string const &message) {
                                                    ++calls;
                                                    connected = ok ? 1 : 0;
                                                    error     = message;
                                                }));
    ASSERT_TRUE(pump([&] { return calls != 0; }, 2s)) << "the refusal waited for the address's share";
    EXPECT_EQ(calls, 1);
    EXPECT_EQ(connected, 0);
    // CRYPTO_ERROR (0x100) and the alert unknown_ca (48): the certificate's refusal, and this client's (RFC 9001 §4.8).
    EXPECT_NE(error.find("(304, this client's QUIC transport code)"), std::string::npos) << "another failure than the certificate's: " << error;
    EXPECT_EQ(qb::http3::ClientTestPeer::attempts(*client) - before, 1u) << "a refusal by TLS was taken for an address that did not answer";
    client->disconnect();
    server->close();
}

// The share of an address is armed by the TCP connector's test (Huly QB-1246): not when it is all of what is left, nor
// when nothing is left -- where the timer of a share that fires at the deadline finds the next attempt. A delay of zero
// runs its callback inline: the address after was dialled from inside the start of this one, and the one after it too.
TEST_F(Http3LoopbackTest, AnAddressWhoseShareIsAllThatIsLeftOfTheConnectTimeoutArmsNoShare) {
    // Two addresses and a connect timeout under the two seconds an address is never given less than: the first has all of
    // it, as a lone address has, and the connect timeout ends it. The loop's count of watchers grows by as much for the
    // two as for the lone one -- each reading taken with no loop turn since the one before --, and by one more where the
    // share leaves time for the next address: the timer of that share.
    const auto armed_by = [&](std::size_t addresses, qb::duration timeout) {
        auto client = qb::http3::make_client(https_origin(next_port()));
        client->set_verify_peer(false);
        client->set_connect_timeout(timeout);
        std::vector<qb::io::endpoint> silent;
        for (std::size_t i = 0; i < addresses; ++i) {
            silent.emplace_back("127.0.0.1", next_port());
        }
        const auto before = static_cast<std::ptrdiff_t>(qb::io::async::listener::current.size());
        EXPECT_TRUE(qb::http3::ClientTestPeer::dial(*client, silent, nullptr));
        const auto armed = static_cast<std::ptrdiff_t>(qb::io::async::listener::current.size()) - before;
        EXPECT_EQ(qb::http3::ClientTestPeer::attempts(*client), 1u);
        client->disconnect();
        return armed;
    };
    const auto lone = armed_by(1, 1s), all_of_it = armed_by(2, 1s), a_part = armed_by(2, 30s);
    EXPECT_GT(lone, 0) << "nothing was armed for a lone address: the case shows nothing";
    EXPECT_EQ(all_of_it, lone) << "a share that is all of what is left of the connect timeout was armed";
    EXPECT_EQ(a_part, lone + 1) << "a share that leaves time for the next address was not armed: the case shows nothing";
}

TEST_F(Http3LoopbackTest, AnAttemptStartedWithNothingLeftOfTheConnectTimeoutArmsNoShare) {
    auto client = qb::http3::make_client(https_origin(next_port()));
    client->set_verify_peer(false);
    const std::vector<qb::io::endpoint> silent{
        qb::io::endpoint("127.0.0.1", next_port()), qb::io::endpoint("127.0.0.1", next_port()), qb::io::endpoint("127.0.0.1", next_port())
    };
    EXPECT_EQ(qb::http3::ClientTestPeer::dialled_with_no_time_left(*client, silent), 1u)
        << "a share of zero ran inline: the next address was dialled from inside the start of this one";
}

TEST_F(Http3LoopbackTest, ConnectFailureCallbackMaySubmitFreshRequest) {
    const auto port        = next_port();
    auto       server      = qb::http3::make_server();
    int        route_calls = 0;
    server->router().get("/retry", [&](auto ctx) {
        ++route_calls;
        ctx->text("retried");
    });
    server->router().compile();

    int                   connect_calls = 0, retry_calls = 0;
    qb::http::Response    retry_response;
    qb::http3::request_id retry_id = 0; // before the client, which answers the connect() it still holds when it is destroyed
    auto                  client   = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    client->set_connect_timeout(kStallTimeout);
    ASSERT_TRUE(client->connect([&](bool ok, std::string const &) {
        ++connect_calls;
        if (ok) {
            return;
        }
        ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
        client->set_connect_timeout(30s);
        retry_id = client->push_request_with_id(qb::http::Request{qb::io::uri("/retry")}, [&](qb::http::Response response) {
            ++retry_calls;
            retry_response = std::move(response);
        });
    }));

    ASSERT_TRUE(pump([&] { return retry_calls == 1; }));
    EXPECT_EQ(connect_calls, 1);
    EXPECT_NE(retry_id, 0u);
    EXPECT_EQ(retry_calls, 1);
    auto const &client_quic = static_cast<qb::io::async::quic::endpoint &>(*client).stats();
    auto const &server_quic = static_cast<qb::io::async::quic::endpoint &>(*server).stats();
    EXPECT_EQ(retry_response.status(), qb::http::status::OK)
        << "client packets=" << client_quic.packets_sent << "/" << client_quic.packets_received
        << " server packets=" << server_quic.packets_sent << "/" << server_quic.packets_received;
    EXPECT_EQ(retry_response.body().as<std::string>(), "retried");
    EXPECT_EQ(route_calls, 1);
    client->disconnect();
    server->close();
}

TEST_F(Http3LoopbackTest, CancelledAttemptTimeoutCannotFailNewAttempt) {
    int  first_callbacks = 0, second_callbacks = 0;
    bool first_succeeded = true;
    bool checkpoint = false, second_still_connecting = false;
    auto client = qb::http3::make_client(https_origin(next_port())); // no server
    client->set_verify_peer(false);
    client->set_connect_timeout(100ms);
    // An attempt that a held thread has no time left for is not started, and arms no timer: it is asked again.
    int asked = 0;
    do {
        ASSERT_LT(asked, 100) << "the case proves nothing: no first attempt was started";
        ASSERT_TRUE(client->connect([&](bool ok, std::string const &) {
            ++first_callbacks;
            first_succeeded = ok;
        }));
        client->disconnect();
        ++asked;
        EXPECT_EQ(first_callbacks, asked);
        EXPECT_FALSE(first_succeeded);
    } while (qb::http3::ClientTestPeer::attempts(*client) == 0);

    client->set_connect_timeout(60s);
    ASSERT_TRUE(client->connect([&](bool, std::string const &) { ++second_callbacks; }));
    // A timer the case owns, declared after all it reads: a case that fails returns before it fires, and stops it there.
    // Left to the loop, it fired on a turn of a later case, into this frame and a client that were gone.
    const auto timer = qb::io::async::scoped_callback(
        [&] {
            second_still_connecting = client->is_connecting();
            checkpoint              = true;
        },
        300ms);
    ASSERT_TRUE(pump([&] { return checkpoint; }));
    EXPECT_TRUE(second_still_connecting) << "the first attempt's 100ms timer must not end the 60s attempt";
    EXPECT_EQ(first_callbacks, asked);
    EXPECT_EQ(second_callbacks, 0);
    client->disconnect();
    EXPECT_EQ(second_callbacks, 1);
}

TEST_F(Http3LoopbackTest, RemoteCloseCallbackMayRetryOnSameClient) {
    const auto port   = next_port();
    auto       server = std::make_shared<ReuseHttp3Server>();
    server->router().get("/stall", [](auto) {});
    int route_calls = 0;
    server->router().get("/retry", [&](auto ctx) {
        ++route_calls;
        ctx->text("retried");
    });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    int                old_calls = 0, retry_calls = 0;
    qb::http::Response retry_response;
    auto               client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/stall")}, [&](qb::http::Response response) {
        ++old_calls;
        EXPECT_EQ(response.status(), qb::http::status::SERVICE_UNAVAILABLE);
        ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/retry")}, [&](qb::http::Response retry) {
            ++retry_calls;
            retry_response = std::move(retry);
        }));
    }));
    ASSERT_TRUE(pump([&] { return client->get_active_request_count() == 1u && server->last_connection_id != 0; }));

    server->close_connection(server->last_connection_id, 0, "test remote close");
    ASSERT_TRUE(pump([&] { return retry_calls == 1; }, 3s));
    EXPECT_EQ(old_calls, 1);
    EXPECT_EQ(retry_calls, 1);
    EXPECT_EQ(retry_response.status(), qb::http::status::OK);
    EXPECT_EQ(retry_response.body().as<std::string>(), "retried");
    EXPECT_EQ(route_calls, 1);
    client->disconnect();
    server->close();
}

TEST_F(Http3LoopbackTest, FailedSubmitCallbackMayDisconnectAndQueueAnotherRequest) {
    const auto port             = next_port();
    auto       server           = qb::http3::make_server();
    int        good_route_calls = 0;
    server->router().get("/good", [&](auto ctx) {
        ++good_route_calls;
        ctx->text("accepted");
    });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    int                failed_calls = 0, good_calls = 0;
    qb::http::Response good_response;
    auto               client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    ASSERT_TRUE(client->connect(nullptr));
    ASSERT_TRUE(pump([&] { return client->is_connected(); }));

    qb::http::Request invalid{qb::http::method::POST, qb::io::uri("/forbidden-trailer")};
    // A trailer field no trailer section may carry: the submission is refused (Huly QB-1073), 400, the reason naming the
    // field, as HTTP/1.1 refuses it (Huly QB-1246: 503). An announced field the request does not set -- what this test
    // used -- is sent now, as HTTP/1.1 and HTTP/2 send it: an empty trailer section.
    invalid.trailers().set_header("content-length", "7");
    invalid.body() = "payload";
    EXPECT_NO_THROW(client->push_request(std::move(invalid), [&](qb::http::Response response) {
        ++failed_calls;
        EXPECT_EQ(response.status(), qb::http::status::BAD_REQUEST);
        EXPECT_EQ(response.body().as<std::string>(), "HTTP/3 request trailer field `content-length` cannot be sent: a trailer section must not "
                                                     "carry it (framing, connection, routing, proxy authentication)");
        client->disconnect();
        ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/good")}, [&](qb::http::Response good) {
            ++good_calls;
            good_response = std::move(good);
        }));
    }));

    ASSERT_TRUE(pump([&] { return good_calls == 1; }));
    EXPECT_EQ(failed_calls, 1);
    EXPECT_EQ(good_calls, 1);
    EXPECT_EQ(good_response.status(), qb::http::status::OK);
    EXPECT_EQ(good_route_calls, 1);
    client->disconnect();
    server->close();
}

TEST_F(Http3LoopbackTest, SynchronousCloseDuringSubmitCompletesSubmittingRequest) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().post("/upload", [](auto ctx) { ctx->text("unexpected"); });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    int                calls = 0;
    qb::http::Response response;
    auto               client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    auto settings                     = client->settings();
    settings.max_pending_stream_bytes = 16 * 1024;
    client->set_settings(settings);
    client->set_backend(overfilled_by_an_upload()); // a send of the upload below closes the transport
    client->set_request_timeout(qb::duration::zero());
    ASSERT_TRUE(client->connect(nullptr));
    ASSERT_TRUE(pump([&] { return client->is_connected(); }));

    qb::http::Request request{qb::http::method::POST, qb::io::uri("/upload")};
    request.body() = std::string(256 * 1024, 'x');
    ASSERT_TRUE(client->push_request(std::move(request), [&](qb::http::Response result) {
        ++calls;
        response = std::move(result);
    }));
    const bool completed_before_close = pump([&] { return calls == 1; }); // no request timeout: a wait is for ever
    EXPECT_TRUE(completed_before_close) << "the submitting request must finish without a later timeout or explicit close";
    if (completed_before_close) {
        EXPECT_EQ(calls, 1);
        EXPECT_EQ(response.status(), qb::http::status::SERVICE_UNAVAILABLE);
        EXPECT_EQ(client->get_active_request_count(), 0u);
    }
    client->disconnect();
    server->close();
}

TEST_F(Http3LoopbackTest, SynchronousCloseStillCompletesSubmitWhenOldFailureCallbackThrows) {
    const auto                                                    port   = next_port();
    auto                                                          server = qb::http3::make_server();
    std::shared_ptr<qb::http::Context<qb::http3::DefaultSession>> held_context;
    server->router().get("/hold", [&](auto ctx) { held_context = ctx; });
    server->router().post("/upload", [](auto ctx) { ctx->text("unexpected"); });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    int                upload_calls = 0;
    qb::http::Response upload_response;
    auto               client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    client->set_max_concurrent_streams(2);
    auto settings                     = client->settings();
    settings.max_pending_stream_bytes = 16 * 1024;
    client->set_settings(settings);
    client->set_backend(overfilled_by_an_upload()); // a send of the upload below closes the transport
    client->set_request_timeout(qb::duration::zero());
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/hold")}, [&](qb::http::Response response) {
        EXPECT_EQ(response.status(), qb::http::status::SERVICE_UNAVAILABLE);
        throw std::runtime_error("old request failure callback");
    }));
    ASSERT_TRUE(pump([&] { return held_context != nullptr && client->get_active_request_count() == 1u; }));

    qb::http::Request upload{qb::http::method::POST, qb::io::uri("/upload")};
    upload.body() = std::string(256 * 1024, 'x');
    bool caught   = false;
    try {
        client->push_request(std::move(upload), [&](qb::http::Response response) {
            ++upload_calls;
            upload_response = std::move(response);
        });
    } catch (std::runtime_error const &) {
        caught = true;
    }
    EXPECT_TRUE(caught);
    EXPECT_EQ(upload_calls, 1) << "the in-progress submission must finish despite an older callback throwing";
    if (upload_calls == 1) {
        EXPECT_EQ(upload_response.status(), qb::http::status::SERVICE_UNAVAILABLE);
    }
    client->disconnect();
    held_context.reset();
    server->close();
}

TEST_F(Http3LoopbackTest, ThrowingConnectCallbackCannotStrandExplicitDisconnect) {
    auto client = qb::http3::make_client(https_origin(next_port())); // no server
    client->set_verify_peer(false);
    ASSERT_TRUE(client->connect([](bool, std::string const &) { throw std::runtime_error("connect callback"); }));

    EXPECT_NO_THROW(client->disconnect());
    EXPECT_FALSE(client->is_connected());
    EXPECT_FALSE(client->is_connecting());
    EXPECT_EQ(static_cast<qb::io::async::quic::endpoint &>(*client).current_state(), qb::io::async::quic::endpoint::state::closed);
    EXPECT_NO_THROW(client->disconnect());
}

TEST_F(Http3LoopbackTest, ThrowingRequestFailureStillNotifiesConnectCallback) {
    int  request_calls = 0, connect_calls = 0;
    auto client = qb::http3::make_client(https_origin(next_port())); // no server
    client->set_verify_peer(false);
    client->set_connect_timeout(100ms);
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/never")}, [&](qb::http::Response) {
        ++request_calls;
        throw std::runtime_error("request callback");
    }));
    ASSERT_TRUE(client->connect([&](bool ok, std::string const &) {
        ++connect_calls;
        EXPECT_FALSE(ok);
    }));

    for (loop_budget time(30s); connect_calls == 0 && time.left();) {
        try {
            qb::io::async::run(EVRUN_NOWAIT);
        } catch (std::runtime_error const &) {
            // Direct callers may receive the first application exception after cleanup.
        }
        std::this_thread::sleep_for(1ms);
    }
    EXPECT_EQ(request_calls, 1);
    EXPECT_EQ(connect_calls, 1);
    EXPECT_FALSE(client->is_connecting());
    client->disconnect();
}

TEST_F(Http3LoopbackTest, ThrowingConnectSuccessCallbackStillFlushesPendingRequest) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/ok", [](auto ctx) { ctx->text("done"); });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    int                first_connect_calls = 0, second_connect_calls = 0, response_calls = 0;
    qb::http::Response response;
    auto               client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/ok")}, [&](qb::http::Response result) {
        ++response_calls;
        response = std::move(result);
    }));
    ASSERT_TRUE(client->connect([&](bool ok, std::string const &) {
        ++first_connect_calls;
        EXPECT_TRUE(ok);
        throw std::runtime_error("first connect callback");
    }));
    ASSERT_TRUE(client->connect([&](bool ok, std::string const &) {
        ++second_connect_calls;
        EXPECT_TRUE(ok);
    }));

    for (loop_budget time(30s); (response_calls != 1 || second_connect_calls != 1) && time.left();) {
        try {
            qb::io::async::run(EVRUN_NOWAIT);
        } catch (std::runtime_error const &) {
        }
        std::this_thread::sleep_for(1ms);
    }
    EXPECT_EQ(first_connect_calls, 1);
    EXPECT_EQ(second_connect_calls, 1);
    EXPECT_EQ(response_calls, 1);
    if (response_calls == 1) {
        EXPECT_EQ(response.status(), qb::http::status::OK);
        EXPECT_EQ(response.body().as<std::string>(), "done");
    }
    client->disconnect();
    server->close();
}

// The deterministic form of what the test above can only lose to a timing: a response the transport
// CANNOT put on the wire in one burst. 256 KiB is some twenty initial congestion windows, so after
// the first flight the tail waits in the QUIC send queue for ACKs. A graceful shutdown that closes
// the connection once the response has been HANDED to the transport sends CONNECTION_CLOSE -- which
// no window and no pacer holds back -- ahead of that tail, and the client is told the connection
// closed under its request. The shutdown must hold until the request stream has CLOSED, that is
// until the peer has acknowledged the last byte.
// A graceful shutdown waits for every request it accepted, its upload still under way included: a request is dispatched
// -- and its session made -- only once its body is whole, and the shutdown closed the connection, H3_NO_ERROR, once no
// SESSION was left, under an upload the final GOAWAY had accepted (its stream below the GOAWAY's id). It waits now for
// every request stream it accepted to close, bounded by the drain's deadline as before.
TEST_F(Http3LoopbackTest, GracefulShutdownWaitsForAnUploadUnderWay) {
    const auto  port     = next_port();
    auto        server   = qb::http3::make_server();
    std::size_t received = 0;
    server->set_max_body_size(std::size_t{256} << 20u);
    server->router().post("/upload", [&received](auto ctx) {
        received                 = ctx->request().body().size();
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = std::to_string(received);
        ctx->complete();
    });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    auto client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    client->set_request_timeout(30s);
    client->set_max_body_size(0);
    constexpr std::size_t upload = std::size_t{6} << 20u; // under qb-io's send queue, far more than one round's credit
    qb::http::Request     request{qb::io::uri("/upload")};
    request.method() = qb::http::method::POST;
    request.body()   = std::string(upload, 'u');
    std::atomic<bool>  done{false};
    qb::http::Response response;
    ASSERT_TRUE(client->push_request(std::move(request), [&](qb::http::Response res) {
        response = std::move(res);
        done     = true;
    }));
    // The request's stream open and its body under way: the shutdown accepts it (its id is below the final GOAWAY's).
    pump([&] { return client->is_connected(); });
    const auto started = std::chrono::steady_clock::now() + 5ms;
    while (std::chrono::steady_clock::now() < started)
        qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT);
    ASSERT_FALSE(done.load()) << "the case proves nothing: the upload ended before the shutdown: " << response.status().code() << " "
                              << response.body().as<std::string>();
    ASSERT_EQ(received, 0u) << "the case proves nothing: the request was dispatched before the shutdown";
    server->graceful_shutdown();
    pump([&] { return done.load(); }, 20s);
    std::cout << "[graceful shutdown] an upload of " << upload << " bytes under way: status " << response.status().code() << ", " << received
              << " bytes received by the handler, body \"" << response.body().as<std::string>().substr(0, 40) << "\"" << std::endl;
    ASSERT_TRUE(done.load());
    EXPECT_EQ(response.status(), qb::http::status::OK);
    EXPECT_EQ(received, upload);
    client->disconnect();
    server->close();
}

TEST_F(Http3LoopbackTest, GracefulShutdownDeliversResponseWiderThanTheCongestionWindow) {
    const auto                                                    port   = next_port();
    auto                                                          server = qb::http3::make_server();
    std::shared_ptr<qb::http::Context<qb::http3::DefaultSession>> held_context;
    server->router().get("/delayed", [&](auto ctx) { held_context = ctx; });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    std::atomic<bool>  done{false};
    qb::http::Response response;
    auto               client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/delayed")}, [&](qb::http::Response res) {
        response = std::move(res);
        done     = true;
    }));

    pump([&] { return held_context != nullptr; });
    ASSERT_NE(held_context, nullptr);
    ASSERT_TRUE(client->is_connected());

    server->graceful_shutdown();

    const std::string wide(256 * 1024, 'w');
    held_context->response().status() = qb::http::status::OK;
    held_context->response().body()   = wide;
    held_context->complete();
    held_context.reset();

    pump([&] { return done.load() && !client->is_connected(); });
    ASSERT_TRUE(done.load());
    EXPECT_EQ(response.status(), qb::http::status::OK);
    EXPECT_EQ(response.body().as<std::string>().size(), wide.size());
    EXPECT_FALSE(client->is_connected());

    client->disconnect();
    server->close();
}

// A connection keeps state beside every stream -- the request, the response, the body copy the
// HTTP/3 engine reads from -- and that state goes when the engine is told the stream closed. It was
// never told: a connection kept every exchange it had ever carried, on both sides, until it died.
// Forty requests over ONE connection, each settled before the next, must leave what three leave.
TEST_F(Http3LoopbackTest, StreamStateFollowsRequestsInFlightNotRequestsServed) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/blob", [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = std::string(4096, 'b');
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    // before the client, not in exchange(): an answer that comes once exchange() has given up waiting is still written here
    std::atomic<bool> done{false};
    qb::http::status  got    = qb::http::status::INTERNAL_SERVER_ERROR;
    auto              client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    auto exchange = [&](int count) {
        for (int i = 0; i < count; ++i) {
            done = false;
            got  = qb::http::status::INTERNAL_SERVER_ERROR;
            ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/blob")}, [&](qb::http::Response res) {
                got  = res.status();
                done = true;
            }));
            pump([&] { return done.load(); });
            ASSERT_TRUE(done.load());
            ASSERT_EQ(got, qb::http::status::OK);
        }
        // The stream closes once the last byte is acknowledged: a few more turns.
        run_loop_for(100ms);
    };

    exchange(3);
    const auto server_after_three = server->http3_stream_state_count();
    const auto client_after_three = client->get_stream_state_count();
    ASSERT_GT(server_after_three, 0u) << "the counter reads nothing: the control and QPACK streams are always there";
    ASSERT_GT(client_after_three, 0u);

    exchange(37);
    EXPECT_EQ(server->http3_stream_state_count(), server_after_three);
    EXPECT_EQ(client->get_stream_state_count(), client_after_three);

    client->disconnect();
    server->close();
}

// ---------------------------------------------------------------------------
// Cancellation
// ---------------------------------------------------------------------------

TEST_F(Http3LoopbackTest, CancelActiveRequestResetsStreamAndCompletesCallback) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/stall", [](auto) {
        // Keep the stream open until the client cancels it.
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    std::atomic<bool>  done{false};
    qb::http::Response response;
    auto               client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    client->set_request_timeout(10s);

    auto id = client->push_request_with_id(qb::http::Request{qb::io::uri("/stall")}, [&](qb::http::Response res) {
        response = std::move(res);
        done     = true;
    });
    ASSERT_NE(id, 0u);

    pump([&] { return client->get_active_request_count() == 1; });
    ASSERT_TRUE(client->cancel_request(id, "manual cancel"));
    pump([&] { return done.load(); });

    ASSERT_TRUE(done.load());
    EXPECT_EQ(response.status(), qb::http::status::CLIENT_CLOSED_REQUEST);
    EXPECT_EQ(response.body().as<std::string>(), "manual cancel");

    client->disconnect();
    server->close();
}

TEST_F(Http3LoopbackTest, CancelPendingRequestCompletesWithoutOpeningStream) {
    const auto       port   = next_port();
    auto             server = qb::http3::make_server();
    std::atomic<int> fast_requests{0};
    server->router().get("/stall", [](auto) {
        // Keep the first stream active so the second request remains queued.
    });
    server->router().get("/fast", [&fast_requests](auto ctx) {
        ++fast_requests;
        ctx->response().body() = "unexpected";
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    std::atomic<bool>  first_done{false};
    std::atomic<bool>  second_done{false};
    qb::http::Response second_response;
    auto               client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    client->set_max_concurrent_streams(1);
    client->set_request_timeout(10s);

    auto first = client->push_request_with_id(qb::http::Request{qb::io::uri("/stall")}, [&](qb::http::Response) { first_done = true; });
    ASSERT_NE(first, 0u);

    auto second = client->push_request_with_id(qb::http::Request{qb::io::uri("/fast")}, [&](qb::http::Response response) {
        second_response = std::move(response);
        second_done     = true;
    });
    ASSERT_NE(second, 0u);

    pump([&] { return client->get_active_request_count() == 1; });
    ASSERT_TRUE(client->cancel_request(second, "pending cancel"));
    pump([&] { return second_done.load(); });

    EXPECT_FALSE(first_done.load());
    EXPECT_TRUE(second_done.load());
    EXPECT_EQ(second_response.status(), qb::http::status::CLIENT_CLOSED_REQUEST);
    EXPECT_EQ(second_response.body().as<std::string>(), "pending cancel");
    EXPECT_EQ(fast_requests.load(), 0);

    client->disconnect();
    server->close();
}

// ---------------------------------------------------------------------------
// Trailers + forbidden header/trailer handling
// ---------------------------------------------------------------------------

TEST_F(Http3LoopbackTest, ResponseTrailersAreDeliveredAsHeaders) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/trailers", [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().set_header("trailer", "x-checksum");
        ctx->response().set_header("x-checksum", "response-trailer");
        ctx->response().body() = "body-with-trailer";
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    auto client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    auto response = qb::http::run_sync(client->push_request(qb::http::Request{qb::io::uri("/trailers")}));

    EXPECT_EQ(response.status(), qb::http::status::OK);
    EXPECT_EQ(response.body().as<std::string>(), "body-with-trailer");
    EXPECT_EQ(response.header("x-checksum"), "response-trailer");
    // The trailer field is the response's trailers(); the header fields keep it for 3.x (Huly QB-1073).
    EXPECT_EQ(response.trailers().header("x-checksum"), "response-trailer");

    client->disconnect();
    server->close();
}

TEST_F(Http3LoopbackTest, RequestTrailersAreDeliveredToRouter) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().post("/trailers", [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        // The trailer field reaches the router as the request's trailers() -- and, for 3.x, as one of
        // its header fields (Huly QB-1073).
        ctx->response().body() = ctx->request().trailers().header("x-client-checksum") + "|" + ctx->request().header("x-client-checksum");
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    auto client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    qb::http::Request request{qb::http::method::POST, qb::io::uri("/trailers")};
    request.set_header("trailer", "x-client-checksum");
    request.set_header("x-client-checksum", "request-trailer");
    request.body() = "payload";

    auto response = qb::http::run_sync(client->push_request(std::move(request)));

    EXPECT_EQ(response.status(), qb::http::status::OK);
    EXPECT_EQ(response.body().as<std::string>(), "request-trailer|request-trailer");

    client->disconnect();
    server->close();
}

TEST_F(Http3LoopbackTest, ClientRejectsForbiddenOutgoingRequestTrailer) {
    const auto       port   = next_port();
    auto             server = qb::http3::make_server();
    std::atomic<int> server_requests{0};
    server->router().post("/forbidden-trailer", [&server_requests](auto ctx) {
        ++server_requests;
        ctx->response().body() = "unexpected";
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    auto client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    // A field of trailers() a trailer section must not carry refuses the request (Huly QB-1073), 400, the reason naming
    // the field, as HTTP/1.1 refuses it (Huly QB-1246: 503). An announced one (`trailer: content-length`) stays in the
    // header section, as on HTTP/1.1 and HTTP/2.
    qb::http::Request request{qb::http::method::POST, qb::io::uri("/forbidden-trailer")};
    request.trailers().set_header("content-length", "7");
    request.body() = "payload";

    auto response = qb::http::run_sync(client->push_request(std::move(request)));

    EXPECT_EQ(response.status(), qb::http::status::BAD_REQUEST);
    EXPECT_EQ(response.body().as<std::string>(), "HTTP/3 request trailer field `content-length` cannot be sent: a trailer section must not "
                                                 "carry it (framing, connection, routing, proxy authentication)");
    EXPECT_EQ(server_requests.load(), 0);

    client->disconnect();
    server->close();
}

// A connection-specific field never leaves the client: it is left out and the request served, as the HTTP/2 client
// leaves it out (RFC 9114 section 4.2; Huly QB-1191: the request was failed with 503 before it left).
TEST_F(Http3LoopbackTest, ClientLeavesOutAConnectionSpecificRequestField) {
    const auto       port   = next_port();
    auto             server = qb::http3::make_server();
    std::atomic<int> server_requests{0};
    server->router().get("/forbidden-header", [&server_requests](auto ctx) {
        ++server_requests;
        ctx->response().body() = std::string(ctx->request().header("connection"));
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    auto client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    qb::http::Request request{qb::io::uri("/forbidden-header")};
    request.set_header("connection", "close");

    auto response = qb::http::run_sync(client->push_request(std::move(request)));

    EXPECT_EQ(response.status(), qb::http::status::OK);
    EXPECT_EQ(server_requests.load(), 1);
    EXPECT_EQ(response.body().as<std::string>(), "") << "the field never reached the server";

    client->disconnect();
    server->close();
}

TEST_F(Http3LoopbackTest, ServerRejectsForbiddenOutgoingResponseTrailer) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/forbidden-trailer", [](auto ctx) {
        // A field of trailers() a trailer section must not carry refuses the response (Huly QB-1073).
        ctx->response().status() = qb::http::status::OK;
        ctx->response().trailers().set_header("content-length", "3");
        ctx->response().body() = "abc";
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    auto client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    auto response = qb::http::run_sync(client->push_request(qb::http::Request{qb::io::uri("/forbidden-trailer")}));

    EXPECT_EQ(response.status(), qb::http::status::BAD_GATEWAY);
    EXPECT_TRUE(server->is_open());

    client->disconnect();
    server->close();
}

TEST_F(Http3LoopbackTest, ServerRejectsForbiddenOutgoingResponseHeader) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/forbidden-header", [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().set_header("connection", "close");
        ctx->response().body() = "unexpected";
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    auto client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    auto response = qb::http::run_sync(client->push_request(qb::http::Request{qb::io::uri("/forbidden-header")}));

    EXPECT_EQ(response.status(), qb::http::status::BAD_GATEWAY);
    EXPECT_TRUE(server->is_open());

    client->disconnect();
    server->close();
}

// ---------------------------------------------------------------------------
// Lifecycle hooks
// ---------------------------------------------------------------------------

TEST_F(Http3LoopbackTest, LifecycleHooksFollowHttpSessionSemantics) {
    const auto       port   = next_port();
    auto             server = qb::http3::make_server();
    std::atomic<int> pre_response{0};
    std::atomic<int> post_response{0};
    std::atomic<int> request_complete{0};

    server->router().get("/hooks", [&](auto ctx) {
        ctx->add_lifecycle_hook([&](auto &hook_ctx, qb::http::HookPoint point) {
            if (point == qb::http::HookPoint::PRE_RESPONSE_SEND) {
                ++pre_response;
                hook_ctx.response().set_header("x-hook-pre", "1");
            } else if (point == qb::http::HookPoint::POST_RESPONSE_SEND) {
                ++post_response;
            } else if (point == qb::http::HookPoint::REQUEST_COMPLETE) {
                ++request_complete;
            }
        });
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = "hooked";
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    auto client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    auto response = qb::http::run_sync(client->push_request(qb::http::Request{qb::io::uri("/hooks")}));

    pump([&] { return post_response.load() == 1 && request_complete.load() == 1; });

    EXPECT_EQ(response.status(), qb::http::status::OK);
    EXPECT_EQ(response.body().as<std::string>(), "hooked");
    EXPECT_EQ(response.header("x-hook-pre"), "1");
    EXPECT_EQ(pre_response.load(), 1);
    EXPECT_EQ(post_response.load(), 1);
    EXPECT_EQ(request_complete.load(), 1);

    client->disconnect();
    server->close();
}

// ---------------------------------------------------------------------------
// Dual-stack (HTTP/2 + HTTP/3 on separate sockets, one router)
// ---------------------------------------------------------------------------

TEST_F(Http3LoopbackTest, DualStackSameRouteServesHttp2AndHttp3OnSeparateSockets) {
    const auto h2_port = next_tcp_port(); // TCP side: probe the TCP space (see next_tcp_port)
    const auto h3_port = next_port();
    auto       server  = qb::http::make_dual_stack_server();
    server->router().get("/shared", [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().set_header("x-version", ctx->request().major_version == 3 ? "h3" : "h2");
        ctx->response().body() = ctx->request().major_version == 3 ? "shared-over-h3" : "shared-over-h2";
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(h2_port)), qb::io::uri(https_origin(h3_port)), cert_path(), key_path()));

    std::atomic<bool>  h2_done{false};
    std::atomic<bool>  h3_done{false};
    qb::http::Response h2_response;
    qb::http::Response h3_response;
    auto               http2_client = qb::http2::make_client(https_origin(h2_port));
    http2_client->set_connect_timeout(5s);
    http2_client->set_verify_peer(false); // self-signed test cert
    auto http3_client = qb::http3::make_client(https_origin(h3_port));
    http3_client->set_verify_peer(false);

    ASSERT_TRUE(http2_client->push_request(qb::http::Request{qb::io::uri("/shared")}, [&](qb::http::Response res) {
        h2_response = std::move(res);
        h2_done     = true;
    }));
    ASSERT_TRUE(http2_client->connect(nullptr));

    ASSERT_TRUE(http3_client->push_request(qb::http::Request{qb::io::uri("/shared")}, [&](qb::http::Response res) {
        h3_response = std::move(res);
        h3_done     = true;
    }));

    pump([&] { return h2_done.load() && h3_done.load(); });

    ASSERT_TRUE(h2_done.load());
    ASSERT_TRUE(h3_done.load());
    EXPECT_EQ(h2_response.status(), qb::http::status::OK);
    EXPECT_EQ(h2_response.header("x-version"), "h2");
    EXPECT_EQ(h2_response.body().as<std::string>(), "shared-over-h2");
    EXPECT_EQ(h3_response.status(), qb::http::status::OK);
    EXPECT_EQ(h3_response.header("x-version"), "h3");
    EXPECT_EQ(h3_response.body().as<std::string>(), "shared-over-h3");

    http2_client->disconnect();
    http3_client->disconnect();
    server->close();
    qb::io::async::listener::current.clear();
}

TEST_F(Http3LoopbackTest, DualStackClosingHttp3SideKeepsHttp2SideServing) {
    const auto h2_port = next_tcp_port(); // TCP side: probe the TCP space (see next_tcp_port)
    const auto h3_port = next_port();
    auto       server  = qb::http::make_dual_stack_server();
    server->router().get("/h2-only-after-h3-close", [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = "h2-still-alive";
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(h2_port)), qb::io::uri(https_origin(h3_port)), cert_path(), key_path()));

    server->close_http3();

    std::atomic<bool>  done{false};
    qb::http::Response response;
    auto               http2_client = qb::http2::make_client(https_origin(h2_port));
    http2_client->set_connect_timeout(5s);
    http2_client->set_verify_peer(false); // self-signed test cert

    ASSERT_TRUE(http2_client->push_request(qb::http::Request{qb::io::uri("/h2-only-after-h3-close")}, [&](qb::http::Response res) {
        response = std::move(res);
        done     = true;
    }));
    ASSERT_TRUE(http2_client->connect(nullptr));

    pump([&] { return done.load(); });

    ASSERT_TRUE(done.load());
    EXPECT_EQ(response.status(), qb::http::status::OK);
    EXPECT_EQ(response.body().as<std::string>(), "h2-still-alive");

    http2_client->disconnect();
    server->close();
    qb::io::async::listener::current.clear();
}

TEST_F(Http3LoopbackTest, DualStackClosingHttp2SideKeepsHttp3SideServing) {
    const auto h2_port = next_tcp_port(); // TCP side: probe the TCP space (see next_tcp_port)
    const auto h3_port = next_port();
    auto       server  = qb::http::make_dual_stack_server();
    server->router().get("/h3-only-after-h2-close", [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = "h3-still-alive";
        ctx->complete();
    });
    server->router().compile();

    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(h2_port)), qb::io::uri(https_origin(h3_port)), cert_path(), key_path()));

    server->close_http2();

    auto http3_client = qb::http3::make_client(https_origin(h3_port));
    http3_client->set_verify_peer(false);

    auto response = qb::http::run_sync(http3_client->push_request(qb::http::Request{qb::io::uri("/h3-only-after-h2-close")}));

    EXPECT_EQ(response.status(), qb::http::status::OK);
    EXPECT_EQ(response.body().as<std::string>(), "h3-still-alive");

    http3_client->disconnect();
    server->close();
    qb::io::async::listener::current.clear();
}

// The facade gives one handler to both stacks: a copy of one given by name, the caller's own through std::ref (Huly QB-1284).
TEST_F(Http3LoopbackTest, DualStackHandlerGivenByNameIsCopiedAndStdRefSharesTheCallersOwn) {
    struct Answers {
        int here = 0;
        void
        operator()(std::shared_ptr<qb::http::Context<qb::http2::DefaultSession>> ctx) {
            ctx->text(std::to_string(++here));
        }
        void
        operator()(std::shared_ptr<qb::http::Context<qb::http3::DefaultSession>> ctx) {
            ctx->text(std::to_string(++here));
        }
    } handler;
    const auto h2_port = next_tcp_port();
    const auto h3_port = next_port();
    auto       server  = qb::http::make_dual_stack_server();
    server->router().get("/name", handler);
    server->router().get("/ref", std::ref(handler));
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(h2_port)), qb::io::uri(https_origin(h3_port)), cert_path(), key_path()));
    auto http2_client = qb::http2::make_client(https_origin(h2_port));
    http2_client->set_verify_peer(false); // self-signed test cert
    auto http3_client = qb::http3::make_client(https_origin(h3_port));
    http3_client->set_verify_peer(false);

    const auto asks = [&](auto const &client, char const *const path) {
        std::string body;
        EXPECT_TRUE(client->push_request(qb::http::Request{qb::io::uri(path)},
                                         [&body](qb::http::Response res) { body = res.body().template as<std::string>(); }));
        EXPECT_TRUE(pump([&body] { return !body.empty(); })) << path;
        return body;
    };
    EXPECT_EQ(asks(http2_client, "/name"), "1");
    EXPECT_EQ(asks(http3_client, "/name"), "2") << "one copy for the two stacks";
    EXPECT_EQ(handler.here, 0) << "the caller's own object was called";
    EXPECT_EQ(asks(http2_client, "/ref"), "1");
    EXPECT_EQ(asks(http3_client, "/ref"), "2");
    EXPECT_EQ(handler.here, 2) << "a copy was called";

    http2_client->disconnect();
    http3_client->disconnect();
    server->close();
    qb::io::async::listener::current.clear();
}

// A dual-stack server that is moved before it listens keeps a router facade bound to the stacks it
// owns (Huly QB-504). The facade held a raw pointer to its owner and the implicit moves copied it,
// so the destination's router() still drove the source -- whose stacks had just left it. Routes are
// registered through a move-constructed server, then through the move-assigned one that ends up
// owning both stacks, and every route answers on HTTP/2 and on HTTP/3.
TEST_F(Http3LoopbackTest, DualStackMovedBeforeListenRoutesOnItsOwnStacks) {
    using dual = qb::http::dual_stack_server<>;
    static_assert(std::is_nothrow_move_constructible_v<dual>);
    static_assert(std::is_nothrow_move_assignable_v<dual>);
    static_assert(!std::is_copy_constructible_v<dual> && !std::is_copy_assignable_v<dual>);

    const auto answer = [](std::string body) {
        return [body = std::move(body)](auto ctx) {
            ctx->response().status() = qb::http::status::OK;
            ctx->response().body()   = body;
            ctx->complete();
        };
    };
    dual built;
    dual moved{std::move(built)};
    moved.router().get("/via-move-constructed", answer("constructed"));
    dual assigned;
    assigned = std::move(moved);
    assigned.router().get("/via-move-assigned", answer("assigned"));
    assigned.router().compile();

    const auto h2_port = next_tcp_port();
    const auto h3_port = next_port();
    ASSERT_TRUE(assigned.listen(qb::io::uri(https_origin(h2_port)), qb::io::uri(https_origin(h3_port)), cert_path(), key_path()));

    auto http2_client = qb::http2::make_client(https_origin(h2_port));
    http2_client->set_connect_timeout(5s);
    http2_client->set_verify_peer(false);
    auto http3_client = qb::http3::make_client(https_origin(h3_port));
    http3_client->set_verify_peer(false);
    for (auto const &[path, body] :
         std::vector<std::pair<std::string, std::string>>{{"/via-move-constructed", "constructed"}, {"/via-move-assigned", "assigned"}}) {
        const auto h2 = qb::http::run_sync(http2_client->push_request(qb::http::Request{qb::io::uri(path)}));
        EXPECT_EQ(h2.status(), qb::http::status::OK) << "HTTP/2 " << path;
        EXPECT_EQ(h2.body().as<std::string>(), body) << "HTTP/2 " << path;
        const auto h3 = qb::http::run_sync(http3_client->push_request(qb::http::Request{qb::io::uri(path)}));
        EXPECT_EQ(h3.status(), qb::http::status::OK) << "HTTP/3 " << path;
        EXPECT_EQ(h3.body().as<std::string>(), body) << "HTTP/3 " << path;
    }

    http2_client->disconnect();
    http3_client->disconnect();
    assigned.close();
    qb::io::async::listener::current.clear();
}

// ---------------------------------------------------------------------------
// Synchronous request-validation / limit guards + awaiter self-expiry.
// Each of these exercises a push_request/push_requests early-return branch that
// fires (or resolves) in-line without connecting: no QUIC handshake, no server.
// ---------------------------------------------------------------------------

// push_request / push_request_with_id / push_requests with an EMPTY callback are
// rejected up front (false / 0 / false) and never touch the request counters.
TEST_F(Http3LoopbackTest, NullCallbackRequestsAreRejectedWithoutSideEffects) {
    auto client = qb::http3::make_client(https_origin(next_port()));

    EXPECT_FALSE(client->push_request(qb::http::Request{qb::io::uri("/x")}, qb::http3::ResponseCallback{}));
    EXPECT_EQ(client->push_request_with_id(qb::http::Request{qb::io::uri("/x")}, qb::http3::ResponseCallback{}), 0u);

    std::vector<qb::http::Request> reqs;
    reqs.push_back(qb::http::Request{qb::io::uri("/x")});
    EXPECT_FALSE(client->push_requests(std::move(reqs), qb::http3::BatchResponseCallback{}));

    auto [total, successful, failed] = client->get_stats();
    EXPECT_EQ(total, 0u);
    EXPECT_EQ(successful, 0u);
    EXPECT_EQ(failed, 0u);
}

// An empty batch completes immediately by invoking the callback with an empty
// vector (the requests.empty() early-out), no connection required.
TEST_F(Http3LoopbackTest, EmptyBatchCompletesImmediatelyWithEmptyVector) {
    bool                            done = false;
    std::vector<qb::http::Response> out{qb::http::Response{}}; // pre-seed non-empty
    auto                            client = qb::http3::make_client(https_origin(next_port()));

    EXPECT_TRUE(client->push_requests(std::vector<qb::http::Request>{}, [&](std::vector<qb::http::Response> rs) {
        out  = std::move(rs);
        done = true;
    }));
    ASSERT_TRUE(done);
    EXPECT_TRUE(out.empty());
}

// set_max_pending_requests(0) makes the first push exceed the bound, so the
// request is failed synchronously with a 503 ("pending request limit reached")
// before any connect attempt is started, and push_request returns false, as the
// HTTP/1.1 and HTTP/2 clients answer a request their bound refuses (Huly QB-499).
TEST_F(Http3LoopbackTest, PendingRequestLimitRejectsWith503) {
    std::atomic<bool>  done{false};
    qb::http::Response response;
    auto               client = qb::http3::make_client(https_origin(next_port()));
    client->set_max_pending_requests(0);

    EXPECT_FALSE(client->push_request(qb::http::Request{qb::io::uri("/x")}, [&](qb::http::Response r) {
        response = std::move(r);
        done     = true;
    }));
    ASSERT_TRUE(done.load());
    EXPECT_EQ(response.status(), qb::http::status::SERVICE_UNAVAILABLE);
    EXPECT_NE(response.body().as<std::string>().find("limit"), std::string::npos);
    EXPECT_FALSE(client->is_connecting()); // rejected before any connect attempt

    auto [total, successful, failed] = client->get_stats();
    EXPECT_EQ(total, 1u);
    EXPECT_EQ(successful, 0u);
    EXPECT_EQ(failed, 1u);
}

// The bound of set_max_pending_requests counts queued + active requests whatever API queued them
// (Huly QB-499): a batch is admitted member by member, in order, exactly as the same requests pushed
// one by one. A member past the bound is answered 503 at its index before any context or timer
// exists for it; an invalid member keeps its 400; the callback runs once, with every result; and
// push_requests returns false as soon as the bound refused a member.
TEST_F(Http3LoopbackTest, PendingRequestLimitAdmitsBatchMembersOneByOne) {
    const auto is_limit = [](qb::http::Response const &r) {
        return r.status() == qb::http::status::SERVICE_UNAVAILABLE && r.body().as<std::string>().find("limit") != std::string::npos;
    };

    // A bound of 0 refuses a whole valid batch synchronously, and starts no connection for it.
    {
        // Declared before the client, which outlives them otherwise: its destructor fails what it still holds.
        int                             calls = 0;
        std::vector<qb::http::Response> got;
        auto                            client = qb::http3::make_client(https_origin(next_port()));
        client->set_max_pending_requests(0);
        std::vector<qb::http::Request> batch;
        batch.emplace_back(qb::io::uri("/a"));
        batch.emplace_back(qb::io::uri("/b"));
        EXPECT_FALSE(client->push_requests(std::move(batch), [&](std::vector<qb::http::Response> rs) {
            ++calls;
            got = std::move(rs);
        }));
        ASSERT_EQ(calls, 1) << "every member was over the bound: the batch is complete at once";
        ASSERT_EQ(got.size(), 2u);
        EXPECT_TRUE(is_limit(got[0]));
        EXPECT_TRUE(is_limit(got[1]));
        EXPECT_FALSE(client->is_connecting()) << "no member was admitted, so nothing may connect";
        auto [total, successful, failed] = client->get_stats();
        EXPECT_EQ(total, 2u);
        EXPECT_EQ(successful, 0u);
        EXPECT_EQ(failed, 2u);
    }

    // A bound of 2 with one request already queued leaves room for exactly one more: the first valid
    // member is admitted, the cross-origin member keeps its 400 at its index, and the valid members
    // after it are refused. Disconnecting fails what was admitted and completes the batch, once.
    {
        int                             calls = 0;
        std::vector<qb::http::Response> got;
        std::vector<qb::http::Response> single;
        auto                            client = qb::http3::make_client(https_origin(next_port())); // no server: requests stay queued
        client->set_verify_peer(false);
        client->set_max_pending_requests(2);
        ASSERT_TRUE(
            client->push_request(qb::http::Request{qb::io::uri("/first")}, [&](qb::http::Response r) { single.push_back(std::move(r)); }));
        ASSERT_TRUE(client->is_connecting()) << "the first request must be queued behind a connection attempt";

        std::vector<qb::http::Request> batch;
        batch.emplace_back(qb::io::uri("/m0"));
        batch.emplace_back(qb::io::uri("https://not-the-configured-origin.invalid:443/m1"));
        batch.emplace_back(qb::io::uri("/m2"));
        batch.emplace_back(qb::io::uri("/m3"));
        EXPECT_FALSE(client->push_requests(std::move(batch), [&](std::vector<qb::http::Response> rs) {
            ++calls;
            got = std::move(rs);
        }));
        EXPECT_EQ(calls, 0) << "one member is admitted and outstanding";
        client->disconnect();
        ASSERT_EQ(calls, 1);
        ASSERT_EQ(got.size(), 4u);
        EXPECT_EQ(got[0].status(), qb::http::status::SERVICE_UNAVAILABLE);
        EXPECT_FALSE(is_limit(got[0])) << "the admitted member is failed by the disconnect, not by the bound";
        EXPECT_EQ(got[1].status(), qb::http::status::BAD_REQUEST);
        EXPECT_TRUE(is_limit(got[2])) << got[2].body().as<std::string>();
        EXPECT_TRUE(is_limit(got[3])) << got[3].body().as<std::string>();
        ASSERT_EQ(single.size(), 1u);
        EXPECT_FALSE(is_limit(single[0]));
    }
}

// The return value of push_requests is the same on the three clients: false as soon as the pending
// bound refused a member, as push_request answers a refused request; the members within the bound
// are still sent and answered (Huly QB-499, the HTTP/2 twin is QB-1063). Bound 2, batch of 3: the
// first two go over the wire and come back 200, the third is answered 503 at its index.
TEST_F(Http3LoopbackTest, BatchPastThePendingLimitRefusesOnlyTheMembersOverIt) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/item/:id", [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = ctx->path_param("id");
        ctx->complete();
    });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    int                             calls = 0;
    std::vector<qb::http::Response> responses;
    auto                            client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    client->set_max_pending_requests(2);

    std::vector<qb::http::Request> requests;
    for (int i = 0; i < 3; ++i) {
        requests.emplace_back(qb::io::uri("/item/" + std::to_string(i)));
    }

    EXPECT_FALSE(client->push_requests(std::move(requests), [&](std::vector<qb::http::Response> res) {
        ++calls;
        responses = std::move(res);
    })) << "the bound refused the third member";

    pump([&] { return calls != 0; });

    ASSERT_EQ(calls, 1);
    ASSERT_EQ(responses.size(), 3u);
    EXPECT_EQ(responses[0].status(), qb::http::status::OK);
    EXPECT_EQ(responses[0].body().as<std::string>(), "0");
    EXPECT_EQ(responses[1].status(), qb::http::status::OK);
    EXPECT_EQ(responses[1].body().as<std::string>(), "1");
    EXPECT_EQ(responses[2].status(), qb::http::status::SERVICE_UNAVAILABLE);
    EXPECT_NE(responses[2].body().as<std::string>().find("limit"), std::string::npos) << responses[2].body().as<std::string>();

    auto [total, successful, failed] = client->get_stats();
    EXPECT_EQ(total, 3u);
    EXPECT_EQ(successful, 2u);
    EXPECT_EQ(failed, 1u);

    client->disconnect();
    server->close();
}

// Cancelling an id that matches no pending or active request returns false
// (both find_if lookups miss).
TEST_F(Http3LoopbackTest, CancelUnknownRequestReturnsFalse) {
    auto client = qb::http3::make_client(https_origin(next_port()));
    EXPECT_FALSE(client->cancel_request(4242u, "no such request"));
}

// The coroutine connect() awaiter, given a client destroyed before the await
// runs, resolves to a failed ConnectResult (weak_self.lock()==nullptr branch)
// instead of dereferencing the gone client.
TEST_F(Http3LoopbackTest, ConnectAwaiterErrorsWhenClientExpiresBeforeAwait) {
    auto result = qb::io::async::run_sync([]() -> qb::io::async::task<qb::http3::ConnectResult> {
        auto client  = qb::http3::make_client("https://127.0.0.1:1");
        auto awaiter = client->connect();
        client.reset(); // drop the last strong ref before awaiting
        co_return co_await awaiter;
    }());

    EXPECT_FALSE(result.ok);
    EXPECT_FALSE(result.error_message.empty());
}

// Same self-expiry contract for the push_request awaiter: a destroyed client
// resolves the awaiter with a synthesized 503.
TEST_F(Http3LoopbackTest, PushRequestAwaiterErrorsWhenClientExpiresBeforeAwait) {
    auto response = qb::io::async::run_sync([]() -> qb::io::async::task<qb::http::Response> {
        auto client  = qb::http3::make_client("https://127.0.0.1:1");
        auto awaiter = client->push_request(qb::http::Request{qb::io::uri("/x")});
        client.reset();
        co_return co_await awaiter;
    }());

    EXPECT_EQ(response.status(), qb::http::status::SERVICE_UNAVAILABLE);
    EXPECT_FALSE(response.body().empty());
}

/**
 * @test A request and response cross several deliberately small QUIC receive windows
 * @brief DATA credit must be returned by each HTTP/3 receiver. Without it the sender
 *        stops at the first 16 KiB stream window and neither side completes its body.
 */
TEST_F(Http3LoopbackTest, BodiesCrossSeveralSmallReceiveWindows) {
    constexpr std::size_t request_size  = 160 * 1024;
    constexpr std::size_t response_size = 192 * 1024;
    const auto            port          = next_port();

    qb::io::quic::settings flow;
    flow.stream_recv_window          = 16 * 1024;
    flow.connection_recv_window      = 64 * 1024;
    flow.max_stream_data_bidi_local  = 16 * 1024;
    flow.max_stream_data_bidi_remote = 16 * 1024;
    flow.max_stream_data_uni         = 16 * 1024;

    auto server = qb::http3::make_server();
    server->set_settings(flow);
    std::size_t received_request_size = 0;
    server->router().post("/credit", [&](auto ctx) {
        received_request_size  = ctx->request().body().size();
        ctx->response().body() = std::string(response_size, 'R');
        ctx->complete();
    });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    std::atomic<bool>  done{false};
    qb::http::Response response;
    auto               client = qb::http3::make_client(https_origin(port));
    client->set_settings(flow);
    client->set_verify_peer(false);
    qb::http::Request request{qb::http::method::POST, qb::io::uri("/credit")};
    request.body() = std::string(request_size, 'Q');
    ASSERT_TRUE(client->push_request(std::move(request), [&](qb::http::Response result) {
        response = std::move(result);
        done     = true;
    }));

    ASSERT_TRUE(pump([&] { return done.load(); }, 10s));
    EXPECT_EQ(received_request_size, request_size);
    EXPECT_EQ(response.status(), qb::http::status::OK);
    EXPECT_EQ(response.body().size(), response_size);
    EXPECT_EQ(response.body().as<std::string>(), std::string(response_size, 'R'));
    EXPECT_TRUE(client->is_connected());
    EXPECT_TRUE(server->is_open());

    client->disconnect();
    server->close();
}

// ---------------------------------------------------------------------------
// Static files over HTTP/3 stream (Huly QB-101, QB-86). The HTTP/3 session offers the streaming hooks since QB-86, so a
// body over StaticFilesOptions::stream_threshold is served through a stream, never materialised, and max_file_size --
// the bound of a body read whole -- no longer bounds it, exactly as on HTTP/1.1 (system/middleware/static-files-stream.cpp).
// ---------------------------------------------------------------------------
namespace {
/// A temporary directory removed with its scope, an early failure included.
struct TempRoot {
    std::filesystem::path path;
    explicit TempRoot(std::string const &prefix)
        : path(std::filesystem::temp_directory_path()
               / (prefix + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()))) {
        std::filesystem::create_directories(path);
    }
    ~TempRoot() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};
} // namespace

TEST_F(Http3LoopbackTest, StaticFilesStreamABodyOverTheStreamThresholdAndMaxFileSizeNoLongerBoundsIt) {
    static_assert(qb::http::streaming_session<qb::http3::DefaultSession>, "the HTTP/3 session must offer ResponseStream's hooks (Huly QB-86)");
    const TempRoot temp("qbm-h3-static-");
    const auto    &root = temp.path;
    ASSERT_TRUE(std::filesystem::is_directory(root));
    std::string whole(std::size_t{512} * 1024, '\0');
    for (std::size_t i = 0; i < whole.size(); ++i)
        whole[i] = static_cast<char>((i * 131 + i / 251) & 0xff);
    {
        std::ofstream(root / "whole.bin", std::ios::binary).write(whole.data(), static_cast<std::streamsize>(whole.size()));
        std::ofstream(root / "over.bin", std::ios::binary) << std::string(std::size_t{2} * 1024 * 1024, 'o');
    }

    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().use(qb::http::static_files_middleware<qb::http3::DefaultSession>(
        qb::http::StaticFilesOptions(root).with_stream_threshold(std::size_t{64} * 1024).with_max_file_size(std::size_t{1024} * 1024)));
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
    auto client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    const auto get = [&](std::string const &path) {
        // The callback owns what it writes: a late one, after a pump that timed out, writes into its own state.
        auto state = std::make_shared<std::optional<qb::http::Response>>();
        EXPECT_TRUE(client->push_request(qb::http::Request{qb::io::uri(https_origin(port) + path)},
                                         [state](qb::http::Response r) { *state = std::move(r); }));
        EXPECT_TRUE(pump([&] { return state->has_value(); }, 10s));
        return state->value_or(qb::http::Response{});
    };
    const auto served = get("/whole.bin");
    EXPECT_EQ(served.status(), qb::http::status::OK);
    EXPECT_EQ(served.header("Content-Length"), std::to_string(whole.size())) << "the file's length is declared: identity framing";
    EXPECT_TRUE(served.body().as<std::string>() == whole) << "the streamed body differs from the file's";
    const auto over = get("/over.bin");
    EXPECT_EQ(over.status(), qb::http::status::OK) << "a streamed body is never materialised: max_file_size does not bound it (as on HTTP/1.1)";
    EXPECT_EQ(over.body().size(), std::size_t{2} * 1024 * 1024);

    client->disconnect();
    server->close();
}

/**
 * @test An HTTP/3 client is limited by its address, whatever headers and connections it makes
 * @brief Huly QB-1379: an HTTP/3 session told no address, so the limiter read `CF-Connecting-IP`, `True-Client-IP` and
 *        `X-Forwarded-For` though nothing trusted them: a client that wrote another address at each request was never limited.
 *        The access log had no address either.
 */
TEST_F(Http3LoopbackTest, ARateLimitCountsAnHttp3ClientByItsAddress) {
    const auto               port   = next_port();
    auto                     server = qb::http3::make_server();
    std::vector<std::string> seen;   // the address each request's session told
    std::vector<int>         ports;  // and its port
    std::vector<std::string> logged; // the access log's lines
    server->router().use(
        qb::http::rate_limit_middleware<qb::http3::DefaultSession>(qb::http::RateLimitOptions().max_requests(2).window(std::chrono::hours(1))));
    server->router().get("/", [&](std::shared_ptr<qb::http::Context<qb::http3::DefaultSession>> ctx) {
        seen.push_back(ctx->session()->ip());
        ports.push_back(ctx->session()->port());
        ctx->response().status() = qb::http::status::OK;
        ctx->complete();
    });
    server->router().compile();
    server->router().add_observer(qb::http::access_log<qb::http3::DefaultSession>([&](std::string_view line) { logged.emplace_back(line); }));
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    int        sent = 0;
    const auto ask  = [&](auto &client) {
        auto              state = std::make_shared<std::optional<qb::http::Response>>();
        qb::http::Request request{qb::io::uri(https_origin(port) + "/")};
        const auto        forged = "203.0.113." + std::to_string(++sent);
        request.set_header("X-Forwarded-For", forged);
        request.set_header("CF-Connecting-IP", forged);
        request.set_header("True-Client-IP", forged);
        EXPECT_TRUE(client->push_request(std::move(request), [state](qb::http::Response r) { *state = std::move(r); }));
        EXPECT_TRUE(pump([&] { return state->has_value(); }, 10s));
        return state->has_value() ? state->value().status().code() : 0;
    };
    auto client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    EXPECT_EQ(ask(client), 200);
    EXPECT_EQ(ask(client), 200);
    EXPECT_EQ(ask(client), 429) << "another address written in a header is no other client";
    auto again = qb::http3::make_client(https_origin(port));
    again->set_verify_peer(false);
    EXPECT_EQ(ask(again), 429) << "another connection from the same address is the same client";

    ASSERT_EQ(seen.size(), 2u);
    EXPECT_EQ(seen.front(), "127.0.0.1");
    EXPECT_EQ(seen.back(), "127.0.0.1");
    EXPECT_GT(ports.front(), 0);
    EXPECT_EQ(ports.front(), ports.back()) << "one connection, one port";
    ASSERT_EQ(logged.size(), 4u);
    for (auto const &line : logged)
        EXPECT_TRUE(line.starts_with("127.0.0.1 ")) << line;

    client->disconnect();
    again->disconnect();
    server->close();
}

namespace http3_session_lifetime_test {

void
expect_late_response_untouched(qb::http3::DefaultSession &session) {
    constexpr std::uint64_t sentinel = 99;
    ASSERT_NE(session.id(), sentinel);
    qb::http::Response late{qb::http::status::CREATED};
    late.stream_id = sentinel;
    late.set_header("x-kept", "yes");
    late.body() = "nobody's";

    session << late;
    EXPECT_EQ(late.stream_id, sentinel);
    EXPECT_EQ(late.status(), qb::http::status::CREATED);
    EXPECT_EQ(late.body().as<std::string>(), "nobody's");
    EXPECT_FALSE(late.has_header("content-length"));
    ASSERT_EQ(late.headers().size(), 1u);
    EXPECT_EQ(late.headers().begin()->first, "x-kept");
    EXPECT_EQ(late.headers().begin()->second, std::vector<std::string>{"yes"});
}

} // namespace http3_session_lifetime_test

/**
 * @test A session its program keeps past its server tells no address, and drops what is written on it
 * @brief Huly QB-1433: the session leaves the server's table with its stream. The server told its end to the sessions of the
 *        table alone: one a program had kept read the server that was gone.
 */
TEST_F(Http3LoopbackTest, ASessionKeptPastItsServerTellsNoAddress) {
    const auto                                                  port   = next_port();
    auto                                                        server = qb::http3::make_server();
    std::shared_ptr<qb::http3::DefaultSession>                  kept;
    std::weak_ptr<qb::http::Context<qb::http3::DefaultSession>> asked;
    server->router().get("/", [&](std::shared_ptr<qb::http::Context<qb::http3::DefaultSession>> ctx) {
        kept  = ctx->session();
        asked = ctx;
        ctx->text("served");
    });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
    auto client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    auto answered = std::make_shared<bool>(false);
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri(https_origin(port) + "/")},
                                     [answered](qb::http::Response const &) { *answered = true; }));
    ASSERT_TRUE(pump([&] { return *answered && kept && kept.use_count() == 1; }, 10s))
        << "the server still holds the session of a stream that ended";
    EXPECT_EQ(kept->ip(), "127.0.0.1") << "its connection lives: the address is still told";
    EXPECT_GT(kept->port(), 0);

    server.reset();
    EXPECT_EQ(kept->ip(), "");
    EXPECT_EQ(kept->port(), 0);
    http3_session_lifetime_test::expect_late_response_untouched(*kept);
    kept.reset();
    client->disconnect();
}

/**
 * @test A session no server's table held reads nothing of the server once it is gone, whoever still holds its sign of life
 * @brief Huly QB-1433: made with the public constructor, it is told nothing of the server's end. Its cancellation looked its
 *        stream up in the connections of the server that was gone, and a program that held the sign kept it saying "alive".
 */
TEST_F(Http3LoopbackTest, ASessionMadeByHandReadsNothingOfItsServerOnceItIsGone) {
    auto       server = qb::http3::make_server();
    const auto sign   = server->life();
    const auto kept   = std::make_shared<qb::http3::DefaultSession>(*server);
    kept->bind_http3_stream(1, 4);
    ASSERT_TRUE(*sign);
    server.reset();
    EXPECT_FALSE(*sign);
    EXPECT_EQ(kept->ip(), "");
    EXPECT_EQ(kept->port(), 0);
    kept->cancel_context("its program's");
    http3_session_lifetime_test::expect_late_response_untouched(*kept);
    EXPECT_EQ(kept->out().size(), 0u);
}

/**
 * @test The stream of a session no server's table held writes on nothing once that server is gone
 * @brief Huly QB-1433: the session still counted its stream live, and each call of its producer reached the server that was gone.
 */
TEST_F(Http3LoopbackTest, TheStreamOfASessionMadeByHandEndsWithItsServer) {
    using Session = qb::http3::DefaultSession;
    using Ctx     = qb::http::Context<Session>;
    using verdict = qb::http::ResponseStream<Session>::write_result;
    for (const std::string_view next : {"write", "end", "abort"}) {
        SCOPED_TRACE(next);
        const auto           port   = next_port();
        auto                 server = qb::http3::make_server();
        std::shared_ptr<Ctx> asked;
        server->router().get("/", [&asked](std::shared_ptr<Ctx> ctx) { asked = std::move(ctx); });
        server->router().compile();
        ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
        auto client = qb::http3::make_client(https_origin(port));
        client->set_verify_peer(false);
        ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri(https_origin(port) + "/")}, [](qb::http::Response const &) {}));
        ASSERT_TRUE(pump([&asked] { return asked != nullptr; }, 10s));

        const auto made = std::make_shared<Session>(*server);
        made->bind_http3_stream(asked->session()->connection_id(), asked->request().stream_id);
        const auto own = std::make_shared<Ctx>(
            qb::http::Request{}, qb::http::Response{}, made, [](Ctx &) {}, std::weak_ptr<qb::http::RouterCore<Session>>{});
        const auto stream = own->begin_stream();
        ASSERT_NE(stream, nullptr);
        ASSERT_EQ(stream->write("a piece"), verdict::taken);
        server.reset();
        EXPECT_EQ(stream->pending(), 0u);
        EXPECT_FALSE(stream->needs_drain());
        if (next == "write") {
            static_cast<void>(stream->write("another"));
            EXPECT_EQ(stream->write("a third"), verdict::closed);
            EXPECT_TRUE(stream->cancelled());
        } else if (next == "end") {
            stream->end();
        } else {
            stream->abort();
        }
        asked.reset();
        client->disconnect();
    }
}

#ifdef QB_HAS_COMPRESSION
// A streamed static body the client accepts a coding for is coded on the fly on HTTP/3 too (Huly QB-1208): the head
// says `Content-Encoding: gzip` and declares no length (FIN ends the body), and the bytes inflate to the file.
TEST_F(Http3LoopbackTest, StaticFilesStreamACodedBodyOnTheFlyThatInflatesToTheFile) {
    const TempRoot temp("qbm-h3-coded-");
    const auto    &root = temp.path;
    std::string    text;
    while (text.size() < std::size_t{2} * 1024 * 1024)
        text += "a line of compressible text for the HTTP/3 static files suite, over and over\n";
    std::ofstream(root / "text.txt", std::ios::binary).write(text.data(), static_cast<std::streamsize>(text.size()));

    const auto port        = next_port();
    auto       server      = qb::http3::make_server();
    auto       compression = std::make_shared<qb::http::CompressionMiddleware<qb::http3::DefaultSession>>();
    compression->update_options(
        qb::http::CompressionOptions().compress_responses(true).min_size_to_compress(512).preferred_encodings({"gzip"}));
    server->router().use(compression);
    server->router().use(qb::http::static_files_middleware<qb::http3::DefaultSession>(
        qb::http::StaticFilesOptions(root).with_stream_threshold(std::size_t{64} * 1024)));
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
    auto client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);

    auto              state = std::make_shared<std::optional<qb::http::Response>>();
    qb::http::Request request{qb::io::uri(https_origin(port) + "/text.txt")};
    request.set_header("Accept-Encoding", "gzip");
    ASSERT_TRUE(client->push_request(std::move(request), [state](qb::http::Response r) { *state = std::move(r); }));
    ASSERT_TRUE(pump([&] { return state->has_value(); }, 10s));
    auto &response = state->value();
    EXPECT_EQ(response.status(), qb::http::status::OK);
    EXPECT_EQ(response.header("Content-Encoding"), "gzip");
    EXPECT_FALSE(response.has_header("Content-Length")) << "the coded length is unknown: FIN ends the body";
    EXPECT_NE(response.header("Vary").find("Accept-Encoding"), std::string::npos);
    EXPECT_LT(response.body().size(), text.size()) << "compressible text got smaller";
    ASSERT_NO_THROW(response.body().uncompress("gzip"));
    EXPECT_TRUE(response.body().as<std::string>() == text) << "the inflated body differs from the file";

    qb::http::Request plain{qb::io::uri(https_origin(port) + "/text.txt")};
    auto              plain_state = std::make_shared<std::optional<qb::http::Response>>();
    ASSERT_TRUE(client->push_request(std::move(plain), [plain_state](qb::http::Response r) { *plain_state = std::move(r); }));
    ASSERT_TRUE(pump([&] { return plain_state->has_value(); }, 10s));
    EXPECT_FALSE(plain_state->value().has_header("Content-Encoding")) << "a client that accepts no coding gets the file as it is";
    EXPECT_EQ(plain_state->value().header("Content-Length"), std::to_string(text.size()));

    client->disconnect();
    server->close();
}
#endif // QB_HAS_COMPRESSION

#endif // QBM_HTTP_HAS_HTTP3

// ---------------------------------------------------------------------------
// A batch whose requests ALL fail prepare_request must still invoke the callback.
//
// push_requests() moves the caller's callback into the batch context
// (`batch->callback = std::move(callback)`) and then, if every request failed validation
// synchronously, took an early-completion path that invoked the ORIGINAL `callback` — by then a
// moved-from std::function, i.e. empty. Calling it throws std::bad_function_call, so the caller
// never receives the per-request error responses it was promised, precisely in the case where it
// most needs them.
//
// prepare_request rejects a missing host, a non-https scheme, or a cross-origin URI — so a single
// off-origin request is enough, and the whole path is synchronous and pre-network: no server, no
// connection, no pumping required.
//
// Found by clang-analyzer-cplusplus.Move + bugprone-use-after-move. The same use-after-move shape
// exists in the HTTP/1.1 and HTTP/2 clients' connect() awaiters, but there it is unreachable
// (their connect(callback) never returns false when a callback is supplied), so only this one is a
// live defect; the others were hardened defensively.
//
// PLATFORM NOTE, so a green run here is not over-read: a moved-from std::function is "valid but
// unspecified". libstdc++ ALWAYS empties it — verified with a direct probe, including for this
// exact signature — so the pre-fix code throws bad_function_call on Linux (and, by the same
// mechanism, very likely MSVC). libc++ leaves a small-buffer callable intact, so on macOS the old
// code happened to work and this case passes with OR without the fix. It still earns its place
// everywhere as coverage of the all-rejected batch path; the use-after-move half only
// discriminates on an implementation that empties the source.
// ---------------------------------------------------------------------------
TEST_F(Http3LoopbackTest, BatchOfFullyRejectedRequestsStillInvokesTheCallback) {
    bool                            fired = false;
    std::vector<qb::http::Response> got;
    auto                            client = qb::http3::make_client(https_origin(ephemeral_udp_port()));
    client->set_verify_peer(false);

    // Cross-origin (different host) => prepare_request rejects it before any I/O.
    std::vector<qb::http::Request> requests;
    requests.emplace_back(qb::io::uri("https://not-the-configured-origin.invalid:443/nope"));

    EXPECT_NO_THROW({
        client->push_requests(std::move(requests), [&](std::vector<qb::http::Response> responses) {
            fired = true;
            got   = std::move(responses);
        });
    }) << "an all-rejected batch threw instead of delivering its error responses";

    EXPECT_TRUE(fired) << "the batch callback must fire even when every request is rejected up front";
    ASSERT_EQ(got.size(), 1u);
    EXPECT_EQ(got[0].status(), qb::http::status::BAD_REQUEST);
}

TEST_F(Http3LoopbackTest, CancelActiveRequestKeepsClientAliveThroughCallback) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/stall", [](auto) {});
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    int                              calls             = 0;
    bool                             alive_in_callback = false;
    std::weak_ptr<qb::http3::Client> weak_client; // before the client, which answers what it still holds when it is destroyed
    auto                             client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    weak_client   = client;
    const auto id = client->push_request_with_id(qb::http::Request{qb::io::uri("/stall")}, [&](qb::http::Response response) {
        ++calls;
        EXPECT_EQ(response.status(), qb::http::status::CLIENT_CLOSED_REQUEST);
        if (!weak_client.expired()) // not under the client's destructor (a case that failed): nothing left to drop
            client.reset();
        alive_in_callback = !weak_client.expired();
    });
    ASSERT_NE(id, 0u);
    ASSERT_TRUE(pump([&] { return client->get_active_request_count() == 1u; }));

    EXPECT_TRUE(client->cancel_request(id));
    EXPECT_EQ(calls, 1);
    EXPECT_TRUE(alive_in_callback) << "cancel_request must finish its stream teardown before the last owner is released";
    EXPECT_TRUE(weak_client.expired());
    server->close();
}

// ---------------------------------------------------------------------------
// Drain (Huly QB-91): the shutdown notice, the final GOAWAY two smoothed round trips later, the close once the last
// request stream has closed and the GOAWAY is acknowledged -- and a connection made during the drain serves nothing.
// ---------------------------------------------------------------------------

// A request in flight when the drain begins is answered; the connection then closes, and the drain reports
// `drained` once no connection is left -- not before the request is answered.
TEST_F(Http3LoopbackTest, DrainAnswersTheRequestInFlightThenReportsDrained) {
    const auto                                                    port   = next_port();
    auto                                                          server = qb::http3::make_server();
    std::shared_ptr<qb::http::Context<qb::http3::DefaultSession>> held_context;
    server->router().get("/hold", [&](auto ctx) { held_context = ctx; });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    bool               done = false;
    qb::http::Response response;
    int                reports = 0;
    auto               client  = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/hold")}, [&](qb::http::Response res) {
        response = std::move(res);
        done     = true;
    }));
    ASSERT_TRUE(pump([&] { return held_context != nullptr; }));

    auto outcome = qb::http::drain_outcome::deadline;
    ASSERT_TRUE(server->drain(5s, [&](qb::http::drain_outcome o) {
        outcome = o;
        ++reports;
    }));
    EXPECT_TRUE(server->draining());
    EXPECT_FALSE(server->drain(5s)) << "a drain begins once";
    run_loop_for(100ms);
    EXPECT_EQ(reports, 0) << "a request is still in flight";
    EXPECT_FALSE(done);

    held_context->text("held-ok");
    held_context.reset();
    ASSERT_TRUE(pump([&] { return done && reports == 1; }));
    EXPECT_EQ(response.status(), qb::http::status::OK);
    EXPECT_EQ(response.body().as<std::string>(), "held-ok");
    EXPECT_EQ(outcome, qb::http::drain_outcome::drained);
    EXPECT_TRUE(pump([&] { return !client->is_connected(); }));

    client->disconnect();
    server->close();
}

namespace http3_loopback_parked_close_test {
using ServerBase = qb::http3::internal::server<qb::http3::Server<qb::http3::DefaultSession>, qb::http3::DefaultSession>;
using Engine     = qb::protocol::http3::connection<ServerBase>;
/// The tags of qb's doors to two private members (qb_test_private_member.h): the server's engines, and an engine's
/// parked stream closes -- to see the close the case makes parked. The doors are instantiated once, below, at global
/// scope.
struct server_engines {
    using type = qb::unordered_map<std::uint64_t, std::unique_ptr<Engine>> ServerBase::*;
};
struct engine_parked_closes {
    using type = std::vector<std::pair<std::uint64_t, std::uint64_t>> Engine::*;
};
/// A client that keeps the words of the close it is told.
class PhraseClient : public qb::http3::Client {
public:
    using qb::http3::Client::Client;
    std::string   told_words;
    std::uint64_t told_code = 0;
    int           closes    = 0;

protected:
    void
    dispatch(qb::io::async::quic::event::connection_closed const &ev) override {
        if (ev.connection_id == 0 || closes == 0) {
            told_words = ev.reason_phrase;
            told_code  = ev.error_code;
        }
        ++closes;
        qb::http3::Client::dispatch(ev);
    }
};
/// How many stream closes the server's engine of @p connection_id holds parked now.
inline std::size_t
parked_closes(qb::http3::Server<qb::http3::DefaultSession> &server, std::uint64_t connection_id) {
    auto      &engines = static_cast<ServerBase &>(server).*qb::io::test::private_member<server_engines>::pointer;
    const auto it      = engines.find(connection_id);
    return it == engines.end() || !it->second ? 0 : ((*it->second).*qb::io::test::private_member<engine_parked_closes>::pointer).size();
}
} // namespace http3_loopback_parked_close_test
template struct qb::io::test::private_member_door<http3_loopback_parked_close_test::server_engines,
                                                  &http3_loopback_parked_close_test::ServerBase::_connections>;
template struct qb::io::test::private_member_door<http3_loopback_parked_close_test::engine_parked_closes,
                                                  &http3_loopback_parked_close_test::Engine::_parked_closes>;

// A drain ends at the close of the last request stream it waited for, whichever way that close reaches the HTTP/3
// engine -- at once, or parked: a response submitted from a callback of the loop's own drains under the engine, the
// application's POST_RESPONSE_SEND hook runs there, and a reset of its stream the hook asks is told by the
// transport at once, with the engine's call on the stack: the engine parks that close and replays it as the call
// unwinds (asserted from inside the hook). A stop the hook asks closes the peer's half alone: the response, complete,
// goes on, and the exchange ends at the stream's own close, once the client has it (Huly QB-1284). The shutdown waits for the stream's state,
// which the replay removes after telling the server; the engine then asks the server whether the shutdown can end (on_http3_stream_released()),
// once nghttp3 has returned, and the drain reports `drained` at once, the close carrying the graceful shutdown's words -- not at its deadline.
TEST_F(Http3LoopbackTest, ADrainEndsAtTheCloseOfItsLastStreamWhenThatCloseIsParkedUnderTheEngine) {
    for (bool const resets : {false, true}) {
        SCOPED_TRACE(resets ? "the hook resets the stream" : "the hook stops the stream's reading");
        const auto                                                    port   = next_port();
        auto                                                          server = qb::http3::make_server();
        std::shared_ptr<qb::http::Context<qb::http3::DefaultSession>> held_context;
        server->router().get("/hold", [&](auto ctx) { held_context = ctx; });
        server->router().compile();
        ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

        auto client = std::make_shared<http3_loopback_parked_close_test::PhraseClient>(https_origin(port));
        client->set_verify_peer(false);
        client->set_auto_reconnect(false);
        bool done = false;
        ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/hold")}, [&](qb::http::Response) { done = true; }));
        ASSERT_TRUE(pump([&] { return held_context != nullptr; }));

        constexpr auto deadline = 10s;
        auto           outcome  = qb::http::drain_outcome::deadline;
        int            reports  = 0;
        const auto     began    = std::chrono::steady_clock::now();
        auto           ended    = began;
        ASSERT_TRUE(server->drain(deadline, [&](qb::http::drain_outcome o) {
            outcome = o;
            ended   = std::chrono::steady_clock::now();
            ++reports;
        }));
        // The final GOAWAY asked and its stream acknowledged before the close: only the held request keeps the drain.
        ASSERT_TRUE(pump([&] { return qb::http3::ServerTestPeer::final_goaways_acknowledged(*server); }, 10s))
            << "the case proves nothing: the final GOAWAY was not asked, or not acknowledged, before the close";
        ASSERT_EQ(reports, 0) << "the case proves nothing: the drain ended with its request in flight";

        int         hooked = 0;
        std::size_t parked = 0;
        auto *const srv    = server.get();
        held_context->add_lifecycle_hook(
            [srv, resets, &hooked, &parked](qb::http::Context<qb::http3::DefaultSession> &ctx, qb::http::HookPoint point) {
                if (point != qb::http::HookPoint::POST_RESPONSE_SEND)
                    return;
                ++hooked;
                const auto connection = ctx.session()->connection_id();
                const auto stream     = ctx.session()->id();
                if (resets)
                    srv->reset_stream(connection, stream, NGHTTP3_H3_NO_ERROR);
                else
                    srv->stop_stream(connection, stream, NGHTTP3_H3_NO_ERROR);
                parked = http3_loopback_parked_close_test::parked_closes(*srv, connection);
            });
        auto answer = std::move(held_context);
        qb::io::async::callback([answer] { answer->text("held-ok"); }); // the loop's own callback: no transport event under it
        ASSERT_TRUE(pump([&] { return reports == 1; }, 2s)) << "the drain waited for its deadline, or never reported";
        const auto took = std::chrono::duration_cast<std::chrono::milliseconds>(ended - began);
        std::cout << "[drain] the last stream " << (resets ? "reset" : "stopped")
                  << " from its POST_RESPONSE_SEND hook, its close parked under the engine " << parked << ": outcome "
                  << (outcome == qb::http::drain_outcome::drained ? "drained" : "deadline") << " after " << took.count() << " ms (deadline "
                  << std::chrono::duration_cast<std::chrono::milliseconds>(deadline).count() << " ms)" << std::endl;
        ASSERT_EQ(hooked, 1) << "the case proves nothing: the hook did not run";
        ASSERT_EQ(parked, resets ? 1u : 0u) << "the stream's close was not parked under the engine, or its half's was";
        EXPECT_EQ(outcome, qb::http::drain_outcome::drained);
        ASSERT_TRUE(pump([&] { return client->closes > 0; }));
        EXPECT_EQ(client->told_words, "HTTP/3 graceful shutdown");
        EXPECT_EQ(client->told_code, std::uint64_t{NGHTTP3_H3_NO_ERROR});
        EXPECT_TRUE(done);
        client->disconnect();
        server->close();
    }
}

// A program's POST_RESPONSE_SEND hook that ends its own connection -- `close_connection()` -- or the server's service at
// once -- `drain(0)` --, reached two of the ways the hook is reached: a response answered whole by its handler, handed
// to the engine under it, the hook run once its request is routed (`attach_context()`, inside the read, the context and
// its session held by that call); a streamed response's end (`finish_streamed_response_sent()`, the hook deferred to
// the tail of the turn on a reference of its own). The context whose hook runs is alive until the hook has returned
// (the hook reads it after the close: ASan names a use after it was freed), and so is the session under it; the
// request's client hears its answer or its connection's end, once. The third way is `Http3HookToldSent`'s, below.
TEST_F(Http3LoopbackTest, APostResponseSendHookThatEndsItsOwnConnectionRunsToItsEndOnALiveContext) {
    enum class Way { whole, streamed };
    enum class Ending { close, drain_now };
    for (Way const way : {Way::whole, Way::streamed}) {
        for (Ending const ending : {Ending::close, Ending::drain_now}) {
            SCOPED_TRACE(std::string(way == Way::whole ? "a response answered whole" : "a streamed response's end") + ", the hook "
                         + (ending == Ending::close ? "closes its connection" : "drains the server at once"));
            const auto  port   = next_port();
            auto        server = qb::http3::make_server();
            auto *const srv    = server.get();
            int         hooked = 0, sessions_alive_after = 0;
            std::string read_after;
            auto        hook = [srv, ending, &hooked, &sessions_alive_after, &read_after](qb::http::Context<qb::http3::DefaultSession> &ctx,
                                                                                          qb::http::HookPoint                           point) {
                if (point != qb::http::HookPoint::POST_RESPONSE_SEND)
                    return;
                ++hooked;
                ASSERT_NE(ctx.session(), nullptr) << "the hook runs with no session";
                const auto connection = ctx.session()->connection_id(); // the hook keeps no reference of its own across the close
                if (ending == Ending::close)
                    srv->close_connection(connection, NGHTTP3_H3_NO_ERROR, "ended by its POST_RESPONSE_SEND hook");
                else
                    (void) srv->drain(0s);
                read_after =
                    std::to_string(ctx.response().status().code()) + " " + std::string(ctx.request().uri().path()); // the context, after
                sessions_alive_after += ctx.session() != nullptr ? 1 : 0;
            };
            std::shared_ptr<qb::http::Context<qb::http3::DefaultSession>> held;
            server->router().get("/whole", [&hook](auto ctx) {
                ctx->add_lifecycle_hook(hook);
                ctx->text(std::string(512 * 1024, 'w')); // handed to the engine under its handler: the hook runs once it is routed
            });
            server->router().get("/streamed", [&held, &hook](auto ctx) {
                ctx->add_lifecycle_hook(hook);
                held = ctx;
            });
            server->router().compile();
            ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

            auto client = qb::http3::make_client(https_origin(port));
            client->set_verify_peer(false);
            client->set_auto_reconnect(false);
            client->set_request_timeout(10s);
            int answers = 0;
            ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri(way == Way::whole ? "/whole" : "/streamed")},
                                             [&answers](qb::http::Response) { ++answers; }));
            if (way == Way::streamed) {
                ASSERT_TRUE(pump([&] { return held != nullptr; }));
                auto answer = std::move(held);
                qb::io::async::callback([answer] {
                    answer->response().status() = qb::http::status::OK;
                    auto stream                 = answer->begin_stream();
                    (void) stream->write("streamed, then ended");
                    stream->end();
                });
            }
            ASSERT_TRUE(pump([&] { return hooked > 0 && answers > 0; }, 8s)) << "hooked " << hooked << ", answers " << answers;
            std::cout << "[hook ends its connection] " << (way == Way::whole ? "whole" : "streamed") << ", "
                      << (ending == Ending::close ? "close" : "drain(0)") << ": hooked " << hooked << ", the context read after: \""
                      << read_after << "\", its session still there after: " << sessions_alive_after << std::endl;
            EXPECT_EQ(hooked, 1);
            EXPECT_EQ(read_after, way == Way::whole ? "200 /whole" : "200 /streamed");
            EXPECT_EQ(answers, 1);
            EXPECT_EQ(sessions_alive_after, 1) << "the session went from under the hook that ended its connection";
            client->disconnect();
            server->close();
        }
    }
}

// A request still unanswered at the deadline is abandoned: the connection is closed and the drain reports
// `deadline`, not before it.
TEST_F(Http3LoopbackTest, DrainDeadlineClosesTheConnectionsStillOpen) {
    const auto                                                    port   = next_port();
    auto                                                          server = qb::http3::make_server();
    std::shared_ptr<qb::http::Context<qb::http3::DefaultSession>> held_context;
    server->router().get("/hold", [&](auto ctx) { held_context = ctx; });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    bool               done = false;
    qb::http::Response response;
    int                reports = 0;
    auto               client  = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/hold")}, [&](qb::http::Response res) {
        response = std::move(res);
        done     = true;
    }));
    ASSERT_TRUE(pump([&] { return held_context != nullptr; }));

    auto       outcome = qb::http::drain_outcome::drained;
    const auto started = std::chrono::steady_clock::now();
    ASSERT_TRUE(server->drain(300ms, [&](qb::http::drain_outcome o) {
        outcome = o;
        ++reports;
    }));
    ASSERT_TRUE(pump([&] { return reports == 1; }));
    EXPECT_EQ(outcome, qb::http::drain_outcome::deadline);
    EXPECT_GE(std::chrono::steady_clock::now() - started, 250ms) << "not before the deadline";
    ASSERT_TRUE(pump([&] { return done; }));
    EXPECT_NE(response.status(), qb::http::status::OK) << "the abandoned request is never answered";
    EXPECT_TRUE(pump([&] { return !client->is_connected(); }));

    held_context.reset();
    client->disconnect();
    server->close();
}

// A new client is refused before its handshake completes while the server drains. Its request never reaches
// the router, and the request on the connection established before the drain still receives its answer.
TEST_F(Http3LoopbackTest, ARequestOnAConnectionMadeDuringTheDrainNeverReachesTheRouter) {
    const auto                                                    port   = next_port();
    auto                                                          server = qb::http3::make_server();
    std::shared_ptr<qb::http::Context<qb::http3::DefaultSession>> held_context;
    int                                                           counted = 0;
    server->router().get("/hold", [&](auto ctx) { held_context = ctx; });
    server->router().get("/count", [&](auto ctx) {
        ++counted;
        ctx->text("counted");
    });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    bool               first_done = false;
    qb::http::Response first_response;
    int                reports              = 0;
    int                late_connect_reports = 0;
    bool               late_connected       = false;
    bool               late_done            = false;
    qb::http::Response late_response;
    auto               first = qb::http3::make_client(https_origin(port));
    first->set_verify_peer(false);
    ASSERT_TRUE(first->push_request(qb::http::Request{qb::io::uri("/hold")}, [&](qb::http::Response res) {
        first_response = std::move(res);
        first_done     = true;
    }));
    ASSERT_TRUE(pump([&] { return held_context != nullptr; }));

    auto outcome = qb::http::drain_outcome::deadline;
    ASSERT_TRUE(server->drain(5s, [&](qb::http::drain_outcome o) {
        outcome = o;
        ++reports;
    }));

    auto late = qb::http3::make_client(https_origin(port));
    late->set_verify_peer(false);
    ASSERT_TRUE(late->connect([&](bool ok, std::string const &) {
        late_connected = late_connected || ok;
        ++late_connect_reports;
    }));
    ASSERT_TRUE(late->push_request(qb::http::Request{qb::io::uri("/count")}, [&](qb::http::Response res) {
        late_response = std::move(res);
        late_done     = true;
    }));
    ASSERT_TRUE(pump([&] { return late_done && late_connect_reports == 1; }));
    EXPECT_FALSE(late_connected) << "a client arriving during drain must not complete a handshake before being refused";
    EXPECT_NE(late_response.status(), qb::http::status::OK);
    EXPECT_EQ(counted, 0) << "the request of a connection made during the drain never reaches the router";
    EXPECT_TRUE(pump([&] { return !late->is_connected(); })) << "and the connection is closed";
    EXPECT_EQ(reports, 0) << "the connection there before the drain still has a request in flight";

    held_context->text("held-ok");
    held_context.reset();
    ASSERT_TRUE(pump([&] { return first_done && reports == 1; }));
    EXPECT_EQ(first_response.status(), qb::http::status::OK);
    EXPECT_EQ(first_response.body().as<std::string>(), "held-ok");
    EXPECT_EQ(outcome, qb::http::drain_outcome::drained);
    EXPECT_EQ(late_connect_reports, 1);
    EXPECT_EQ(counted, 0);

    first->disconnect();
    late->disconnect();
    server->close();
}

// A server with no connection reports `drained` before drain() returns and still refuses later handshakes.
TEST_F(Http3LoopbackTest, DrainWithNoConnectionReportsAtOnce) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    int  reports = 0;
    auto outcome = qb::http::drain_outcome::deadline;
    ASSERT_TRUE(server->drain(5s, [&](qb::http::drain_outcome o) {
        outcome = o;
        ++reports;
    }));
    EXPECT_EQ(reports, 1);
    EXPECT_EQ(outcome, qb::http::drain_outcome::drained);

    int  connect_reports = 0;
    bool connected       = false;
    auto late            = qb::http3::make_client(https_origin(port));
    late->set_verify_peer(false);
    ASSERT_TRUE(late->connect([&](bool ok, std::string const &) {
        connected = connected || ok;
        ++connect_reports;
    }));
    ASSERT_TRUE(pump([&] { return connect_reports == 1; }));
    EXPECT_FALSE(connected) << "an already drained listener must refuse a new Initial without completing its handshake";
    EXPECT_EQ(reports, 1);
    EXPECT_EQ(outcome, qb::http::drain_outcome::drained);
    late->disconnect();
    server->close();
}

// The dual-stack server drains both stacks and reports once: `deadline` when one of them met it -- here the HTTP/3
// stack, whose request is held -- although the HTTP/2 stack drained at once.
TEST_F(Http3LoopbackTest, DualStackDrainReportsOnceAndDeadlineWhenOneStackMetIt) {
    const auto                                                    h2_port = next_tcp_port();
    const auto                                                    h3_port = next_port();
    auto                                                          server  = qb::http::make_dual_stack_server();
    std::shared_ptr<qb::http::Context<qb::http3::DefaultSession>> held_context;
    server->http3_server().router().get("/hold", [&](auto ctx) { held_context = ctx; });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(h2_port)), qb::io::uri(https_origin(h3_port)), cert_path(), key_path()));

    bool done    = false;
    int  reports = 0;
    auto client  = qb::http3::make_client(https_origin(h3_port));
    client->set_verify_peer(false);
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/hold")}, [&](qb::http::Response) { done = true; }));
    ASSERT_TRUE(pump([&] { return held_context != nullptr; }));

    auto outcome = qb::http::drain_outcome::drained;
    ASSERT_TRUE(server->drain(300ms, [&](qb::http::drain_outcome o) {
        outcome = o;
        ++reports;
    }));
    EXPECT_TRUE(server->draining());
    EXPECT_FALSE(server->drain(300ms)) << "a drain begins once";
    EXPECT_EQ(reports, 0) << "the HTTP/2 stack drained at once, the HTTP/3 one has not";
    ASSERT_TRUE(pump([&] { return reports == 1; }));
    EXPECT_EQ(outcome, qb::http::drain_outcome::deadline);
    ASSERT_TRUE(pump([&] { return done; }));
    run_loop_for(100ms);
    EXPECT_EQ(reports, 1) << "one report";

    held_context.reset();
    client->disconnect();
    server->close();
    qb::io::async::listener::current.clear();
}

namespace http3_shutdown_wire_test {

/// A QUIC variable-length integer of @p bytes at @p at (RFC 9000 section 16), @p at moved past it; false when it is not
/// all there yet.
inline bool
varint(std::string const &bytes, std::size_t &at, std::uint64_t &value) {
    if (at >= bytes.size())
        return false;
    const auto        first  = static_cast<std::uint8_t>(bytes[at]);
    const std::size_t length = std::size_t{1} << (first >> 6);
    if (at + length > bytes.size())
        return false;
    value = first & 0x3Fu;
    for (std::size_t i = 1; i < length; ++i)
        value = (value << 8) | static_cast<std::uint8_t>(bytes[at + i]);
    at += length;
    return true;
}

/// The identifiers of the GOAWAY frames a stream's bytes carry whole so far, in order (none before the stream's type,
/// 0x00 -- the HTTP/3 control type -- is there).
inline std::vector<std::uint64_t>
goaways_in(std::string const &control) {
    std::vector<std::uint64_t> ids;
    std::size_t                at = 0;
    std::uint64_t              value;
    if (!varint(control, at, value) || value != 0x00)
        return ids;
    while (true) {
        std::uint64_t type, length;
        std::size_t   frame = at;
        if (!varint(control, frame, type) || !varint(control, frame, length) || frame + length > control.size())
            return ids;
        if (type == 0x07) {
            std::size_t   id_at = frame;
            std::uint64_t id    = 0;
            (void) varint(control, id_at, id);
            ids.push_back(id);
        }
        at = frame + length;
    }
}

// Real QUIC packets and TLS, with deterministic RTT estimates supplied only at the public cold query seam. It also records
// what the server sends on its first unidirectional stream (id 3): each GOAWAY, and the instant the server handed it --
// where the server decides when it sends, whatever the reader's scheduling.
class ControlledRttBackend final : public qb::io::quic::backend {
    std::unique_ptr<qb::io::quic::backend>        _native = qb::io::quic::make_native_backend();
    qb::unordered_map<std::uint64_t, std::string> _controls; ///< each connection's bytes of its stream 3 so far

public:
    /// A GOAWAY the server handed to the backend: its connection, its identifier, the instant.
    struct GoawaySent {
        std::uint64_t                         connection_id;
        std::uint64_t                         id;
        std::chrono::steady_clock::time_point at;
    };
    std::vector<GoawaySent> goaways_sent;

    std::vector<std::uint64_t>                          connections;
    std::vector<std::uint64_t>                          close_codes;
    std::vector<std::pair<std::uint64_t, qb::duration>> estimates;
    std::uint64_t                                       aggregate_rtt_us    = 10000000;
    bool                                                legacy_capabilities = false;
    mutable int                                         queries             = 0;

    void
    configure(qb::io::quic::settings const &config) override {
        _native->configure(config);
    }
    void
    start_server(qb::io::endpoint const &local, std::vector<std::string> const &alpn, qb::io::quic::tls_config const &tls) override {
        _native->start_server(local, alpn, tls);
    }
    void
    start_client(qb::io::endpoint const &local, qb::io::endpoint const &remote, std::vector<std::string> const &alpn,
                 qb::io::quic::tls_config const &tls) override {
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
        auto events = _native->drain_events();
        for (auto const &event : events)
            if (event.type == qb::io::quic::backend_event::kind::connected)
                connections.push_back(event.connection_id);
        return events;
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
        if (stream == 3) {
            auto &control = _controls[id];
            control.append(reinterpret_cast<char const *>(bytes.data()), bytes.size());
            const auto  ids = goaways_in(control);
            std::size_t had = 0;
            for (auto const &sent : goaways_sent)
                had += sent.connection_id == id ? 1 : 0;
            for (auto i = had; i < ids.size(); ++i)
                goaways_sent.push_back({id, ids[i], std::chrono::steady_clock::now()});
        }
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
        close_codes.push_back(code); // the application code the server closes a connection with (Huly QB-1267)
        _native->close_connection(id, code, reason);
    }
    void
    close(std::uint64_t code, std::string_view reason) override {
        _native->close(code, reason);
    }
    qb::io::quic::stats
    current_stats() const noexcept override {
        auto stats            = _native->current_stats();
        stats.smoothed_rtt_us = aggregate_rtt_us;
        return stats;
    }
    std::optional<qb::duration>
    smoothed_rtt(std::uint64_t id) const noexcept override {
        ++queries;
        if (legacy_capabilities)
            return qb::io::quic::backend::smoothed_rtt(id);
        for (auto const &[connection_id, estimate] : estimates)
            if (connection_id == id)
                return estimate;
        return std::nullopt;
    }
    bool
    set_accepting_connections(bool accepting) noexcept override {
        if (legacy_capabilities)
            return qb::io::quic::backend::set_accepting_connections(accepting);
        return _native->set_accepting_connections(accepting);
    }
};

/// A bare QUIC peer offering h3: it reads what the server's control stream carries -- its GOAWAYs, and when each
/// arrived -- and whether the connection closed. It opens no stream of its own. (qb-io reports no peer's
/// CONNECTION_CLOSE code, so the H3_NO_ERROR it now carries is not read here.)
class RawH3Peer : public qb::io::async::quic::endpoint {
    std::string _control; ///< The bytes of the server's control stream (its first unidirectional stream, id 3)

    void
    parse_goaways() {
        const auto ids = goaways_in(_control);
        for (auto i = goaway_ids.size(); i < ids.size(); ++i) {
            goaway_ids.push_back(ids[i]);
            goaway_arrivals.push_back(std::chrono::steady_clock::now());
        }
    }

protected:
    void
    dispatch(qb::io::async::quic::event::connected const &) override {
        connected = true;
    }
    void
    dispatch(qb::io::async::quic::event::connection_closed const &) override {
        closed = true;
    }
    void
    dispatch(qb::io::async::quic::event::stream_data const &ev) override {
        if (ev.id == 3) {
            _control.append(ev.payload.data(), ev.payload.size());
            parse_goaways();
        }
    }

public:
    bool                                               connected = false;
    bool                                               closed    = false;
    std::vector<std::uint64_t>                         goaway_ids;
    std::vector<std::chrono::steady_clock::time_point> goaway_arrivals;

    bool
    open(std::string const &origin, std::vector<std::string> const &alpn = {"h3"}) {
        qb::io::quic::tls_config tls;
        tls.verify_peer = false;
        return connect(qb::io::uri(origin), tls, alpn);
    }
};

} // namespace http3_shutdown_wire_test

// graceful_shutdown() in two phases (RFC 9114 section 5.2, Huly QB-91): the notice -- a GOAWAY naming the largest
// stream id -- then, at least a millisecond later, the final GOAWAY naming the first request not read (0: none was
// sent); the connection closes once that GOAWAY is acknowledged. Until 3.3 the two GOAWAYs went back to back, which
// left no round trip for the requests already on their way. The order is read on the server's own record: the instant
// the notice recorded for the final GOAWAY (the suite's door), read as graceful_shutdown() returns, is at least the
// notice delay -- two of the peer's round trips, here none told, so the delay's floor, 1 ms -- after the instant the
// test called it, which comes before the server reads its clock for the notice; and the server hands the backend its
// final GOAWAY no sooner than that instant. Neither reads when a loop turn came: a late timer, a late reader or a
// loaded host change neither.
TEST_F(Http3LoopbackTest, GracefulShutdownSendsTheNoticeThenTheFinalGoawayARoundTripLater) {
    const auto port           = next_port();
    auto       server         = qb::http3::make_server();
    auto       controlled     = std::make_unique<http3_shutdown_wire_test::ControlledRttBackend>();
    auto      *backend        = controlled.get();
    backend->aggregate_rtt_us = 0; // no round trip told: the notice delay is its floor
    server->set_backend(std::move(controlled));
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    http3_shutdown_wire_test::RawH3Peer peer;
    ASSERT_TRUE(peer.open(https_origin(port)));
    ASSERT_TRUE(pump([&] { return peer.connected && backend->connections.size() == 1; })); // the server has it too
    run_loop_for(50ms);                                                                    // the server's control stream and SETTINGS
    ASSERT_TRUE(peer.goaway_ids.empty());

    const auto asked = qb::mono_now();
    server->graceful_shutdown();
    const auto due = qb::http3::ServerTestPeer::first_final_goaway_due(*server);
    ASSERT_TRUE(due.has_value()) << "the notice recorded no final GOAWAY to come";
    ASSERT_TRUE(pump([&] { return peer.closed; })) << "the connection did not close after graceful_shutdown()";
    ASSERT_EQ(peer.goaway_ids.size(), 2u);
    EXPECT_EQ(peer.goaway_ids[0], (std::uint64_t{1} << 62) - 4) << "the notice names the largest stream id";
    EXPECT_EQ(peer.goaway_ids[1], 0u) << "the final GOAWAY: no request was read";
    ASSERT_EQ(backend->goaways_sent.size(), 2u) << "the server handed the backend " << backend->goaways_sent.size() << " GOAWAY(s)";
    EXPECT_EQ(backend->goaways_sent[1].id, 0u);
    const auto since_asked = [asked](qb::mono_time const at) {
        return std::chrono::duration_cast<std::chrono::microseconds>(at - asked).count();
    };
    std::cout << "[shutdown] after graceful_shutdown() was called: the notice handed " << since_asked(backend->goaways_sent[0].at)
              << " us, the final GOAWAY due " << since_asked(*due) << " us, handed " << since_asked(backend->goaways_sent[1].at) << " us"
              << std::endl;
    EXPECT_GE(*due - asked, 1ms) << "the final GOAWAY was due sooner than the notice delay after the call";
    EXPECT_GE(backend->goaways_sent[1].at, *due) << "the server handed its final GOAWAY before the instant it was due";

    server->close();
}

TEST_F(Http3LoopbackTest, ShutdownUsesEachPeersRttAndAdditionalNoticesKeepExistingDeadlines) {
    const auto port       = next_port();
    auto       server     = qb::http3::make_server();
    auto       controlled = std::make_unique<http3_shutdown_wire_test::ControlledRttBackend>();
    auto      *backend    = controlled.get();
    server->set_backend(std::move(controlled));
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
    http3_shutdown_wire_test::RawH3Peer fast;
    http3_shutdown_wire_test::RawH3Peer slow;
    ASSERT_TRUE(fast.open(https_origin(port)));
    ASSERT_TRUE(pump([&] { return fast.connected && backend->connections.size() == 1; }));
    ASSERT_TRUE(slow.open(https_origin(port)));
    ASSERT_TRUE(pump([&] { return slow.connected && backend->connections.size() == 2; }));
    backend->estimates = {{backend->connections[0], 5ms}, {backend->connections[1], 250ms}};
    EXPECT_EQ(server->smoothed_rtt(backend->connections[0]), std::optional<qb::duration>{5ms});
    EXPECT_EQ(server->smoothed_rtt(backend->connections[1]), std::optional<qb::duration>{250ms});
    EXPECT_FALSE(server->smoothed_rtt().has_value()) << "zero is ambiguous with two server peers";
    EXPECT_FALSE(server->smoothed_rtt(999999).has_value());
    backend->queries = 0;

    const auto noticed = qb::mono_now();
    server->graceful_shutdown();
    ASSERT_TRUE(pump([&] { return fast.goaway_ids.size() == 2; }));
    const auto told_slow = slow.goaway_ids.size();
    if (qb::mono_now() - noticed < 500ms) { // two of its round trips: past them its own final GOAWAY is due as well
        EXPECT_LE(told_slow, 1u) << "the slower peer must retain its own notice delay";
    }
    EXPECT_EQ(backend->queries, 2);

    // A later shutdown adds a new peer. Recomputing the old slow peer's due time would postpone it by twenty seconds.
    backend->estimates[1].second = 10s;
    http3_shutdown_wire_test::RawH3Peer later;
    ASSERT_TRUE(later.open(https_origin(port)));
    ASSERT_TRUE(pump([&] { return later.connected && backend->connections.size() == 3; }));
    backend->estimates.emplace_back(backend->connections[2], 5ms);
    server->graceful_shutdown();
    EXPECT_EQ(backend->queries, 3) << "only the newly noticed peer needs a fresh RTT estimate";
    ASSERT_TRUE(pump([&] { return fast.closed && slow.closed && later.closed; }));
    ASSERT_EQ(slow.goaway_ids.size(), 2u);
    ASSERT_EQ(later.goaway_ids.size(), 2u);
    EXPECT_EQ(slow.goaway_ids.back(), 0u);
    EXPECT_EQ(later.goaway_ids.back(), 0u);
    EXPECT_EQ(backend->queries, 3);
    server->close();
}

TEST_F(Http3LoopbackTest, LegacyBackendRttFallbackRemainsBoundedByTheDrainDeadline) {
    for (const auto aggregate : {std::uint64_t{5000}, std::numeric_limits<std::uint64_t>::max()}) {
        SCOPED_TRACE(aggregate);
        int                                                           routed    = 0;
        int                                                           responses = 0;
        int                                                           reports   = 0;
        auto                                                          outcome   = qb::http::drain_outcome::drained;
        qb::http::Response                                            response;
        const auto                                                    port   = next_port();
        auto                                                          server = qb::http3::make_server();
        std::shared_ptr<qb::http::Context<qb::http3::DefaultSession>> held_context;
        auto  controlled             = std::make_unique<http3_shutdown_wire_test::ControlledRttBackend>();
        auto *backend                = controlled.get();
        backend->aggregate_rtt_us    = aggregate;
        backend->legacy_capabilities = true;
        server->set_backend(std::move(controlled));
        server->router().get("/held", [&](auto ctx) {
            ++routed;
            held_context = ctx;
        });
        server->router().compile();
        ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
        EXPECT_FALSE(server->set_accepting_connections(false)) << "a legacy backend retains the unsupported default";
        auto client = qb::http3::make_client(https_origin(port));
        client->set_verify_peer(false);
        ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/held")}, [&](qb::http::Response res) {
            response = std::move(res);
            ++responses;
        }));
        ASSERT_TRUE(pump([&] { return held_context != nullptr; }));
        ASSERT_EQ(backend->connections.size(), 1u);
        EXPECT_FALSE(server->smoothed_rtt(backend->connections.front()).has_value());
        EXPECT_EQ(server->stats().smoothed_rtt_us, aggregate);
        EXPECT_EQ(responses, 0);
        backend->queries = 0;

        ASSERT_TRUE(server->drain(50ms, [&](qb::http::drain_outcome result) {
            outcome = result;
            ++reports;
        }));
        EXPECT_EQ(backend->queries, 1) << "the live peer must use the unknown-RTT fallback";
        ASSERT_TRUE(pump([&] { return reports == 1 && responses == 1 && !client->is_connected(); }));
        EXPECT_EQ(outcome, qb::http::drain_outcome::deadline);
        EXPECT_EQ(routed, 1);
        EXPECT_NE(response.status(), qb::http::status::OK) << "the held request is abandoned, never fabricated as a successful response";
        EXPECT_FALSE(server->drain(50ms));
        held_context.reset();
        client->disconnect();
        server->close();
        EXPECT_EQ(reports, 1);
        EXPECT_EQ(responses, 1);
        client.reset();
        server.reset();
        qb::io::async::listener::current.clear();
    }
}

namespace http3_reset_code_test {

// The HTTP/3 client, with the first code each stream is reset with recorded: the client settles such an exchange as a
// 502 whatever its code. qb's backend raises the same event for the client's own reset_stream(), but the client resets
// nothing of a GET it sent whole before the server's RESET_STREAM arrives: the first code of such a stream is the one
// ngtcp2's stream_reset callback read off the wire. (A stop is always local here: the client's own stop_stream() or
// ngtcp2's read shutdown.)
class ResetRecordingClient : public qb::http3::Client {
public:
    using qb::http3::Client::Client;
    using qb::http3::Client::dispatch;

    std::vector<std::uint64_t> codes; // one a stream, the server's

protected:
    void
    dispatch(qb::io::async::quic::event::stream_closed const &ev) override {
        bool seen = false;
        for (const auto id : _streams)
            seen = seen || id == ev.id;
        if (ev.reason == qb::io::quic::stream_close_reason::reset && !seen) {
            _streams.push_back(ev.id);
            codes.push_back(ev.error_code);
        }
        qb::http3::Client::dispatch(ev);
    }

private:
    std::vector<std::uint64_t> _streams;
};

} // namespace http3_reset_code_test

// A response the server cannot submit resets its stream with H3_REQUEST_CANCELLED, read on the wire by the client (Huly
// QB-1241): a `content-length` its body contradicts (Huly QB-234), a `te` field, which a response never carries (Huly
// QB-1191). The request was well-formed, and RFC 9114 section 4.1.1 has a server that abandons a response after partial
// processing abort its response stream with that code; H3_MESSAGE_ERROR, sent until Huly QB-1241, told the client its own message
// was malformed. The client settles each exchange as a 502, and the same connection serves the next request.
TEST_F(Http3LoopbackTest, AResponseTheServerCannotSubmitIsResetWithRequestCancelled) {
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/bad-length", [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().set_header("content-length", "1");
        ctx->response().body() = "abc";
        ctx->complete();
    });
    server->router().get("/te", [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().set_header("te", "trailers");
        ctx->response().body() = "abc";
        ctx->complete();
    });
    server->router().get("/good", [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = "accepted";
        ctx->complete();
    });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    std::atomic<bool>  next_done{false};
    qb::http::Response next;
    // before the client, which answers what it still holds when it is destroyed; set anew for each path
    std::atomic<bool>  done{false};
    qb::http::Response response;
    auto               client = std::make_shared<http3_reset_code_test::ResetRecordingClient>(https_origin(port));
    client->set_verify_peer(false);
    for (std::string const path : {"/bad-length", "/te"}) {
        SCOPED_TRACE(path);
        const auto before = client->codes.size();
        done              = false;
        response          = qb::http::Response{};
        ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri(path)}, [&](qb::http::Response res) {
            response = std::move(res);
            done     = true;
        }));
        ASSERT_TRUE(pump([&] { return done.load() && client->codes.size() > before; }));
        EXPECT_EQ(response.status(), qb::http::status::BAD_GATEWAY);
        ASSERT_EQ(client->codes.size(), before + 1) << "the server reset the response's stream";
        EXPECT_EQ(client->codes.back(), static_cast<std::uint64_t>(NGHTTP3_H3_REQUEST_CANCELLED)) << "the code on the wire";
    }

    // Let a CONNECTION_CLOSE arrive if one was sent: the next request must go over the same connection.
    run_loop_for(150ms);
    EXPECT_TRUE(client->is_connected()) << "a refused response closed the whole connection";

    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/good")}, [&](qb::http::Response res) {
        next      = std::move(res);
        next_done = true;
    }));
    ASSERT_TRUE(pump([&] { return next_done.load(); }));
    EXPECT_EQ(next.status(), qb::http::status::OK);
    EXPECT_EQ(next.body().as<std::string>(), "accepted");
    EXPECT_EQ(server->stats().active_connections, 1u) << "the follow-up went over a new connection";

    client->disconnect();
    server->close();
}

// RFC 9114 section 8.1 makes H3_REQUEST_CANCELLED (0x010c) the code of a request stream the endpoint cancels; a server that
// saw another application protocol negotiated closed the CONNECTION with it. It closes it with H3_GENERAL_PROTOCOL_ERROR now
// (Huly QB-1267). http3::Server::listen() offers h3 alone, and qb-io closes a handshake that negotiated nothing before the
// server sees it: the base endpoint's listen, offering a second protocol, is the way there. h3 on the same server is served.
TEST_F(Http3LoopbackTest, AConnectionThatNegotiatesAnotherProtocolIsClosedWithAConnectionCode) {
    const auto port       = next_port();
    auto       server     = qb::http3::make_server();
    auto       controlled = std::make_unique<http3_shutdown_wire_test::ControlledRttBackend>();
    auto      *backend    = controlled.get();
    server->set_backend(std::move(controlled));
    server->router().compile();
    ASSERT_TRUE(static_cast<qb::io::async::quic::endpoint &>(*server).listen(qb::io::uri(https_origin(port)), cert_path(), key_path(),
                                                                             {"h3", "hq-interop"}));
    http3_shutdown_wire_test::RawH3Peer other;
    ASSERT_TRUE(other.open(https_origin(port), {"hq-interop"}));
    ASSERT_TRUE(pump([&] { return !backend->close_codes.empty() && other.closed; })) << "the connection is closed";
    ASSERT_EQ(backend->close_codes.size(), 1u);
    EXPECT_EQ(backend->close_codes.front(), static_cast<std::uint64_t>(NGHTTP3_H3_GENERAL_PROTOCOL_ERROR));
    EXPECT_NE(backend->close_codes.front(), static_cast<std::uint64_t>(NGHTTP3_H3_REQUEST_CANCELLED)) << "a stream's code";

    http3_shutdown_wire_test::RawH3Peer h3;
    ASSERT_TRUE(h3.open(https_origin(port)));
    ASSERT_TRUE(pump([&] { return h3.connected && backend->connections.size() == 2; }));
    run_loop_for(100ms);
    EXPECT_FALSE(h3.closed) << "h3 is served";
    EXPECT_EQ(backend->close_codes.size(), 1u);
    server->close();
}

// A submission an exception cuts short ends its connection (Huly QB-1246). The engine hands its bytes to the transport,
// then is told how many went: an exception at the end of the send leaves between the two, and the engine writes them
// again. Against a server that advertises a QPACK dynamic table -- most do; no qb server does -- the encoder stream then
// carries an instruction twice. The connection was kept when no close was deferred: after one cut, 26 of the next 30
// requests failed, "HTTP/3 protocol read error (514)", H3_QPACK_ENCODER_STREAM_ERROR. It ends now, and the requests that
// follow are served on a new one, every echo right.
TEST_F(Http3LoopbackTest, ASubmissionCutShortEndsTheConnectionWhoseEngineItLeftBehind) {
    using namespace http3_client_submit_test;
    int         right = 0, wrong = 0, failed = 0, cut_answers = 0; // before the client: its callbacks count here
    std::string why;
    const auto  port = next_port();
    TableServer server;
    server.router().post("/echo", [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = ctx->request().body().template as<std::string>();
        ctx->complete();
    });
    server.router().compile();
    ASSERT_TRUE(server.listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
    auto client = std::make_shared<CutShort>(qb::io::uri(https_origin(port)));
    client->set_verify_peer(false);
    client->set_request_timeout(5s);
    ASSERT_TRUE(client->connect(nullptr));
    ASSERT_TRUE(pump([&] { return client->is_connected(); }));
    const auto attempts = qb::http3::ClientTestPeer::attempts(*client);
    const auto upload   = [](std::size_t const size, unsigned const salt) {
        qb::http::Request request{qb::http::method::POST, qb::io::uri("/echo")};
        request.body() = pattern(size, salt);
        return request;
    };
    const auto round = [&](int const count) {
        static constexpr std::size_t sizes[] = {0, 16, 1000, 20000, 70000};
        right = wrong = failed = 0;
        why.clear();
        for (int i = 0; i < count; ++i) {
            const auto size = sizes[i % 5];
            const auto salt = static_cast<unsigned>(i) + 7u;
            client->push_request(upload(size, salt), [&, size, salt](qb::http::Response response) {
                if (response.status() != qb::http::status::OK) {
                    ++failed;
                    why = std::to_string(static_cast<int>(response.status().code())) + " " + response.body().as<std::string>();
                } else if (response.body().as<std::string>() == pattern(size, salt)) {
                    ++right;
                } else {
                    ++wrong;
                }
            });
        }
        static_cast<void>(pump([&] { return right + wrong + failed == count; }, 8s));
    };
    round(10);
    ASSERT_EQ(right, 10) << "the server with a table does not serve: the case proves nothing (" << why << ")";

    client->throws = CutShort::at::the_end_of_a_send;
    client->times  = 1;
    bool threw     = false;
    try {
        client->push_request(upload(16, 3), [&](qb::http::Response) { ++cut_answers; });
    } catch (std::runtime_error const &) {
        threw = true;
    }
    ASSERT_TRUE(threw) << "the hook did not cut the submission short: the case proves nothing";
    EXPECT_FALSE(client->is_connected()) << "the connection was kept, its engine behind what the transport took";

    round(30);
    EXPECT_EQ(right, 30) << failed << " failed (" << why << "), " << wrong << " echoed wrong";
    EXPECT_EQ(wrong, 0);
    EXPECT_EQ(failed, 0) << why;
    EXPECT_EQ(qb::http3::ClientTestPeer::attempts(*client), attempts + 1) << "they are served on a new connection, one";
    EXPECT_EQ(cut_answers, 0) << "the request whose push threw was answered later";
    client->disconnect();
    server.close();
}

// The reset of a stream the client abandons has a `try` of its own (Huly QB-1246): what it throws -- a hook of the
// transport at the end of its send, an allocation -- does not stop what follows it. A cancellation, and a timeout, fail
// their request, reset its stream, then submit what waited for that stream. A reset that threw left that pass unrun: the
// request that waited stayed queued until the next push, and the exception left cancel_request().
TEST_F(Http3LoopbackTest, AResetThatThrowsDoesNotLeaveWhatWaitedForItsStreamUnsent) {
    using http3_client_submit_test::CutShort;
    for (const std::string_view by : {"a cancellation", "a timeout"}) {
        SCOPED_TRACE(by);
        int                   first = 0, served = 0; // before the client: its callbacks count here
        std::function<void()> arm;                   // so is this, which the first request's callback calls: assigned once the client exists
        const auto            port   = next_port();
        auto                  server = qb::http3::make_server();
        server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
        server->router().get("/stall", [](auto) {});
        server->router().compile();
        ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
        auto client = std::make_shared<CutShort>(qb::io::uri(https_origin(port)));
        client->set_verify_peer(false);
        ASSERT_TRUE(client->connect(nullptr));
        ASSERT_TRUE(pump([&] { return client->is_connected(); }));
        client->set_max_concurrent_streams(1); // one stream: the second request waits in the queue
        client->set_request_timeout(by == "a timeout" ? qb::duration(250ms) : qb::duration::zero());
        arm = [&] {
            if (client.use_count() == 0)
                return;                                       // under the client's destructor (a case that failed): nothing left to arm
            client->throws = CutShort::at::the_end_of_a_send; // the next send is the reset of the stream that is freed
            client->times  = 1;
            client->skip   = 0;
        };
        const auto first_id = client->push_request_with_id(qb::http::Request{qb::io::uri("/stall")}, [&](qb::http::Response) {
            ++first;
            if (by == "a timeout") {
                arm(); // from the callback of the timeout: the reset follows it
            }
        });
        ASSERT_NE(first_id, 0u);
        client->set_request_timeout(qb::duration::zero()); // the request that waits has no deadline of its own
        client->push_request(qb::http::Request{qb::io::uri("/ok")},
                             [&](qb::http::Response response) { served += response.status() == qb::http::status::OK ? 1 : 0; });
        ASSERT_TRUE(pump([&] { return client->get_active_request_count() == 1; }));
        if (by == "a cancellation") {
            arm();
            EXPECT_NO_THROW(client->cancel_request(first_id)) << "what the reset threw left the cancellation";
        }
        // No push follows: the pass behind the reset is what sends the request that waited.
        EXPECT_TRUE(pump([&] { return first == 1 && served == 1; }, 3s)) << "the request that waited for the stream was left in the queue";
        EXPECT_EQ(client->thrown, 1) << "the hook did not throw at the reset: the case proves nothing";
        EXPECT_TRUE(client->is_connected());
        client->disconnect();
        server->close();
    }
}

// The same for the stream of a request the engine refuses where it is submitted, with no exception (Huly QB-1246): the
// request is answered first, 503, once, and what the reset of its stream then throws stops nothing -- no exception
// leaves the push, the connection stays. The reset shared a `try` with the refusal and came first: thrown at, the
// request was never answered.
TEST_F(Http3LoopbackTest, ARequestTheEngineRefusesIsAnsweredThoughTheResetOfItsStreamThrows) {
    using namespace http3_client_submit_test;
    int              refused = 0, served = 0; // before the client: its callbacks count here
    qb::http::status status = qb::http::status::OK;
    const auto       port   = next_port();
    auto             server = qb::http3::make_server();
    server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
    auto client = std::make_shared<CutShort>(qb::io::uri(https_origin(port)));
    client->set_verify_peer(false);
    client->set_request_timeout(qb::duration::zero());
    ASSERT_TRUE(client->connect(nullptr));
    ASSERT_TRUE(pump([&] { return client->is_connected(); }));
    client->throws = CutShort::at::the_end_of_a_send; // the one send of this push is the reset of the stream it opened
    client->times  = 1;
    EXPECT_NO_THROW(client->push_request(unsendable(), [&](qb::http::Response response) {
        ++refused;
        status = response.status();
    })) << "what the reset threw left the push";
    EXPECT_EQ(client->thrown, 1) << "the hook did not throw at the reset: the case proves nothing";
    EXPECT_EQ(refused, 1) << "the request the engine refused was not answered";
    EXPECT_EQ(status, qb::http::status::SERVICE_UNAVAILABLE);
    EXPECT_TRUE(client->is_connected()) << "no submission was cut short: the connection stays";
    client->push_request(qb::http::Request{qb::io::uri("/ok")},
                         [&](qb::http::Response response) { served += response.status() == qb::http::status::OK ? 1 : 0; });
    EXPECT_TRUE(pump([&] { return served == 1; }, 3s));
    EXPECT_EQ(refused, 1);
    client->disconnect();
    server->close();
}

// A push has one outcome, whatever throws under it (Huly QB-1246): the pass a push runs submits what waited before its
// own request, and the callback of one the engine refuses there may throw -- no submission is cut short, the connection
// stays. A is in flight on the one stream the client allows; B waits behind it, a request the engine refuses where it
// is submitted, and its callback throws; the limit is raised and R is pushed, a request, then a batch. The exception
// leaves push(R) with R still in the queue: the push takes it back. Left there, it was sent by the next pass and its
// callback called: thrown at AND answered.
TEST_F(Http3LoopbackTest, ACallbackThatThrowsUnderAnotherPushLeavesThatPushOneOutcome) {
    using namespace http3_client_submit_test;
    for (const std::string_view form : {"a request", "a batch"}) {
        SCOPED_TRACE(form);
        int        a = 0, b = 0, r = 0, x = 0; // before the client: its callbacks count here
        const auto port   = next_port();
        auto       server = qb::http3::make_server();
        server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
        server->router().get("/stall", [](auto) {});
        server->router().compile();
        ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
        auto client = qb::http3::make_client(https_origin(port));
        client->set_verify_peer(false);
        client->set_request_timeout(qb::duration::zero());
        ASSERT_TRUE(client->connect(nullptr));
        ASSERT_TRUE(pump([&] { return client->is_connected(); }));
        client->set_max_concurrent_streams(1);
        client->push_request(qb::http::Request{qb::io::uri("/stall")}, [&](qb::http::Response) { ++a; });
        ASSERT_TRUE(pump([&] { return client->get_active_request_count() == 1; }));
        client->push_request(unsendable(), [&](qb::http::Response response) {
            ++b;
            EXPECT_EQ(response.status(), qb::http::status::SERVICE_UNAVAILABLE);
            throw std::runtime_error("the callback of the request that waited throws");
        });
        ASSERT_EQ(b, 0) << "the request that waits was answered already: the case proves nothing";
        client->set_max_concurrent_streams(10);
        bool threw = false;
        try {
            if (form == "a request") {
                client->push_request(qb::http::Request{qb::io::uri("/ok")}, [&](qb::http::Response) { ++r; });
            } else {
                std::vector<qb::http::Request> two;
                two.emplace_back(qb::io::uri("/ok"));
                two.emplace_back(qb::io::uri("/ok"));
                client->push_requests(std::move(two), [&](std::vector<qb::http::Response>) { ++r; });
            }
        } catch (std::runtime_error const &) {
            threw = true;
        }
        ASSERT_TRUE(threw) << "nothing reached the caller of the push: the case proves nothing";
        EXPECT_EQ(b, 1);
        EXPECT_EQ(r, 0);
        EXPECT_TRUE(client->is_connected()) << "no submission was cut short: the connection stays";
        client->push_request(qb::http::Request{qb::io::uri("/ok")}, // the next pass
                             [&](qb::http::Response response) { x += response.status() == qb::http::status::OK ? 1 : 0; });
        EXPECT_TRUE(pump([&] { return x == 1; }, 3s)) << "the client was left unable to serve a request";
        run_loop_for(150ms);
        EXPECT_EQ(r, 0) << "the push threw, and its callback was called by the next pass: two outcomes";
        client->disconnect();
        server->close();
        EXPECT_EQ(a, 1);
        EXPECT_EQ(r, 0);
    }
}

// A close calls every callback it owes and runs to its end, whatever one of them throws; the first exception goes on
// once that is done (Huly QB-1246). Three requests are in flight, the program disconnects, the callback of the first
// throws. The two others hear, the exception is logged and the client connects again.
TEST_F(Http3LoopbackTest, ADisconnectWhoseFirstCallbackThrowsStillAnswersTheOthers) {
    int        heard = 0, served = 0; // before the client: its callbacks count here
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
    server->router().get("/stall", [](auto) {});
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
    auto client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    client->set_request_timeout(qb::duration::zero());
    ASSERT_TRUE(client->connect(nullptr));
    ASSERT_TRUE(pump([&] { return client->is_connected(); }));
    for (int i = 0; i < 3; ++i) {
        client->push_request(qb::http::Request{qb::io::uri("/stall")}, [&](qb::http::Response) {
            if (++heard == 1) {
                throw std::runtime_error("the first failure callback throws");
            }
        });
    }
    ASSERT_TRUE(pump([&] { return client->get_active_request_count() == 3; }));
    EXPECT_NO_THROW(client->disconnect());
    EXPECT_EQ(heard, 3) << "the requests behind the one whose callback threw were not answered";
    EXPECT_FALSE(client->is_connected());
    client->push_request(qb::http::Request{qb::io::uri("/ok")},
                         [&](qb::http::Response response) { served += response.status() == qb::http::status::OK ? 1 : 0; });
    EXPECT_TRUE(pump([&] { return served == 1; }, 3s)) << "the client was left unable to connect";
    EXPECT_EQ(heard, 3) << "a request was answered twice";
    client->disconnect();
    server->close();
}

// A request whose target cannot be sent is refused where it is pushed, 400, as a refusal the client gives by itself, and
// costs nothing else (Huly QB-1246): the connection stays, what it carries goes on, the next request is served on it.
// The check is the HTTP/1.1 serializer's, shared by the three clients. On HTTP/3 the engine wrote such a query into
// `:path` as it was -- a field no client may send: a qb server closed the connection for it, "QUIC connection close
// received", and the request in flight failed with the one at fault --; a URI that failed to parse was sent, to another
// resource.
TEST_F(Http3LoopbackTest, ARequestWhoseTargetCannotBeSentIsRefusedWhereItIsPushedAndNoOtherWithIt) {
    using namespace http3_client_submit_test;
    for (const auto &row : k_unsendable_targets) {
        SCOPED_TRACE(row.what);
        int              held = 0, refused = 0, served = 0; // before the client: its callbacks count here
        qb::http::status status = qb::http::status::OK;
        std::string      body;
        const auto       port   = next_port();
        auto             server = qb::http3::make_server();
        server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
        server->router().get("/stall", [](auto) {});
        server->router().compile();
        ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
        auto client = qb::http3::make_client(https_origin(port));
        client->set_verify_peer(false);
        client->set_request_timeout(qb::duration::zero());
        ASSERT_TRUE(client->connect(nullptr));
        ASSERT_TRUE(pump([&] { return client->is_connected(); }));
        const auto attempts = qb::http3::ClientTestPeer::attempts(*client);
        client->push_request(qb::http::Request{qb::io::uri("/stall")}, [&](qb::http::Response) { ++held; });
        ASSERT_TRUE(pump([&] { return client->get_active_request_count() == 1; }));
        EXPECT_TRUE(client->push_request(qb::http::Request{qb::io::uri(row.target)}, [&](qb::http::Response response) {
            ++refused;
            status = response.status();
            body   = response.body().as<std::string>();
        }));
        EXPECT_EQ(refused, 1) << "the request was not refused where it was pushed";
        EXPECT_EQ(status, qb::http::status::BAD_REQUEST) << body;
        EXPECT_NE(body.find("cannot be sent"), std::string::npos) << body;
        EXPECT_TRUE(client->is_connected()) << "a request refused for its own target ended the connection";
        EXPECT_EQ(held, 0) << "and the request in flight with it";
        client->push_request(qb::http::Request{qb::io::uri("/ok")},
                             [&](qb::http::Response response) { served += response.status() == qb::http::status::OK ? 1 : 0; });
        EXPECT_TRUE(pump([&] { return served == 1; }, 3s));
        EXPECT_EQ(held, 0);
        EXPECT_EQ(refused, 1);
        EXPECT_EQ(qb::http3::ClientTestPeer::attempts(*client), attempts) << "the refusal cost the connection";
        client->disconnect();
        server->close();
    }
}

// A request's timer that fires before the request timeout has passed is armed again, in place, for the time left, and
// the request times out at its timeout (Huly QB-1246). Dropped, the one-shot fire is lost: the request stays queued, or
// in flight, for ever. The loop can wake a timer a little early by itself -- its timers run on a clock of their own --;
// here the timer fires early for sure: the request has 600 ms, and its timer is set by hand to fire after 150.
TEST_F(Http3LoopbackTest, ARequestTimerThatFiresBeforeTheRequestTimeoutIsArmedAgainForTheTimeLeft) {
    for (const std::string_view where : {"in the queue", "in flight"}) {
        SCOPED_TRACE(where);
        int                       answered = 0; // before the client: its callbacks count here
        qb::http::status          status   = qb::http::status::OK;
        std::chrono::milliseconds took{0};
        const auto                port   = next_port();
        auto                      server = qb::http3::make_server();
        server->router().get("/stall", [](auto) {});
        server->router().compile();
        auto client = qb::http3::make_client(https_origin(port));
        client->set_verify_peer(false);
        client->set_connect_timeout(20s);
        if (where == "in flight") {
            ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
            ASSERT_TRUE(client->connect(nullptr));
            ASSERT_TRUE(pump([&] { return client->is_connected(); }));
        } // else nobody answers at that port: the request waits behind a connection
        client->set_request_timeout(600ms);
        const auto pushed = std::chrono::steady_clock::now();
        client->push_request(qb::http::Request{qb::io::uri("/stall")},
                             [&, pushed](qb::http::Response response) { // `pushed` by value: taken after the client
                                 ++answered;
                                 status = response.status();
                                 took   = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - pushed);
                             });
        ASSERT_EQ(client->get_active_request_count(), where == "in flight" ? 1u : 0u);
        ASSERT_TRUE(qb::http3::ClientTestPeer::time_in(*client, 150ms));
        EXPECT_TRUE(pump([&] { return answered != 0; }, 3s)) << "the timer that fired early was not armed again";
        EXPECT_EQ(answered, 1);
        EXPECT_EQ(status, qb::http::status::REQUEST_TIMEOUT);
        EXPECT_GE(took, 550ms) << "the request was timed out before its timeout";
        client->disconnect();
        server->close();
    }
}

// While the destructor hears what the client still owes, an answer the loop brings takes its place behind it, as in
// ordinary operation (Huly QB-1246). Two refusals are owed when the last reference goes; the callback of the first runs
// the loop, and the response of a request in flight comes in that loop. The order the client came to owe them is the
// first refusal (1; -1 marks the end of its callback), the second (2), then the response (9). The response was given at
// once, under the first callback and ahead of the second refusal: 1 9 -1 2.
TEST_F(Http3LoopbackTest, AResponseThatComesWhileTheDestructorHearsWhatIsOwedTakesItsPlaceBehindIt) {
    using http3_client_lifetime_test::Told;
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    int                   destroyed = 0; // before the client: its callbacks write here
    std::vector<int>      order;
    std::shared_ptr<Told> client(new Told(https_origin(port), destroyed));
    auto *const           raw       = client.get();
    const auto            elsewhere = [] {
        return qb::http::Request{qb::io::uri("https://other.invalid/")};
    }; // refused at once: another origin
    raw->set_verify_peer(false);
    ASSERT_TRUE(raw->connect(nullptr));
    ASSERT_TRUE(pump([&] { return raw->is_connected(); }));
    raw->push_request(qb::http::Request{qb::io::uri("/ok")}, [&](qb::http::Response response) { // in flight
        order.push_back(9);
        EXPECT_EQ(response.status(), qb::http::status::OK) << "the case proves nothing: no response came";
    });
    raw->push_request(elsewhere(), [&, raw](qb::http::Response) {     // inside the program's push
        raw->push_request(elsewhere(), [&, raw](qb::http::Response) { // owed first
            order.push_back(1);
            EXPECT_TRUE(pump([raw] { return raw->get_active_request_count() == 0; }, 5s)) // the response comes in this loop
                << "the case proves nothing: no response came while the destructor heard this answer";
            order.push_back(-1);
        });
        raw->push_request(elsewhere(), [&](qb::http::Response) { order.push_back(2); }); // owed second
    });
    client.reset(); // the last reference: the destructor hears what is owed
    EXPECT_EQ(destroyed, 1);
    EXPECT_EQ(order, (std::vector<int>{1, -1, 2, 9})) << "an answer the loop brought was given ahead of one still owed";
    run_loop_for(50ms);
    server->close();
}

// And so does an answer the client gives by itself there: the destructor has one rule, the order the client came to owe
// its answers (Huly QB-1246). Two refusals are owed when the last reference goes; the callback of the first calls
// disconnect(), which ends a request in flight. That failure (9) takes its place behind the second refusal (2), as it
// would in ordinary operation. It was given inside the disconnect(), ahead of it: 1 9 -1 2.
TEST_F(Http3LoopbackTest, ADisconnectFromACallbackTheDestructorHearsGivesItsFailuresBehindWhatIsOwed) {
    using http3_client_lifetime_test::Told;
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));

    int                   destroyed = 0; // before the client: its callbacks write here
    std::vector<int>      order;
    std::shared_ptr<Told> client(new Told(https_origin(port), destroyed));
    auto *const           raw       = client.get();
    const auto            elsewhere = [] {
        return qb::http::Request{qb::io::uri("https://other.invalid/")};
    }; // refused at once: another origin
    raw->set_verify_peer(false);
    ASSERT_TRUE(raw->connect(nullptr));
    ASSERT_TRUE(pump([&] { return raw->is_connected(); }));
    raw->push_request(qb::http::Request{qb::io::uri("/ok")}, [&](qb::http::Response) { order.push_back(9); }); // in flight
    raw->push_request(elsewhere(), [&, raw](qb::http::Response) {                                              // inside the program's push
        raw->push_request(elsewhere(), [&, raw](qb::http::Response) {                                          // owed first
            order.push_back(1);
            raw->disconnect(); // ends the request in flight
            order.push_back(-1);
        });
        raw->push_request(elsewhere(), [&](qb::http::Response) { order.push_back(2); }); // owed second
    });
    client.reset(); // the last reference: the destructor hears what is owed
    EXPECT_EQ(destroyed, 1);
    EXPECT_EQ(order, (std::vector<int>{1, -1, 2, 9})) << "an answer the client gave by itself was given ahead of one still owed";
    run_loop_for(50ms);
    server->close();
}

// An empty batch pushed from a callback the destructor runs follows the destructor's rule, as a request does (Huly
// QB-1246): it is answered inside the push, and one pushed from inside that answer is refused by the return value alone,
// its callback unheard. An empty batch pushed back from its own callback had no end there: a hundred calls, a hundred
// deep, where the case stops it.
TEST_F(Http3LoopbackTest, AnEmptyBatchPushedBackFromTheDestructorsCallbacksEndsAtItsSecondPush) {
    int                   calls = 0, depth = 0, deepest = 0;
    std::vector<bool>     accepted;
    qb::http3::Client    *raw = nullptr;
    std::function<void()> push_empty;
    push_empty = [&] {
        const auto index = accepted.size(); // a push returns after the ones its callback makes
        accepted.push_back(false);
        const bool taken = raw->push_requests({}, [&](std::vector<qb::http::Response>) {
            deepest = std::max(deepest, ++depth);
            if (++calls < 100) {
                push_empty();
            }
            --depth;
        });
        accepted[index]  = taken;
    };
    {
        auto client = qb::http3::make_client(https_origin(next_port())); // nobody answers there
        client->set_verify_peer(false);
        raw = client.get();
        client->push_request(qb::http::Request{qb::io::uri("/")}, [&](qb::http::Response) { push_empty(); }); // fails with the client
        ASSERT_TRUE(client->is_connecting());
    } // destroyed with that request waiting
    EXPECT_EQ(calls, 1);
    EXPECT_EQ(deepest, 1);
    EXPECT_EQ(accepted, (std::vector<bool>{true, false}));
}

// A run_sync() of a coroutine push made from a callback the client's turn hears completes. The refusal it awaits is
// kept for the client's next turn -- a callback of the client is on the stack --, and the loop run_sync() runs brings
// that turn from the loop's deferred queue, whose drain is still running the first turn. qb-io runs deferred callbacks
// under a nested turn (Huly QB-1246, in qb): where that drain does not nest, this wait never ends -- the one queue of
// owed answers needs that drain, and must not be used without it.
TEST_F(Http3LoopbackTest, ARunSyncOfACoroutinePushFromACallbackTheClientsTurnHearsCompletes) {
    bool             done      = false; // before the client: its callbacks write here
    qb::http::status status    = qb::http::status::OK;
    const auto       elsewhere = [] {
        return qb::http::Request{qb::io::uri("https://other.invalid/")};
    }; // refused at once: another origin; before the client too, its callbacks call it
    auto client = qb::http3::make_client(https_origin(next_port())); // never connected
    client->push_request(elsewhere(), [&](qb::http::Response) {      // answered inside the program's push
        client->push_request(elsewhere(), [&](qb::http::Response) {  // kept: heard by the client's turn
            qb::http::test::watchdog bound("run_sync() of a coroutine push from a callback the client's turn hears", 5s);
            status = qb::io::async::run_sync(client->push_request(elsewhere())).status();
            done   = true;
        });
    });
    EXPECT_FALSE(done) << "a refusal of a push made from a callback was heard inside the push";
    ASSERT_TRUE(pump([&] { return done; }));
    EXPECT_EQ(status, qb::http::status::BAD_REQUEST);
}

// ---- A push that reads nothing of the client after its pass; a server's GOAWAY whose callback throws; the length of a
// target (Huly QB-1246) ----

namespace http3_client_submit_test {

/// A CutShort client that tells when it is destroyed.
struct ToldCutShort : CutShort {
    int &destroyed;
    ToldCutShort(std::string const &origin, int &count)
        : CutShort(origin)
        , destroyed(count) {}
    ~ToldCutShort() {
        ++destroyed;
    }
};

} // namespace http3_client_submit_test

// The pass takes back what its push queued, under its own hold on the client: nothing reads the client once the pass
// has thrown (Huly QB-1246). As ACallbackThatThrowsUnderAnotherPushLeavesThatPushOneOutcome, the client owned apart
// from its control block: the callback of the request that waited drops the last reference, then throws. The push
// took its request back after the pass -- in a client the end of that pass had just destroyed: a heap-use-after-free.
TEST_F(Http3LoopbackTest, ACallbackUnderAPushThatDropsTheLastReferenceAndThrowsLeavesNoClientToRead) {
    using namespace http3_client_submit_test;
    for (const std::string_view form : {"a request", "a batch"}) {
        SCOPED_TRACE(form);
        int        destroyed = 0, destroyed_as_the_push_left = -1, a = 0, b = 0, r = 0; // before the client
        const auto port   = next_port();
        auto       server = qb::http3::make_server();
        server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
        server->router().get("/stall", [](auto) {});
        server->router().compile();
        ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
        std::shared_ptr<http3_client_lifetime_test::Told> client(new http3_client_lifetime_test::Told(https_origin(port), destroyed));
        auto *const                                       raw = client.get();
        raw->set_verify_peer(false);
        raw->set_auto_reconnect(false);
        raw->set_request_timeout(qb::duration::zero());
        ASSERT_TRUE(raw->connect(nullptr));
        ASSERT_TRUE(pump([&] { return raw->is_connected(); }));
        raw->set_max_concurrent_streams(1);
        raw->push_request(qb::http::Request{qb::io::uri("/stall")}, [&](qb::http::Response) { ++a; });
        ASSERT_TRUE(pump([&] { return raw->get_active_request_count() == 1; }));
        raw->push_request(unsendable(), [&](qb::http::Response) {
            ++b;
            if (destroyed == 0) // the last reference -- not under the client's destructor (a case that failed)
                client.reset();
            throw std::runtime_error("the callback of the request that waited drops the client and throws");
        });
        ASSERT_EQ(b, 0) << "the request that waits was answered already: the case proves nothing";
        raw->set_max_concurrent_streams(10);
        bool threw = false;
        try {
            if (form == "a request") {
                raw->push_request(qb::http::Request{qb::io::uri("/ok")}, [&](qb::http::Response) { ++r; });
            } else {
                std::vector<qb::http::Request> two;
                two.emplace_back(qb::io::uri("/ok"));
                two.emplace_back(qb::io::uri("/ok"));
                raw->push_requests(std::move(two), [&](std::vector<qb::http::Response>) { ++r; });
            }
        } catch (std::runtime_error const &) {
            threw = true;
        }
        destroyed_as_the_push_left = destroyed;
        ASSERT_TRUE(threw) << "nothing reached the caller of the push: the case proves nothing";
        EXPECT_EQ(b, 1);
        EXPECT_EQ(destroyed_as_the_push_left, 1) << "the client outlived the push under which its last reference was dropped";
        run_loop_for(150ms);
        EXPECT_EQ(r, 0) << "the push threw, and what it pushed was answered: two outcomes";
        EXPECT_EQ(a, 1) << "the request in flight hears once, from the destructor";
        EXPECT_EQ(destroyed, 1);
        server->close();
    }
}

// The same where no callback throws (Huly QB-1246): a submission cut short ends the connection, under the pass, and the
// failure callback of a request that connection carried drops the last reference. The push took its request back after
// the pass, in the client that close had just destroyed -- a heap-use-after-free; the connection was kept before a cut
// ended it, so no callback ran there.
TEST_F(Http3LoopbackTest, ACutSubmissionWhoseCloseDropsTheLastReferenceLeavesNoClientToRead) {
    using namespace http3_client_submit_test;
    int        destroyed = 0, destroyed_as_the_push_left = -1, held = 0, cut = 0; // before the client
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
    server->router().get("/stall", [](auto) {});
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
    std::shared_ptr<ToldCutShort> client(new ToldCutShort(https_origin(port), destroyed));
    auto *const                   raw = client.get();
    raw->set_verify_peer(false);
    raw->set_auto_reconnect(false);
    raw->set_request_timeout(qb::duration::zero());
    ASSERT_TRUE(raw->connect(nullptr));
    ASSERT_TRUE(pump([&] { return raw->is_connected(); }));
    for (int i = 0; i < 3; ++i) {
        raw->push_request(qb::http::Request{qb::io::uri("/stall")}, [&](qb::http::Response response) {
            EXPECT_EQ(response.status(), qb::http::status::SERVICE_UNAVAILABLE);
            if (++held == 1 && destroyed == 0) // not under the client's destructor (a case that failed)
                client.reset();                // the last reference, inside the close the cut makes
        });
    }
    ASSERT_TRUE(pump([&] { return raw->get_active_request_count() == 3; }));
    raw->throws = CutShort::at::the_end_of_a_send;
    raw->times  = 1;
    bool threw  = false;
    try {
        raw->push_request(qb::http::Request{qb::io::uri("/ok")}, [&](qb::http::Response) { ++cut; });
    } catch (std::runtime_error const &) {
        threw = true;
    }
    destroyed_as_the_push_left = destroyed;
    ASSERT_TRUE(threw) << "the hook did not cut the submission short: the case proves nothing";
    EXPECT_EQ(held, 3) << "a request the connection carried did not hear its failure inside the close";
    EXPECT_EQ(destroyed_as_the_push_left, 1) << "the client outlived the push under which its last reference was dropped";
    run_loop_for(150ms);
    EXPECT_EQ(cut, 0) << "the request whose push threw was answered";
    EXPECT_EQ(held, 3) << "a request was answered twice";
    EXPECT_EQ(destroyed, 1);
    server->close();
}

// The end of a lost connection runs to its own end whatever a failure callback throws (Huly QB-1246). Automatic
// reconnection on; three requests in flight; the server goes, and another listens on its port. The first failure
// callback called throws, the second pushes a request back: it is served on a new connection. (On HTTP/3 a push connects
// by itself, so the request was served before too; the handler now decides on the reconnection whatever was thrown.)
TEST_F(Http3LoopbackTest, ALostConnectionWhoseFirstFailureCallbackThrowsStillServesWhatWasPushedBack) {
    int              failures = 0, again = 0; // before the client
    qb::http::status again_status = qb::http::status::SERVICE_UNAVAILABLE;
    const auto       port         = next_port();
    const auto       serve        = [&] {
        auto server = qb::http3::make_server();
        server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
        server->router().get("/stall", [](auto) {});
        server->router().compile();
        return server;
    };
    auto server = serve();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
    auto client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    client->set_auto_reconnect(true);
    client->set_connect_timeout(3s);
    client->set_request_timeout(qb::duration::zero());
    ASSERT_TRUE(client->connect(nullptr));
    ASSERT_TRUE(pump([&] { return client->is_connected(); }));
    for (int i = 0; i < 3; ++i) {
        client->push_request(qb::http::Request{qb::io::uri("/stall")}, [&](qb::http::Response) {
            const int nth = ++failures;
            if (nth == 2) {
                client->push_request(qb::http::Request{qb::io::uri("/ok")}, [&](qb::http::Response response) {
                    ++again;
                    again_status = response.status();
                });
            }
            if (nth == 1)
                throw std::runtime_error("the first failure callback throws");
        });
    }
    ASSERT_TRUE(pump([&] { return client->get_active_request_count() == 3; }));
    server->close(); // the connection is lost
    auto back = serve();
    ASSERT_TRUE(back->listen(qb::io::uri(https_origin(port)), cert_path(), key_path())) << "no server on the port the first left";
    for (loop_budget time(30s); again == 0 && time.left();) {
        try {
            qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT);
        } catch (std::runtime_error const &) { // what leaves the loop's own failure is not this case's
        }
    }
    EXPECT_EQ(failures, 3) << "a request behind the callback that threw was not answered";
    EXPECT_EQ(again, 1) << "the request a failure callback pushed back was never served";
    EXPECT_EQ(again_status, qb::http::status::OK);
    client->disconnect();
    back->close();
}

// A server's GOAWAY refuses every request that waited, whatever a callback throws (Huly QB-1246). One request is in
// flight on the one stream the client allows; two wait behind it, and the callback of the first of them throws. The
// exception left the loop over them: the other stayed queued on a connection that takes nothing more, and was failed
// with that connection, under another text.
TEST_F(Http3LoopbackTest, AServersGoawayWhoseFirstCallbackThrowsStillRefusesTheOtherRequestsThatWaited) {
    int                                                                        first = 0, second = 0; // before the client
    std::string                                                                said;
    const auto                                                                 port   = next_port();
    auto                                                                       server = qb::http3::make_server();
    std::vector<std::shared_ptr<qb::http::Context<qb::http3::DefaultSession>>> kept;
    server->router().get("/hold", [&](auto ctx) { kept.push_back(ctx); });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
    auto client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    client->set_auto_reconnect(false);
    client->set_request_timeout(qb::duration::zero());
    ASSERT_TRUE(client->connect(nullptr));
    ASSERT_TRUE(pump([&] { return client->is_connected(); }));
    client->set_max_concurrent_streams(1);
    client->push_request(qb::http::Request{qb::io::uri("/hold")}, [](qb::http::Response) {});
    client->push_request(qb::http::Request{qb::io::uri("/hold")}, [&](qb::http::Response) {
        ++first;
        throw std::runtime_error("the first callback of a request the GOAWAY refuses throws");
    });
    client->push_request(qb::http::Request{qb::io::uri("/hold")}, [&](qb::http::Response response) {
        ++second;
        said = response.body().as<std::string>();
    });
    ASSERT_TRUE(pump([&] { return kept.size() == 1; }));
    server->graceful_shutdown();
    for (loop_budget time(30s); second == 0 && time.left();) {
        try {
            qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT);
        } catch (std::runtime_error const &) { // what leaves the loop's own failure is not this case's
        }
    }
    EXPECT_EQ(first, 1);
    EXPECT_EQ(second, 1) << "the request behind the callback that threw was never answered";
    EXPECT_EQ(said, "HTTP/3 server is shutting down") << "it was failed with its connection, not refused by the GOAWAY";
    kept.clear();
    client->disconnect();
    server->close();
}

// One timeout covers a connect() from the moment it is asked: its wait for a close that is under way, then its attempt
// (Huly QB-1246), on HTTP/3 as on HTTP/2. The program disconnects with a request in flight; its failure callback asks
// connect() -- held back until that close has run --, lets the server go, and returns 700 ms later. The attempt starts
// then, against nobody, and hears `false` one second after the ask. It was stamped where it started, and had the whole
// timeout once more: `false` came 1.7 s after the ask, a second after the wait. The loop is given 750 ms of its own time.
TEST_F(Http3LoopbackTest, AConnectHeldBackHasOneTimeoutForItsWaitAndItsAttempt) {
    int                                   failures = 0, connect_answers = 0; // before the client
    bool                                  ok_again = true;
    std::chrono::steady_clock::time_point asked{}, answered{};
    const auto                            port   = next_port();
    auto                                  server = qb::http3::make_server();
    server->router().get("/stall", [](auto) {});
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
    auto client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    client->set_auto_reconnect(false);
    client->set_request_timeout(qb::duration::zero());
    ASSERT_TRUE(client->connect(nullptr));
    ASSERT_TRUE(pump([&] { return client->is_connected(); }));
    client->push_request(qb::http::Request{qb::io::uri("/stall")}, [&](qb::http::Response) {
        if (++failures != 1)
            return;
        client->set_connect_timeout(1s);
        asked = std::chrono::steady_clock::now();
        EXPECT_TRUE(client->connect([&](bool ok, const std::string &) {
            ++connect_answers;
            ok_again = ok;
            answered = std::chrono::steady_clock::now();
        }));
        client->set_connect_timeout(30s);                            // for the next one: this one has its deadline (Huly QB-1373)
        server->close();                                             // nobody answers the attempt
        std::this_thread::sleep_for(std::chrono::milliseconds(700)); // the wait: the close runs once this callback returns
    });
    ASSERT_TRUE(pump([&] { return client->get_active_request_count() == 1; }));
    client->disconnect();
    ASSERT_EQ(failures, 1);
    ASSERT_EQ(connect_answers, 0) << "the connect() was answered while it waited: the case proves nothing";
    EXPECT_TRUE(pump([&] { return connect_answers != 0; }, 750ms)) << "the attempt was given the whole timeout again once the wait was over";
    ASSERT_EQ(connect_answers, 1);
    EXPECT_FALSE(ok_again);
    const auto took = std::chrono::duration_cast<std::chrono::milliseconds>(answered - asked);
    EXPECT_GE(took, 900ms) << "answered before its timeout";
    client->disconnect();
}

// A target longer than the serializer allows is refused where it is pushed, and one at the limit is sent (Huly QB-1246):
// the shared check measures what serialize_request() measures, the path and the query together against MAX_URL_LENGTH.
// The engine refused it where it was submitted, 503, once a stream was open for it.
TEST_F(Http3LoopbackTest, ATargetPastTheUrlLimitIsRefusedWhereItIsPushedAndOneAtTheLimitIsSent) {
    int              refused = 0, sent = 0, stalled = 0; // before the client
    qb::http::status refused_status = qb::http::status::OK, sent_status = qb::http::status::OK;
    std::string      refused_body, sent_body;
    const auto       port   = next_port();
    auto             server = qb::http3::make_server();
    server->router().get("/stall", [](auto) {});
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
    int              with_a_query = 0;
    std::string      query_body;
    qb::http::status query_status = qb::http::status::OK;
    auto             client       = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    client->set_auto_reconnect(false);
    client->set_request_timeout(qb::duration::zero());
    ASSERT_TRUE(client->connect(nullptr));
    ASSERT_TRUE(pump([&] { return client->is_connected(); }));
    client->push_request(qb::http::Request{qb::io::uri("/stall")}, [&](qb::http::Response) { ++stalled; });
    ASSERT_TRUE(pump([&] { return client->get_active_request_count() == 1; }));
    const auto of = [](std::size_t const length) { // a path of that many octets, and no query
        return qb::http::Request{qb::io::uri("/" + std::string(length - 1, 'a'))};
    };
    client->push_request(of(qb::http::protocol_limits::MAX_URL_LENGTH + 1), [&](qb::http::Response response) {
        ++refused;
        refused_status = response.status();
        refused_body   = response.body().as<std::string>();
    });
    EXPECT_EQ(refused, 1) << "the request was not refused where it was pushed";
    EXPECT_EQ(refused_status, qb::http::status::BAD_REQUEST) << refused_body;
    EXPECT_NE(refused_body.find("cannot be sent"), std::string::npos) << refused_body;
    EXPECT_NE(refused_body.find("MAX_URL_LENGTH"), std::string::npos) << refused_body;
    EXPECT_TRUE(client->is_connected()) << "a request refused for its own target ended the connection";
    client->push_request(of(qb::http::protocol_limits::MAX_URL_LENGTH), [&](qb::http::Response response) {
        ++sent;
        sent_status = response.status();
        sent_body   = response.body().as<std::string>();
    });
    EXPECT_EQ(sent, 0) << "a target at the limit was refused where it was pushed: " << sent_body;
    EXPECT_TRUE(pump([&] { return sent != 0; }, 5s));
    // Sent: the answer is the server's, not one of the client's own.
    EXPECT_EQ(sent_body.find("cannot be sent"), std::string::npos) << sent_body;
    EXPECT_NE(sent_status, qb::http::status::SERVICE_UNAVAILABLE) << "the client did not send it: " << sent_body;
    EXPECT_TRUE(client->is_connected());
    // One limit for the three clients, on one quantity: a path and a query of MAX_URL_LENGTH together -- the `?` between
    // them is not counted -- are sent as well. The engine counted the `?`, and refused it where it was submitted, 503.
    client->push_request(qb::http::Request{qb::io::uri("/q?" + std::string(qb::http::protocol_limits::MAX_URL_LENGTH - 2, 'a'))},
                         [&](qb::http::Response response) {
                             ++with_a_query;
                             query_status = response.status();
                             query_body   = response.body().as<std::string>();
                         });
    EXPECT_EQ(with_a_query, 0) << "a path and a query at the limit were refused where they were pushed: " << query_body;
    EXPECT_TRUE(pump([&] { return with_a_query != 0; }, 5s));
    EXPECT_EQ(query_body.find("cannot be sent"), std::string::npos) << query_body;
    EXPECT_NE(query_status, qb::http::status::SERVICE_UNAVAILABLE) << "the client did not send it: " << query_body;
    EXPECT_TRUE(client->is_connected());
    EXPECT_EQ(stalled, 0);
    client->disconnect();
    server->close();
}

// ---- What a callback the loop brought throws is contained by the client, where it is called (Huly QB-1246) ----

// Under a response. One stream allowed; A is in flight, B waits for A's stream, and A's callback throws -- a request's,
// then a batch's. B is submitted once A is answered and served on the same connection. The exception went on into the
// engine's callback, which reports a failure: the connection ended, and B heard "HTTP/3 protocol read error (258)".
TEST_F(Http3LoopbackTest, AResponseCallbackThatThrowsIsContainedAndTheRequestBehindItIsServed) {
    for (const std::string_view form : {"a request", "a batch"}) {
        SCOPED_TRACE(form);
        int              a = 0, b = 0; // before the client: its callbacks count here
        qb::http::status b_status = qb::http::status::SERVICE_UNAVAILABLE;
        std::string      b_body;
        const auto       port   = next_port();
        auto             server = qb::http3::make_server();
        server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
        server->router().compile();
        ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
        auto client = qb::http3::make_client(https_origin(port));
        client->set_verify_peer(false);
        client->set_auto_reconnect(false);
        client->set_request_timeout(qb::duration::zero());
        ASSERT_TRUE(client->connect(nullptr));
        ASSERT_TRUE(pump([&] { return client->is_connected(); }));
        const auto attempts = qb::http3::ClientTestPeer::attempts(*client);
        client->set_max_concurrent_streams(1);
        if (form == "a request") {
            client->push_request(qb::http::Request{qb::io::uri("/ok")}, [&](qb::http::Response) {
                ++a;
                throw std::runtime_error("the response callback throws");
            });
        } else {
            std::vector<qb::http::Request> one;
            one.emplace_back(qb::io::uri("/ok"));
            client->push_requests(std::move(one), [&](std::vector<qb::http::Response>) {
                ++a;
                throw std::runtime_error("the batch's callback throws");
            });
        }
        client->push_request(qb::http::Request{qb::io::uri("/ok")}, [&](qb::http::Response response) {
            ++b;
            b_status = response.status();
            b_body   = response.body().as<std::string>();
        });
        for (loop_budget time(30s); b == 0 && time.left();)
            qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT);
        EXPECT_EQ(a, 1);
        EXPECT_EQ(b, 1) << "the request that waited for that stream was not answered";
        EXPECT_EQ(b_status, qb::http::status::OK) << "it was failed with the connection: " << b_body;
        EXPECT_TRUE(client->is_connected()) << "the connection did not outlive the throw";
        EXPECT_EQ(qb::http3::ClientTestPeer::attempts(*client), attempts) << "it was served on another connection";
        client->disconnect();
        server->close();
    }
}

// Under a pass the loop runs. A is in flight on the one stream allowed; B waits behind it, a request the engine refuses
// where it is submitted, and its callback throws; C waits behind B. A's response frees the stream: the loop's pass
// submits B, which is refused -- the client's own answer, with no call of the program to hear what its callback throws
// --, then C, which is served on the same connection. The exception left the pass into the engine's callback: the
// connection ended, and C failed with it.
TEST_F(Http3LoopbackTest, ARefusalWhoseCallbackThrowsUnderAPassTheLoopRunsIsContainedAndThePassGoesOn) {
    using namespace http3_client_submit_test;
    int              a = 0, b = 0, c = 0; // before the client: its callbacks count here
    qb::http::status c_status = qb::http::status::SERVICE_UNAVAILABLE;
    std::string      c_body;
    const auto       port   = next_port();
    auto             server = qb::http3::make_server();
    server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
    auto client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    client->set_auto_reconnect(false);
    client->set_request_timeout(qb::duration::zero());
    ASSERT_TRUE(client->connect(nullptr));
    ASSERT_TRUE(pump([&] { return client->is_connected(); }));
    const auto attempts = qb::http3::ClientTestPeer::attempts(*client);
    client->set_max_concurrent_streams(1);
    client->push_request(qb::http::Request{qb::io::uri("/ok")}, [&](qb::http::Response) { ++a; });
    client->push_request(unsendable(), [&](qb::http::Response response) {
        ++b;
        EXPECT_EQ(response.status(), qb::http::status::SERVICE_UNAVAILABLE);
        throw std::runtime_error("the callback of the request the engine refuses throws");
    });
    client->push_request(qb::http::Request{qb::io::uri("/ok")}, [&](qb::http::Response response) {
        ++c;
        c_status = response.status();
        c_body   = response.body().as<std::string>();
    });
    ASSERT_EQ(b, 0) << "the request that waits was answered already: the case proves nothing";
    for (loop_budget time(30s); c == 0 && time.left();)
        qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT);
    EXPECT_EQ(a, 1);
    EXPECT_EQ(b, 1);
    EXPECT_EQ(c, 1) << "the request behind the refusal was not answered";
    EXPECT_EQ(c_status, qb::http::status::OK) << "it was failed with the connection: " << c_body;
    EXPECT_TRUE(client->is_connected()) << "the connection did not outlive the throw";
    EXPECT_EQ(qb::http3::ClientTestPeer::attempts(*client), attempts) << "it was served on another connection";
    client->disconnect();
    server->close();
}

// Under the endpoint's dispatch, a connection that comes up. The callback of the connect() throws: the request that
// waited for the connection is submitted and served. (The client went on to the pass before it threw on, and qb-io took
// the exception there: this case held before. It is the client that takes it now, and says so.)
TEST_F(Http3LoopbackTest, AConnectCallbackThatThrowsOnSuccessIsContainedAndWhatWaitedIsServed) {
    int              told = 0, waiting = 0; // before the client: its callbacks count here
    qb::http::status status = qb::http::status::SERVICE_UNAVAILABLE;
    const auto       port   = next_port();
    auto             server = qb::http3::make_server();
    server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
    auto client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    client->set_auto_reconnect(false);
    ASSERT_TRUE(client->connect([&](bool ok, const std::string &) {
        ++told;
        EXPECT_TRUE(ok);
        throw std::runtime_error("the callback of a connect() that succeeded throws");
    }));
    client->push_request(qb::http::Request{qb::io::uri("/ok")}, [&](qb::http::Response response) {
        ++waiting;
        status = response.status();
    });
    for (loop_budget time(30s); waiting == 0 && time.left();)
        qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT);
    EXPECT_EQ(told, 1);
    EXPECT_EQ(waiting, 1);
    EXPECT_EQ(status, qb::http::status::OK);
    EXPECT_TRUE(client->is_connected());
    client->disconnect();
    server->close();
}

// ---- A callback that throws under a call of the program costs no other request its turn (Huly QB-1246) ----

// Under a push, the pass goes on. A is in flight on the one stream the client allows. Behind it wait B, a request the
// engine refuses where it is submitted and whose callback throws; C, which the server routes and never answers; B2, as
// B; D, valid. The limit is raised and R is pushed: the exception of B's callback reaches push(R) -- the first, not
// B2's --, R is taken back before the pass can submit it, and C and D are submitted by that same pass: no other push
// runs one, and no response comes that would (A and C are never answered). The exception left the pass at B: C and D
// waited for the next push.
TEST_F(Http3LoopbackTest, ACallbackThatThrowsUnderAPushCostsNoRequestBehindItItsTurn) {
    using namespace http3_client_submit_test;
    int        a = 0, b = 0, c = 0, b2 = 0, d = 0, r = 0, stalled = 0; // before the client: its callbacks count here
    const auto port   = next_port();
    auto       server = qb::http3::make_server();
    server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
    server->router().get("/stall", [&](auto) { ++stalled; });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
    auto client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    client->set_auto_reconnect(false);
    client->set_request_timeout(qb::duration::zero());
    ASSERT_TRUE(client->connect(nullptr));
    ASSERT_TRUE(pump([&] { return client->is_connected(); }));
    client->set_max_concurrent_streams(1);
    client->push_request(qb::http::Request{qb::io::uri("/stall")}, [&](qb::http::Response) { ++a; });
    ASSERT_TRUE(pump([&] { return stalled == 1; }));
    client->push_request(unsendable(), [&](qb::http::Response) {
        ++b;
        throw std::runtime_error("the first");
    });
    client->push_request(qb::http::Request{qb::io::uri("/stall")}, [&](qb::http::Response) { ++c; });
    client->push_request(unsendable(), [&](qb::http::Response) {
        ++b2;
        throw std::runtime_error("the second");
    });
    client->push_request(qb::http::Request{qb::io::uri("/ok")},
                         [&](qb::http::Response response) { d += response.status() == qb::http::status::OK ? 1 : 0; });
    ASSERT_EQ(b + b2 + c + d, 0) << "what waits was answered already: the case proves nothing";
    client->set_max_concurrent_streams(10);
    std::string thrown;
    try {
        client->push_request(qb::http::Request{qb::io::uri("/stall")}, [&](qb::http::Response) { ++r; }); // counted, were it sent
    } catch (std::runtime_error const &e) {
        thrown = e.what();
    }
    EXPECT_EQ(thrown, "the first") << "the exception that reaches the push is the first one thrown";
    EXPECT_EQ(b, 1);
    EXPECT_EQ(b2, 1) << "the pass did not go on to the second request the engine refuses";
    EXPECT_TRUE(pump([&] { return d == 1 && stalled == 2; }, 3s))
        << "what waited behind was not submitted by that pass: D served " << d << ", routed and unanswered " << stalled;
    run_loop_for(200ms);
    EXPECT_EQ(stalled, 2) << "A and C, and not the request of the push that threw";
    EXPECT_EQ(r, 0);
    EXPECT_EQ(a + c, 0);
    EXPECT_TRUE(client->is_connected());
    client->disconnect();
    server->close();
    EXPECT_EQ(a + c, 2);
    EXPECT_EQ(r, 0) << "the push threw, and its request was answered: two outcomes";
}

// One outcome, whatever a pass under the callback did first. B's callback pushes X, then throws: the push of X runs a
// pass of its own under that callback, and that pass takes R from the queue before the exception reaches push(R) --
// submits it, or, R being one the engine refuses, answers it, with that answer kept for the client's turn. push(R)
// throws, and R is never heard. It was: a request in flight by its response, one refused on the client's next turn, a
// batch refused likewise. (A batch in flight was not: its answers found no batch. A pin.)
TEST_F(Http3LoopbackTest, WhatAPassUnderTheCallbackTookIsNeverHeardOnceItsPushHasThrown) {
    using namespace http3_client_submit_test;
    for (const std::string_view form : {"a request, sent", "a batch, sent", "a request, refused", "a batch, refused"}) {
        SCOPED_TRACE(form);
        int        a = 0, b = 0, r = 0, x = 0, stalled = 0; // before the client: its callbacks count here
        const auto port   = next_port();
        auto       server = qb::http3::make_server();
        server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
        server->router().get("/stall", [&](auto) { ++stalled; });
        server->router().compile();
        ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
        auto client = qb::http3::make_client(https_origin(port));
        client->set_verify_peer(false);
        client->set_auto_reconnect(false);
        client->set_request_timeout(qb::duration::zero());
        ASSERT_TRUE(client->connect(nullptr));
        ASSERT_TRUE(pump([&] { return client->is_connected(); }));
        client->set_max_concurrent_streams(1);
        client->push_request(qb::http::Request{qb::io::uri("/stall")}, [&](qb::http::Response) { ++a; });
        ASSERT_TRUE(pump([&] { return stalled == 1; }));
        client->push_request(unsendable(), [&](qb::http::Response) {
            ++b;
            client->push_request(qb::http::Request{qb::io::uri("/ok")}, // its pass takes what waits: R, then X
                                 [&](qb::http::Response response) { x += response.status() == qb::http::status::OK ? 1 : 0; });
            throw std::runtime_error("the callback throws, once a pass under it has taken the request of the push");
        });
        client->set_max_concurrent_streams(10);
        const bool sent = form.find("sent") != std::string_view::npos;
        const auto one  = [&] {
            return sent ? qb::http::Request{qb::io::uri("/ok")} : unsendable();
        };
        bool threw = false;
        try {
            if (form.find("a request") == 0) {
                client->push_request(one(), [&](qb::http::Response) { ++r; });
            } else {
                std::vector<qb::http::Request> two;
                two.push_back(one());
                two.push_back(one());
                client->push_requests(std::move(two), [&](std::vector<qb::http::Response>) { ++r; });
            }
        } catch (std::runtime_error const &) {
            threw = true;
        }
        ASSERT_TRUE(threw) << "nothing reached the caller of the push: the case proves nothing";
        EXPECT_EQ(b, 1);
        EXPECT_EQ(r, 0);
        EXPECT_TRUE(pump([&] { return x == 1; }, 3s)) << "the request pushed from the callback was not served";
        run_loop_for(200ms); // the response of a request sent, the client's turn for one refused
        EXPECT_EQ(r, 0) << "the push threw, and what it pushed was answered: two outcomes";
        EXPECT_TRUE(client->is_connected());
        client->disconnect();
        server->close();
        EXPECT_EQ(a, 1);
        EXPECT_EQ(r, 0);
    }
}

// What a push takes back while it is in flight is given up on the wire too: its stream is reset with
// H3_REQUEST_CANCELLED, which frees it for what waits. Nothing is submitted while the limit is 0: B waits, a request the
// engine refuses where it is submitted, whose callback pushes W, then throws. The limit is set to one stream and R is
// pushed -- a request the server never answers, then a batch of two of them. The pass of W's push submits R on the one
// stream, and W waits for it; the exception reaches push(R); R's stream is reset, and W is submitted on the stream R
// held, by that same push. Two streams are reset with that code: B's, where it was refused, and R's. R's answer was
// dropped and nothing else was done: its stream stayed taken until the server answered, which it never does, and W
// waited behind it without end.
TEST_F(Http3LoopbackTest, WhatAPushTakesBackWhileInFlightIsResetAndItsStreamGoesToWhatWaits) {
    using namespace http3_client_submit_test;
    for (const std::string_view form : {"a request", "a batch"}) {
        SCOPED_TRACE(form);
        int        b = 0, r = 0, w = 0; // before the client: its callbacks count here
        const auto port   = next_port();
        auto       server = qb::http3::make_server();
        server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
        server->router().get("/stall", [](auto) {});
        server->router().compile();
        ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
        auto client = std::make_shared<http3_reset_code_test::ResetRecordingClient>(https_origin(port));
        client->set_verify_peer(false);
        client->set_auto_reconnect(false);
        client->set_request_timeout(qb::duration::zero());
        ASSERT_TRUE(client->connect(nullptr));
        ASSERT_TRUE(pump([&] { return client->is_connected(); }));
        const auto [total0, ok0, failed0] = client->get_stats();
        client->set_max_concurrent_streams(0);
        client->push_request(unsendable(), [&](qb::http::Response) {
            ++b;
            client->push_request(qb::http::Request{qb::io::uri("/ok")}, // its pass submits R on the one stream: W waits for it
                                 [&](qb::http::Response response) { w += response.status() == qb::http::status::OK ? 1 : 0; });
            throw std::runtime_error("the callback throws, once a pass under it has submitted the request of the push");
        });
        ASSERT_EQ(b, 0) << "the request that waits was answered already: the case proves nothing";
        client->set_max_concurrent_streams(1);
        bool threw = false;
        try {
            if (form == "a request") {
                client->push_request(qb::http::Request{qb::io::uri("/stall")}, [&](qb::http::Response) { ++r; });
            } else {
                std::vector<qb::http::Request> two;
                two.emplace_back(qb::io::uri("/stall"));
                two.emplace_back(qb::io::uri("/stall"));
                client->push_requests(std::move(two), [&](std::vector<qb::http::Response>) { ++r; });
            }
        } catch (std::runtime_error const &) {
            threw = true;
        }
        ASSERT_TRUE(threw) << "nothing reached the caller of the push: the case proves nothing";
        EXPECT_EQ(b, 1);
        EXPECT_EQ(client->get_active_request_count(), 1u) << "one stream: W's, once R's is given up";
        EXPECT_TRUE(pump([&] { return w == 1; }, 3s)) << "what waited was not submitted on the stream the push gave up";
        EXPECT_TRUE(pump([&] { return client->codes.size() >= 2; }, 3s)) << "the stream of the request taken back was not reset";
        ASSERT_EQ(client->codes.size(), 2u) << "B's stream, where it was refused, and R's";
        EXPECT_EQ(client->codes[0], static_cast<std::uint64_t>(NGHTTP3_H3_REQUEST_CANCELLED));
        EXPECT_EQ(client->codes[1], static_cast<std::uint64_t>(NGHTTP3_H3_REQUEST_CANCELLED));
        EXPECT_TRUE(client->is_connected()) << "the reset is of one stream: the connection stays";
        run_loop_for(200ms);
        EXPECT_EQ(r, 0) << "the push threw, and what it pushed was answered: two outcomes";
        // The counters: B refused, and each request of R taken back, failed once each. A request reset and left in the
        // registry is retired a second time by its stream's end, and counted twice.
        const auto [total1, ok1, failed1] = client->get_stats();
        EXPECT_EQ(failed1 - failed0, form == "a request" ? 2u : 3u) << "B, and each request of R taken back: counted once each";
        EXPECT_EQ(ok1 - ok0, 1u) << "W";
        (void) total0;
        (void) total1;
        client->disconnect();
        server->close();
        EXPECT_EQ(r, 0);
    }
}

// The same where no reset can be written: the connection is ending. R is in flight -- the pass of a push B's callback
// made submitted it -- when the submission of D, queued behind it, is cut short under push(R). That ends the
// connection: the exception leaves push(R), the close fails what the connection carried, D hears its 503 once, and R
// hears nothing -- taken back before the close could answer it. (Held before: a pin of the callback that hears nothing.)
TEST_F(Http3LoopbackTest, WhatAPushTakesBackWhileInFlightHearsNothingOfTheCloseThatEndsItsConnection) {
    using namespace http3_client_submit_test;
    int              b = 0, d = 0, r = 0; // before the client: its callbacks count here
    qb::http::status d_status = qb::http::status::OK;
    const auto       port     = next_port();
    auto             server   = qb::http3::make_server();
    server->router().get("/stall", [](auto) {});
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
    auto client = std::make_shared<CutShort>(qb::io::uri(https_origin(port)));
    client->set_verify_peer(false);
    client->set_auto_reconnect(false);
    client->set_request_timeout(qb::duration::zero());
    ASSERT_TRUE(client->connect(nullptr));
    ASSERT_TRUE(pump([&] { return client->is_connected(); }));
    client->set_max_concurrent_streams(0);
    auto *const raw = client.get();
    client->push_request(unsendable(), [&, raw](qb::http::Response) {
        ++b;
        raw->push_request(qb::http::Request{qb::io::uri("/stall")}, [&](qb::http::Response response) { // D: its pass submits R
            ++d;
            d_status = response.status();
        });
        raw->set_max_concurrent_streams(2); // the pass of push(R) goes on to D once this callback has returned
        raw->throws = CutShort::at::the_end_of_a_send;
        raw->times  = 1;
        raw->skip   = 0; // B's stream was reset before its callback was told: the next send is D's submission
    });
    ASSERT_EQ(b, 0) << "the request that waits was answered already: the case proves nothing";
    client->set_max_concurrent_streams(1);
    bool threw = false;
    try {
        client->push_request(qb::http::Request{qb::io::uri("/stall")}, [&](qb::http::Response) { ++r; });
    } catch (std::runtime_error const &) {
        threw = true;
    }
    ASSERT_TRUE(threw) << "nothing reached the caller of the push: the case proves nothing";
    EXPECT_EQ(b, 1);
    EXPECT_EQ(client->thrown, 1);
    EXPECT_EQ(client->in_flight_when_thrown, 1u) << "R was not in flight when the submission behind it was cut short";
    EXPECT_TRUE(pump([&] { return d == 1 && !client->is_connected(); }, 3s)) << "the request whose submission was cut short was not answered";
    EXPECT_EQ(d_status, qb::http::status::SERVICE_UNAVAILABLE);
    run_loop_for(200ms);
    EXPECT_EQ(r, 0) << "the push threw, and the close that ended its connection answered what it pushed: two outcomes";
    EXPECT_EQ(d, 1);
    client->disconnect();
    server->close();
    EXPECT_EQ(r, 0);
}

// What a push takes back is named by its number, and nothing else is taken back. X is refused where it is submitted; its
// callback pushes P, then throws. R is pushed: a pass under X's callback refuses R, then P -- both answers owed, each
// tagged. push(R) throws: R's answer is never heard, P's is heard once.
//   - the same Request object pushed as R and as P;
//   - R a request and P a batch with R's number: the client numbers the members of a batch with its requests, so X a
//     batch of one is batch 1 and request 1, R is request 2, P batch 2.
TEST_F(Http3LoopbackTest, WhatAPushTakesBackIsNamedByItsNumberAndNothingElseIsTakenBack) {
    using namespace http3_client_submit_test;
    for (const std::string_view form : {"the same object", "a request, a batch of its number"}) {
        SCOPED_TRACE(form);
        int        r = 0, p = 0, x = 0, p_status = -1; // before the client: its callbacks count here
        const auto port   = next_port();
        auto       server = qb::http3::make_server();
        server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
        server->router().compile();
        ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
        const auto            u            = unsendable();
        const bool            p_is_a_batch = form == "a request, a batch of its number";
        std::function<void()> push_p; // what X's callback calls: assigned once the client is there
        auto                  client = qb::http3::make_client(https_origin(port));
        client->set_verify_peer(false);
        client->set_auto_reconnect(false);
        client->set_request_timeout(qb::duration::zero());
        ASSERT_TRUE(client->connect(nullptr));
        ASSERT_TRUE(pump([&] { return client->is_connected(); }));
        client->set_max_concurrent_streams(0);
        push_p = [&] {
            if (p_is_a_batch) {
                std::vector<qb::http::Request> two{u, u};
                client->push_requests(std::move(two), [&](std::vector<qb::http::Response> responses) {
                    ++p;
                    p_status = responses.empty() ? -1 : static_cast<int>(responses[0].status().code());
                });
            } else {
                client->push_request(qb::http::Request(u), [&](qb::http::Response response) {
                    ++p;
                    p_status = static_cast<int>(response.status().code());
                });
            }
        };
        if (p_is_a_batch) {
            std::vector<qb::http::Request> one{u};
            client->push_requests(std::move(one), [&](std::vector<qb::http::Response>) {
                ++x;
                push_p();
                throw std::runtime_error("X's callback throws, once a pass under it has refused R and P");
            });
        } else {
            client->push_request(unsendable(), [&](qb::http::Response) {
                ++x;
                push_p();
                throw std::runtime_error("X's callback throws, once a pass under it has refused R and P");
            });
        }
        client->set_max_concurrent_streams(1);
        bool threw = false;
        try {
            client->push_request(qb::http::Request(u), [&](qb::http::Response) { ++r; });
        } catch (std::runtime_error const &) {
            threw = true;
        }
        ASSERT_TRUE(threw) << "nothing reached the caller of the push: the case proves nothing";
        EXPECT_EQ(x, 1);
        run_loop_for(300ms); // the client's turn
        EXPECT_EQ(r, 0) << "the push threw, and what it pushed was answered: two outcomes";
        EXPECT_EQ(p, 1) << "another request's answer was taken back with what the push pushed";
        EXPECT_EQ(p_status, static_cast<int>(qb::http::status::SERVICE_UNAVAILABLE));
        client->disconnect();
        server->close();
        EXPECT_EQ(r, 0);
        EXPECT_EQ(p, 1);
    }
}

// The connection ends under the callback, then the callback throws. X's callback pushes W -- whose pass submits R, a
// request the server never answers, then a batch of two of them, on the one stream allowed --, calls disconnect(), then
// throws. The close answers R and W, under a callback: their answers are owed, R's tagged with its number, through the
// failure of a request or of a batch. push(R) throws: R hears nothing, W hears its 503 once, and the client connects
// again and is served.
TEST_F(Http3LoopbackTest, WhatAPushTakesBackIsTakenBackFromTheAnswersOfACloseMadeUnderTheCallback) {
    using namespace http3_client_submit_test;
    for (const std::string_view form : {"a request", "a batch"}) {
        SCOPED_TRACE(form);
        int              b = 0, r = 0, w = 0, again = 0; // before the client: its callbacks count here
        qb::http::status w_status = qb::http::status::OK;
        const auto       port     = next_port();
        auto             server   = qb::http3::make_server();
        server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
        server->router().get("/stall", [](auto) {});
        server->router().compile();
        ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
        auto client = qb::http3::make_client(https_origin(port));
        client->set_verify_peer(false);
        client->set_auto_reconnect(false);
        client->set_request_timeout(qb::duration::zero());
        ASSERT_TRUE(client->connect(nullptr));
        ASSERT_TRUE(pump([&] { return client->is_connected(); }));
        client->set_max_concurrent_streams(0);
        client->push_request(unsendable(), [&](qb::http::Response) {
            ++b;
            client->push_request(qb::http::Request{qb::io::uri("/ok")}, [&](qb::http::Response response) { // its pass submits R
                ++w;
                w_status = response.status();
            });
            client->disconnect(); // R and W answered by the close: owed, under this callback
            throw std::runtime_error("the callback throws, once the close has answered what the push pushed");
        });
        client->set_max_concurrent_streams(1);
        bool threw = false;
        try {
            if (form == "a request") {
                client->push_request(qb::http::Request{qb::io::uri("/stall")}, [&](qb::http::Response) { ++r; });
            } else {
                std::vector<qb::http::Request> two;
                two.emplace_back(qb::io::uri("/stall"));
                two.emplace_back(qb::io::uri("/stall"));
                client->push_requests(std::move(two), [&](std::vector<qb::http::Response>) { ++r; });
            }
        } catch (std::runtime_error const &) {
            threw = true;
        }
        ASSERT_TRUE(threw) << "nothing reached the caller of the push: the case proves nothing";
        EXPECT_EQ(b, 1);
        run_loop_for(300ms); // the client's turn
        EXPECT_EQ(r, 0) << "the push threw, and the close it made under the callback answered what it pushed: two outcomes";
        EXPECT_EQ(w, 1);
        EXPECT_EQ(w_status, qb::http::status::SERVICE_UNAVAILABLE);
        ASSERT_TRUE(client->connect(nullptr));
        ASSERT_TRUE(pump([&] { return client->is_connected(); }, 3s)) << "the client did not connect again";
        client->push_request(qb::http::Request{qb::io::uri("/ok")},
                             [&](qb::http::Response response) { again += response.status() == qb::http::status::OK ? 1 : 0; });
        EXPECT_TRUE(pump([&] { return again == 1; }, 3s));
        client->disconnect();
        server->close();
        EXPECT_EQ(r, 0);
        EXPECT_EQ(w, 1);
    }
}

// A cancellation is whole, whatever the callback of the request it cancels throws: the stream is reset, the request
// that waited for it is submitted by that same call, and then the exception reaches the caller. A is in flight on the
// one stream allowed and B waits; the program cancels A, whose callback returns, then throws. The exception left the
// call before the reset and before the pass: the stream of A was never reset -- the client kept one stream state more
// than with a callback that returns --, and B waited for the next push.
TEST_F(Http3LoopbackTest, ACancellationWhoseCallbackThrowsStillResetsItsStreamAndSubmitsWhatWaited) {
    std::size_t kept[2] = {0, 0}; // the stream states the client holds once B is served: a callback that returns, one that throws
    for (const bool throws : {false, true}) {
        SCOPED_TRACE(throws ? "the callback throws" : "the callback returns");
        int        a = 0, b = 0; // before the client: its callbacks count here
        const auto port   = next_port();
        auto       server = qb::http3::make_server();
        server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
        server->router().get("/stall", [](auto) {});
        server->router().compile();
        ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
        auto client = qb::http3::make_client(https_origin(port));
        client->set_verify_peer(false);
        client->set_auto_reconnect(false);
        client->set_request_timeout(qb::duration::zero());
        ASSERT_TRUE(client->connect(nullptr));
        ASSERT_TRUE(pump([&] { return client->is_connected(); }));
        client->set_max_concurrent_streams(1);
        const auto id = client->push_request_with_id(qb::http::Request{qb::io::uri("/stall")}, [&](qb::http::Response response) {
            ++a;
            EXPECT_EQ(response.status(), qb::http::status::CLIENT_CLOSED_REQUEST);
            if (throws)
                throw std::runtime_error("the callback of the cancelled request throws");
        });
        ASSERT_NE(id, 0u);
        ASSERT_TRUE(pump([&] { return client->get_active_request_count() == 1; }));
        client->push_request(qb::http::Request{qb::io::uri("/ok")},
                             [&](qb::http::Response response) { b += response.status() == qb::http::status::OK ? 1 : 0; });
        bool threw = false;
        try {
            EXPECT_TRUE(client->cancel_request(id, "cancelled by the program"));
        } catch (std::runtime_error const &) {
            threw = true;
        }
        EXPECT_EQ(threw, throws) << "what the callback of a cancelled request throws reaches the call that cancelled it";
        EXPECT_EQ(a, 1);
        // No push follows: the pass behind the cancellation is what submits the request that waited.
        EXPECT_TRUE(pump([&] { return b == 1; }, 3s)) << "the request that waited for the cancelled stream was left in the queue";
        run_loop_for(200ms);
        kept[throws ? 1 : 0] = client->get_stream_state_count();
        EXPECT_TRUE(client->is_connected());
        client->disconnect();
        server->close();
    }
    EXPECT_EQ(kept[1], kept[0]) << "the stream of the cancelled request was not reset: its state stayed";
}

// ---- A request field that cannot be sent refuses its request, the same way on the three clients (Huly QB-1191) ----

namespace http3_client_fields_test {
/// Requests that carry a field HTTP/1.1 cannot write: LF, NUL, CR, DEL and 0x01 in a value, SP, DEL and 0x01 in a name,
/// CR in a cookie, LF in a trailer field, and a trailer field a trailer section must not carry. @p shown is the name as
/// the reason prints it, when it is not the name; @p says what the reason says of the fault.
struct UnsendableField {
    std::string_view what;
    std::string      name;
    std::string      value;
    bool             trailer;
    std::string_view shown = {};
    std::string_view says  = {};
};
inline const UnsendableField k_unsendable_fields[] = {
    {"LF in a value", "x-probe", "a\nb", false},
    {"NUL in a value", "x-probe", std::string("a\0b", 3), false},
    {"CR in a value", "x-probe", "a\rb", false},
    {"SP in a name", "x probe", "v", false},
    {"CR in a cookie", "cookie", "session=1\r", false},
    {"LF in a trailer field", "x-sum", "a\nb", true},
    {"DEL in a value",
     "x-probe",
     "a\x7f"
     "b",
     false,
     {},
     "its value carries DEL"},
    {"0x01 in a value",
     "x-probe",
     "a\x01"
     "b",
     false,
     {},
     "its value carries \\x01"},
    {"DEL in a name",
     "x\x7f"
     "probe",
     "v", false, "xDELprobe", "its name carries DEL"},
    {"0x01 in a name",
     "x\x01"
     "probe",
     "v", false, "x\\x01probe", "its name carries \\x01"},
    {"a trailer field a trailer section must not carry", "content-length", "1", true, {}, "a trailer section must not carry it"},
};

/// The name as the reason prints it, between backquotes.
inline std::string
named(const UnsendableField &field) {
    return "`" + (field.shown.empty() ? field.name : std::string(field.shown)) + "`";
}

inline qb::http::Request
carrying(const UnsendableField &field) {
    qb::http::Request request{qb::io::uri("/stall")};
    if (field.trailer) {
        request.trailers().set_header(field.name, field.value);
    } else {
        request.set_header(field.name, field.value);
    }
    return request;
}
} // namespace http3_client_fields_test

// Each is refused where the client builds its fields, 400, with a reason that names the field, as the HTTP/1.1 client
// refuses it: no stream is opened for it -- no reset, nothing reaches the server --, the connection stays, and the
// request behind it is served on it. Such a field was dropped and the request sent without it; a trailer field that
// HTTP/3 cannot carry refused it 503 "Failed to submit HTTP/3 request", a stream opened and reset for it.
TEST_F(Http3LoopbackTest, ARequestFieldThatCannotBeSentRefusesItsRequestAndTheConnectionServesOn) {
    using namespace http3_client_fields_test;
    for (const auto &field : k_unsendable_fields) {
        SCOPED_TRACE(field.what);
        int              refused = 0, behind = 0, stalled = 0; // before the client: its callbacks count here
        qb::http::status status = qb::http::status::OK;
        std::string      body;
        const auto       port   = next_port();
        auto             server = qb::http3::make_server();
        server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
        server->router().get("/stall", [&](auto) { ++stalled; });
        server->router().compile();
        ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
        auto client = std::make_shared<http3_reset_code_test::ResetRecordingClient>(https_origin(port));
        client->set_verify_peer(false);
        client->set_auto_reconnect(false);
        client->set_request_timeout(qb::duration::zero());
        ASSERT_TRUE(client->connect(nullptr));
        ASSERT_TRUE(pump([&] { return client->is_connected(); }));
        const auto attempts = qb::http3::ClientTestPeer::attempts(*client);
        client->push_request(carrying(field), [&](qb::http::Response response) {
            ++refused;
            status = response.status();
            body   = response.body().as<std::string>();
        });
        client->push_request(qb::http::Request{qb::io::uri("/ok")},
                             [&](qb::http::Response response) { behind += response.status() == qb::http::status::OK ? 1 : 0; });
        EXPECT_TRUE(pump([&] { return refused == 1 && behind == 1; }, 3s));
        EXPECT_EQ(status, qb::http::status::BAD_REQUEST) << body;
        EXPECT_NE(body.find(named(field)), std::string::npos) << "the refusal does not name the field: " << body;
        EXPECT_NE(body.find("cannot be sent"), std::string::npos) << body;
        EXPECT_NE(body.find(field.says), std::string::npos) << body;
        run_loop_for(100ms);
        EXPECT_EQ(stalled, 0) << "the request refused reached the server";
        EXPECT_TRUE(client->codes.empty()) << "a stream was opened and reset for the request refused";
        EXPECT_TRUE(client->is_connected()) << "the refusal cost the connection";
        EXPECT_EQ(qb::http3::ClientTestPeer::attempts(*client), attempts);
        client->disconnect();
        server->close();
        EXPECT_EQ(refused + behind, 2);
    }
}

// A value leaves without the SP and HTAB at its edges, which are not part of it (RFC 9110 section 5.5, RFC 9114
// section 4.2): " v " arrives "v", a value of whitespace alone arrives empty, whitespace inside a value is part of it.
// Such a value was dropped, and the field with it. A connection-specific field is still left out (RFC 9114 section
// 4.2): `connection: close`, `te: gzip` (pins).
TEST_F(Http3LoopbackTest, AValueLeavesWithoutTheWhitespaceAtItsEdgesAndAConnectionFieldIsStillLeftOut) {
    std::string edges, hop; // before the client: its callbacks write here
    const auto  port   = next_port();
    auto        server = qb::http3::make_server();
    const auto  shown  = [](auto const &request, const char *name) {
        return request.has_header(name) ? "[" + std::string(request.header(name)) + "]" : std::string("absent");
    };
    server->router().get("/fields", [&shown](auto ctx) {
        auto const &request = ctx->request();
        ctx->text("x-edge=" + shown(request, "x-edge") + " x-blank=" + shown(request, "x-blank") + " x-inside=" + shown(request, "x-inside")
                  + " connection=" + shown(request, "connection") + " te=" + shown(request, "te") + " x-kept=" + shown(request, "x-kept")
                  + " x-sum=" + shown(request.trailers(), "x-sum"));
    });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
    std::string trailed; // a trailer field's value, likewise
    auto        client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    client->set_auto_reconnect(false);
    client->set_request_timeout(qb::duration::zero());
    ASSERT_TRUE(client->connect(nullptr));
    ASSERT_TRUE(pump([&] { return client->is_connected(); }));
    qb::http::Request first{qb::io::uri("/fields")};
    first.set_header("x-edge", " v ");
    first.set_header("x-blank", "  ");
    first.set_header("x-inside", "a \t b");
    client->push_request(std::move(first), [&](qb::http::Response response) { edges = response.body().as<std::string>(); });
    qb::http::Request second{qb::io::uri("/fields")};
    second.set_header("connection", "close");
    second.set_header("te", "gzip");
    second.set_header("x-kept", "1");
    client->push_request(std::move(second), [&](qb::http::Response response) { hop = response.body().as<std::string>(); });
    qb::http::Request third{qb::io::uri("/fields")};
    third.trailers().set_header("x-sum", " v ");
    client->push_request(std::move(third), [&](qb::http::Response response) { trailed = response.body().as<std::string>(); });
    EXPECT_TRUE(pump([&] { return !edges.empty() && !hop.empty() && !trailed.empty(); }, 3s));
    EXPECT_EQ(edges, "x-edge=[v] x-blank=[] x-inside=[a \t b] connection=absent te=absent x-kept=absent x-sum=absent");
    EXPECT_EQ(hop, "x-edge=absent x-blank=absent x-inside=absent connection=absent te=absent x-kept=[1] x-sum=absent");
    EXPECT_EQ(trailed, "x-edge=absent x-blank=absent x-inside=absent connection=absent te=absent x-kept=absent x-sum=[v]");
    EXPECT_TRUE(client->is_connected());
    client->disconnect();
    server->close();
}

// A request that a stream error ends frees its stream, and what waited for it is submitted at once, as after a response
// (Huly QB-1246). One stream allowed; A, then B behind it. A ends by a stream error: a body past the client's limit of
// 1 KiB, which the client resets (H3_REQUEST_CANCELLED), and a stream the server resets. B is answered 200 at once. No
// pass ran there: B waited for the next push or response, and heard its own 408 at its deadline. The control: A's body
// within the limit.
TEST_F(Http3LoopbackTest, WhatWaitsForTheStreamAStreamErrorFreesIsSubmittedAtOnce) {
    struct Shape {
        std::string_view what;
        const char      *first;
        qb::http::status first_status;
    };
    const Shape shapes[] = {
        {"a body past the limit", "/body/4096", qb::http::status::BAD_GATEWAY},
        {"a stream the server resets", "/cancel", qb::http::status::BAD_GATEWAY},
        {"the control: a body within the limit", "/body/512", qb::http::status::OK},
    };
    for (const auto &shape : shapes) {
        SCOPED_TRACE(shape.what);
        int              a = 0, b = 0; // before the client: its callbacks count here
        qb::http::status a_status = qb::http::status::OK, b_status = qb::http::status::OK;
        std::string      b_body;
        const auto       port   = next_port();
        auto             server = qb::http3::make_server();
        server->router().get("/body/:n", [](auto ctx) { ctx->text(std::string(std::stoul(std::string(ctx->path_param("n"))), 'b')); });
        server->router().get("/cancel", [](auto ctx) {
            ctx->response().status() = qb::http::status::OK;
            auto stream              = ctx->begin_stream();
            (void) stream->write("never whole");
            ctx->cancel("reset by the test");
        });
        server->router().get("/small", [](auto ctx) { ctx->text("small"); });
        server->router().compile();
        ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
        auto client = qb::http3::make_client(https_origin(port));
        client->set_verify_peer(false);
        client->set_auto_reconnect(false);
        client->set_max_concurrent_streams(1);
        client->set_max_body_size(1024);
        client->set_request_timeout(30s); // past the bound below: B never sent is the failure, not its timeout
        ASSERT_TRUE(client->connect(nullptr));
        ASSERT_TRUE(pump([&] { return client->is_connected(); }));
        client->push_request(qb::http::Request{qb::io::uri(shape.first)}, [&](qb::http::Response response) {
            ++a;
            a_status = response.status();
        });
        client->push_request(qb::http::Request{qb::io::uri("/small")}, [&](qb::http::Response response) {
            ++b;
            b_status = response.status();
            b_body   = response.body().as<std::string>();
        });
        ASSERT_EQ(client->get_active_request_count(), 1u) << "B did not wait for A's stream: the case proves nothing";
        EXPECT_TRUE(pump([&] { return a == 1 && b == 1; })) << "B was not submitted once A's stream was free";
        EXPECT_EQ(a_status, shape.first_status);
        EXPECT_EQ(b_status, qb::http::status::OK) << b_body;
        EXPECT_EQ(b_body, "small");
        client->disconnect();
        server->close();
        EXPECT_EQ(a + b, 2);
    }
}

// A 304 that declares the length its representation would have (RFC 9110 section 8.6) is answered 304 whatever the
// client's body limit: the HTTP/3 client judges what DATA brings, and a 304 brings none. The HTTP/2 client refused it
// 502, by its content-length (Huly QB-1246). The control: a 200 whose body passes the limit, 502.
TEST_F(Http3LoopbackTest, ANotModifiedThatDeclaresALengthPastTheBodyLimitIsAnswered304) {
    int              answered     = 0; // before the client: its callbacks count here
    qb::http::status not_modified = qb::http::status::OK, past = qb::http::status::OK;
    std::string      length;
    const auto       port   = next_port();
    auto             server = qb::http3::make_server();
    server->router().get("/not-modified", [](auto ctx) {
        ctx->response().status() = qb::http::status::NOT_MODIFIED;
        ctx->response().set_header("content-length", "4096");
        ctx->complete();
    });
    server->router().get("/past", [](auto ctx) { ctx->text(std::string(4096, 'p')); });
    server->router().compile();
    ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
    auto client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    client->set_auto_reconnect(false);
    client->set_max_body_size(1024);
    ASSERT_TRUE(client->connect(nullptr));
    ASSERT_TRUE(pump([&] { return client->is_connected(); }));
    client->push_request(qb::http::Request{qb::io::uri("/not-modified")}, [&](qb::http::Response response) {
        ++answered;
        not_modified = response.status();
        length       = std::string(response.header("content-length"));
    });
    client->push_request(qb::http::Request{qb::io::uri("/past")}, [&](qb::http::Response response) {
        ++answered;
        past = response.status();
    });
    EXPECT_TRUE(pump([&] { return answered == 2; }, 3s));
    EXPECT_EQ(not_modified, qb::http::status::NOT_MODIFIED);
    EXPECT_EQ(length, "4096") << "the 304 declared no length: the case proves nothing";
    EXPECT_EQ(past, qb::http::status::BAD_GATEWAY);
    client->disconnect();
    server->close();
}

namespace http3_close_once_test {

/// A QUIC backend that never connects, and whose close() throws the first time: what is under the close a client makes
/// of a failed transport.
class ThrowingCloseBackend final : public qb::io::quic::backend {
public:
    int close_calls = 0;

    void
    configure(qb::io::quic::settings const &) override {}
    void
    start_server(qb::io::endpoint const &, std::vector<std::string> const &, qb::io::quic::tls_config const &) override {}
    void
    start_client(qb::io::endpoint const &, qb::io::endpoint const &, std::vector<std::string> const &,
                 qb::io::quic::tls_config const &) override {}
    void
    on_udp_datagram(qb::io::quic::packet_view) override {}
    void
    on_timeout(std::chrono::steady_clock::time_point) override {}
    [[nodiscard]] std::chrono::steady_clock::time_point
    next_timeout() const override {
        return std::chrono::steady_clock::time_point::max();
    }
    [[nodiscard]] bool
    wants_write() const noexcept override {
        return false;
    }
    std::vector<qb::io::quic::packet>
    drain_packets() override {
        return {};
    }
    std::vector<qb::io::quic::backend_event>
    drain_events() override {
        return {};
    }
    [[nodiscard]] std::uint64_t
    open_stream(qb::io::quic::stream_direction) override {
        return 0;
    }
    [[nodiscard]] std::uint64_t
    open_stream(std::uint64_t, qb::io::quic::stream_direction) override {
        return 0;
    }
    void
    send_stream_data(std::uint64_t, std::uint64_t, std::span<const std::byte>, bool) override {}
    void
    extend_stream_credit(std::uint64_t, std::uint64_t, std::uint64_t) override {}
    void
    reset_stream(std::uint64_t, std::uint64_t, std::uint64_t) override {}
    void
    stop_stream(std::uint64_t, std::uint64_t, std::uint64_t) override {}
    void
    send_datagram(std::uint64_t, std::span<const std::byte>) override {}
    void
    close_connection(std::uint64_t, std::uint64_t, std::string_view) override {}
    void
    close(std::uint64_t, std::string_view) override {
        if (++close_calls == 1)
            throw std::runtime_error("the backend's close threw");
    }
    [[nodiscard]] qb::io::quic::stats
    current_stats() const noexcept override {
        return {};
    }
};

} // namespace http3_close_once_test

/**
 * @test The close of a failed transport is asked once, whatever goes on from it
 * @brief Huly QB-1283: Client::close_failed_transport() asked the endpoint's close() a second time when
 *        the first threw -- written when a throw left that close half done, its socket open. The close always ends now,
 *        then lets go on what a handler or its backend threw: asked once, and what goes on from it is logged. The
 *        second ask closed the backend again.
 */
TEST_F(Http3LoopbackTest, TheCloseOfAFailedTransportIsAskedOnceWhateverGoesOnFromIt) {
    auto  backend = std::make_unique<http3_close_once_test::ThrowingCloseBackend>();
    auto *probe   = backend.get();
    auto  client  = qb::http3::make_client(https_origin(next_port()));
    client->set_backend(std::move(backend));
    client->set_connect_timeout(50ms); // the backend never connects: the timeout fails the transport
    int         failures = 0;
    std::string why;
    ASSERT_TRUE(client->connect([&](bool ok, std::string const &reason) {
        if (!ok) {
            ++failures;
            why = reason;
        }
    }));
    ASSERT_TRUE(pump([&] { return failures == 1; }));
    EXPECT_EQ(why, "HTTP/3 connection timeout");
    EXPECT_EQ(probe->close_calls, 1) << "the close of the failed transport was asked again";
    EXPECT_FALSE(client->is_open()) << "the close did not end";
}

namespace http3_drain_close_hook_test {

class CloseHookSession;
/// A server whose `on(connection_closed)` -- the documented hook -- throws once it drains: any close before (a
/// stateless retry's) goes as usual.
class CloseHookServer : public qb::http3::use<CloseHookServer>::server<CloseHookSession> {
public:
    int closes = 0; ///< the closes it heard while draining

    void
    on(qb::io::async::quic::event::connection_closed const &) {
        if (!this->draining())
            return;
        ++closes;
        throw std::runtime_error("the server's on(connection_closed) threw");
    }
};
class CloseHookSession : public qb::http3::use<CloseHookSession>::session<CloseHookServer> {
public:
    using Base = qb::http3::use<CloseHookSession>::session<CloseHookServer>;
    explicit CloseHookSession(CloseHookServer &server)
        : Base(server) {}
};

} // namespace http3_drain_close_hook_test

/**
 * @test A drain deadline whose close hears the server's on(connection_closed) throw closes the connection and reports
 * @brief Huly QB-1283: the deadline's timer is `noexcept` and its close of each connection still open is
 *        the endpoint's outermost call: what the hook threw under it went on into that frame -- std::terminate(), the
 *        process gone. Each step is contained there now, per connection: the process lives, the connection is closed,
 *        the drain reports `deadline`. Run in a child process: the defect kills the process that has it.
 */
TEST_F(Http3LoopbackTest, ADrainDeadlineWhoseCloseHookThrowsClosesTheConnectionAndReports) {
    GTEST_FLAG_SET(death_test_style, "threadsafe");
    const auto in_the_child = [] {
        http3_drain_close_hook_test::CloseHookServer server;
        std::shared_ptr<void>                        held;
        server.router().get("/hold", [&](auto ctx) { held = ctx; });
        server.router().compile();
        const auto port = next_port();
        if (!server.listen(qb::io::uri(https_origin(port)), cert_path(), key_path()))
            std::_Exit(2);
        auto client = qb::http3::make_client(https_origin(port));
        client->set_verify_peer(false);
        bool answered = false;
        if (!client->push_request(qb::http::Request{qb::io::uri("/hold")}, [&](qb::http::Response) { answered = true; }))
            std::_Exit(3);
        if (!pump([&] { return held != nullptr; }))
            std::_Exit(4);
        auto outcome = qb::http::drain_outcome::drained;
        int  reports = 0;
        if (!server.drain(1ms, [&](qb::http::drain_outcome o) {
                outcome = o;
                ++reports;
            }))
            std::_Exit(5);
        const bool reported = pump([&] { return reports == 1; });
        const bool closed   = pump([&] { return answered && !client->is_connected(); });
        std::fprintf(stderr, "reported=%d deadline=%d hook=%d closed=%d\n", reported ? 1 : 0,
                     outcome == qb::http::drain_outcome::deadline ? 1 : 0, server.closes >= 1 ? 1 : 0, closed ? 1 : 0);
        std::fflush(stderr);
        std::_Exit(0); // nothing torn down: the verdict is the line above
    };
    EXPECT_EXIT(in_the_child(), ::testing::ExitedWithCode(0), "reported=1 deadline=1 hook=1 closed=1");
}

namespace http3_abort_close_hook_test {

/// The native backend -- real packets, real TLS -- that delivers, once armed, the close of a connection in the drain of
/// the call that armed it: a stream reset on it, or the next send on a given stream of it -- a close that call's own
/// drain delivers, as any event a backend holds may come in any drain.
class CloseInjectingBackend final : public qb::io::quic::backend {
    std::unique_ptr<qb::io::quic::backend>   _native = qb::io::quic::make_native_backend();
    std::vector<qb::io::quic::backend_event> _injected;
    std::vector<qb::io::quic::backend_event> _injected_first; ///< delivered ahead of the drain's own events
    std::vector<qb::io::quic::backend_event> _held_closes;    ///< the closes of `hold_closes_of`, held
    std::vector<qb::io::quic::backend_event> _released;       ///< held closes released: after the next drain's own events

public:
    int delivered_first = 0; ///< the events injected ahead that a drain delivered

private:
    void
    inject_close(std::uint64_t connection_id) {
        qb::io::quic::backend_event closed;
        closed.type          = qb::io::quic::backend_event::kind::connection_closed;
        closed.connection_id = close_another_connection ? kNoConnection : connection_id;
        _injected.push_back(std::move(closed));
        ++injected;
    }

public:
    static constexpr std::uint64_t kNoStream     = ~std::uint64_t{0};
    static constexpr std::uint64_t kNoConnection = ~std::uint64_t{0}; ///< an id no connection of the backend has

    bool                       close_at_next_reset      = false;
    std::uint64_t              close_at_next_send_on    = kNoStream; ///< the stream whose next send delivers the close
    bool                       close_another_connection = false;     ///< the close delivered is of a connection the server never had
    int                        injected                 = 0;         ///< the closes delivered so far
    std::uint64_t              refuse_next_send_on = kNoStream; ///< the stream whose next send the backend refuses: it throws, taking nothing
    int                        refusals            = 1;         ///< how many sends in a row it refuses there
    int                        reset_refusals      = 0;         ///< the resets to come it refuses, any stream's
    std::uint64_t              drop_closes_of      = kNoStream; ///< the stream whose closes the endpoint never hears (its reset's own, say)
    std::uint64_t              hold_closes_of      = kNoStream; ///< the stream whose closes are held until released
    int                        released_delivered  = 0;         ///< the held closes a drain delivered once released
    std::uint64_t              last_connection_id  = 0;         ///< the connection of the last send
    std::vector<std::uint64_t> reset_streams;                   ///< the streams reset, in order

    /// The closes held of `hold_closes_of`.
    [[nodiscard]] std::size_t
    held_closes() const noexcept {
        return _held_closes.size();
    }

    /// The closes held, delivered by the next drain after its own events -- any event a backend holds may come in any
    /// drain --; nothing more is held.
    void
    release_held_closes() {
        hold_closes_of = kNoStream;
        for (auto &event : std::exchange(_held_closes, {}))
            _released.push_back(std::move(event));
    }

    /// The peer's reset of its half of `stream` alone -- a close of one half (Huly QB-1283) -- delivered by the next
    /// drain, on the connection of the last send.
    void
    inject_half_reset(std::uint64_t stream) {
        inject_reset(stream, true);
    }

    /// The close of `stream` after a reset -- of one half alone, or whole, both halves done -- delivered as above. A
    /// response that is complete goes on past the half's (Huly QB-1284): what ends its exchange is the whole one.
    void
    inject_reset(std::uint64_t stream, bool one_half) {
        qb::io::quic::backend_event closed;
        closed.type          = qb::io::quic::backend_event::kind::stream_closed;
        closed.connection_id = last_connection_id;
        closed.stream_id     = stream;
        closed.error_code    = 0x10c; // H3_REQUEST_CANCELLED
        closed.stream_reason = qb::io::quic::stream_close_reason::reset;
        closed.one_half      = one_half;
        _injected_first.push_back(std::move(closed)); // ahead of the drain's own: as the peer's reset precedes its close
    }

    /// The peer's STOP_SENDING on `stream`, told at its receipt (Huly QB-1284), delivered by the next drain ahead of its
    /// own events, on the connection of the last send.
    void
    inject_stop(std::uint64_t stream) {
        qb::io::quic::backend_event stopped;
        stopped.type          = qb::io::quic::backend_event::kind::peer_stop_sending;
        stopped.connection_id = last_connection_id;
        stopped.stream_id     = stream;
        stopped.error_code    = 0x10c; // H3_REQUEST_CANCELLED
        _injected_first.push_back(std::move(stopped));
    }

    void
    configure(qb::io::quic::settings const &config) override {
        _native->configure(config);
    }
    void
    start_server(qb::io::endpoint const &local, std::vector<std::string> const &alpn, qb::io::quic::tls_config const &tls) override {
        _native->start_server(local, alpn, tls);
    }
    void
    start_client(qb::io::endpoint const &local, qb::io::endpoint const &remote, std::vector<std::string> const &alpn,
                 qb::io::quic::tls_config const &tls) override {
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
        auto events = _native->drain_events();
        if (drop_closes_of != kNoStream)
            std::erase_if(events, [this](qb::io::quic::backend_event const &event) {
                return event.type == qb::io::quic::backend_event::kind::stream_closed && event.stream_id == drop_closes_of;
            });
        if (hold_closes_of != kNoStream)
            std::erase_if(events, [this](qb::io::quic::backend_event const &event) {
                const bool held = event.type == qb::io::quic::backend_event::kind::stream_closed && event.stream_id == hold_closes_of;
                if (held)
                    _held_closes.push_back(event);
                return held;
            });
        released_delivered += static_cast<int>(_released.size());
        for (auto &event : std::exchange(_released, {}))
            events.push_back(std::move(event));
        for (auto &event : std::exchange(_injected, {}))
            events.push_back(std::move(event));
        if (!_injected_first.empty()) {
            auto first = std::exchange(_injected_first, {});
            delivered_first += static_cast<int>(first.size());
            first.insert(first.end(), std::make_move_iterator(events.begin()), std::make_move_iterator(events.end()));
            return first;
        }
        return events;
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
        last_connection_id = id;
        if (stream == refuse_next_send_on) {
            if (--refusals <= 0)
                refuse_next_send_on = kNoStream;
            throw std::runtime_error("the backend refused the send");
        }
        _native->send_stream_data(id, stream, bytes, fin);
        if (stream == close_at_next_send_on) {
            close_at_next_send_on = kNoStream;
            inject_close(id);
        }
    }
    void
    extend_stream_credit(std::uint64_t id, std::uint64_t stream, std::uint64_t bytes) override {
        _native->extend_stream_credit(id, stream, bytes);
    }
    void
    reset_stream(std::uint64_t id, std::uint64_t stream, std::uint64_t code) override {
        if (reset_refusals > 0) {
            --reset_refusals;
            throw std::runtime_error("the backend refused the reset");
        }
        reset_streams.push_back(stream);
        _native->reset_stream(id, stream, code);
        if (std::exchange(close_at_next_reset, false))
            inject_close(id);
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
        return _native->smoothed_rtt(id);
    }
    bool
    set_accepting_connections(bool accepting) noexcept override {
        return _native->set_accepting_connections(accepting);
    }
};

class AbortHookSession;
/// A server whose `on(connection_closed)` -- the documented hook -- throws once the test arms it.
class AbortHookServer : public qb::http3::use<AbortHookServer>::server<AbortHookSession> {
public:
    bool throw_on_close = false;
    bool throw_non_std  = false; ///< what it throws is no std::exception
    int  closes         = 0;     ///< the closes it heard armed
    /// What the case reads at each close the server hears, before the hook throws (if armed): the reap is to come.
    std::function<void(qb::io::async::quic::event::connection_closed const &)> at_close;

    void
    on(qb::io::async::quic::event::connection_closed const &ev) {
        if (at_close)
            at_close(ev);
        if (!throw_on_close)
            return;
        ++closes;
        if (throw_non_std)
            throw 42;
        throw std::runtime_error("the server's on(connection_closed) threw under a stream reset");
    }
};
class AbortHookSession : public qb::http3::use<AbortHookSession>::session<AbortHookServer> {
public:
    using Base = qb::http3::use<AbortHookSession>::session<AbortHookServer>;
    explicit AbortHookSession(AbortHookServer &server)
        : Base(server) {}
};

/// The tags of qb's doors to two private members (qb_test_private_member.h): this server's engines, and an engine's
/// parked stream closes. The doors are instantiated once, below, at global scope.
using AbortServerBase = qb::http3::internal::server<AbortHookServer, AbortHookSession>;
using AbortEngine     = qb::protocol::http3::connection<AbortServerBase>;
struct abort_server_engines {
    using type = qb::unordered_map<std::uint64_t, std::unique_ptr<AbortEngine>> AbortServerBase::*;
};
struct abort_engine_parked_closes {
    using type = std::vector<std::pair<std::uint64_t, std::uint64_t>> AbortEngine::*;
};
/// The streams whose closes the server's engine of @p connection_id holds parked now, in the order they were parked.
std::vector<std::uint64_t> parked_streams(AbortHookServer &server, std::uint64_t connection_id);

} // namespace http3_abort_close_hook_test
template struct qb::io::test::private_member_door<http3_abort_close_hook_test::abort_server_engines,
                                                  &http3_abort_close_hook_test::AbortServerBase::_connections>;
template struct qb::io::test::private_member_door<http3_abort_close_hook_test::abort_engine_parked_closes,
                                                  &http3_abort_close_hook_test::AbortEngine::_parked_closes>;

std::vector<std::uint64_t>
http3_abort_close_hook_test::parked_streams(AbortHookServer &server, std::uint64_t connection_id) {
    auto                      &engines = static_cast<AbortServerBase &>(server).*qb::io::test::private_member<abort_server_engines>::pointer;
    const auto                 it      = engines.find(connection_id);
    std::vector<std::uint64_t> streams;
    if (it != engines.end() && it->second)
        for (auto const &[stream_id, code] : (*it->second).*qb::io::test::private_member<abort_engine_parked_closes>::pointer)
            streams.push_back(stream_id);
    return streams;
}

/**
 * @test A streamed response abandoned while its reset delivers a close whose hook throws: the process lives
 * @brief Huly QB-1283: `ResponseStream::abort()` from a producer's own turn -- no handler
 *        of the endpoint under way -- reaches the session's `stream_abort()`, which is `noexcept`, and the stream's
 *        reset is the endpoint's outermost call: what a handler under it throws -- here the documented
 *        `on(connection_closed)`, for a close the reset's drain delivers -- went on into that frame, std::terminate().
 *        The step is contained there: the process lives, the abort returns. Run in a child process: the
 *        defect kills the process that has it.
 */
TEST_F(Http3LoopbackTest, AStreamedResponseAbandonedWhileItsResetDeliversAThrowingCloseHookLeavesTheProcessAlive) {
    GTEST_FLAG_SET(death_test_style, "threadsafe");
    const auto in_the_child = [] {
        using http3_abort_close_hook_test::AbortHookServer;
        using http3_abort_close_hook_test::AbortHookSession;
        AbortHookServer server;
        auto            backend = std::make_unique<http3_abort_close_hook_test::CloseInjectingBackend>();
        auto           *probe   = backend.get();
        server.set_backend(std::move(backend));
        std::shared_ptr<qb::http::ResponseStream<AbortHookSession>> stream;
        server.router().get("/stream", [&stream](auto ctx) {
            ctx->response().status() = qb::http::status::OK;
            stream                   = ctx->begin_stream();
            (void) stream->write("a piece;");
        });
        server.router().compile();
        const auto port = next_port();
        if (!server.listen(qb::io::uri(https_origin(port)), cert_path(), key_path()))
            std::_Exit(2);
        auto client = qb::http3::make_client(https_origin(port));
        client->set_verify_peer(false);
        if (!client->push_request(qb::http::Request{qb::io::uri("/stream")}, [](qb::http::Response) {}))
            std::_Exit(3);
        if (!pump([&] { return stream != nullptr; }))
            std::_Exit(4);
        probe->close_at_next_reset = true;
        server.throw_on_close      = true;
        stream->abort(); // the producer's own turn: the reset is the endpoint's outermost call
        std::fprintf(stderr, "aborted=%d hook=%d\n", stream->aborted() ? 1 : 0, server.closes);
        std::fflush(stderr);
        std::_Exit(0); // nothing torn down: the verdict is the line above
    };
    EXPECT_EXIT(in_the_child(), ::testing::ExitedWithCode(0), "aborted=1 hook=1");
}

/**
 * @test A stream begun from the producer's own turn, whose head's send delivers a hook that throws: the exception goes
 *       on from begin_stream(), the request is cancelled and its stream reset
 * @brief Huly QB-1283: the head's sends are one call of the server's endpoint, the outermost
 *        here -- the producer begins the stream after its handler returned --, so what a handler under them throws goes
 *        on once the session holds its live stream; and the context, whose head may be on the wire, cancels the request
 *        before that exception goes on. Without the call, the exception left mid-head: the session knew no stream and
 *        nothing reset the one begun on the wire. With the stream cancelled before the context (a first form of the fix),
 *        the context's cancel found it cancelled and never aborted it. Either way the client waited for the rest. The
 *        hook is the documented `on(connection_closed)`, for a connection the server never had: nothing of this one
 *        closes.
 */
TEST_F(Http3LoopbackTest, AStreamBegunFromTheProducersTurnWhoseHeadsSendDeliversAThrowingHookIsResetAndItsRequestCancelled) {
    using http3_abort_close_hook_test::AbortHookServer;
    using http3_abort_close_hook_test::AbortHookSession;
    int                                                  answered = 0; // before the client: its callback counts here
    qb::http::status                                     status   = qb::http::status::OK;
    std::shared_ptr<qb::http::Context<AbortHookSession>> held;
    AbortHookServer                                      server;
    auto                                                 backend = std::make_unique<http3_abort_close_hook_test::CloseInjectingBackend>();
    auto                                                *probe   = backend.get();
    server.set_backend(std::move(backend));
    server.router().get("/later", [&held](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        held                     = ctx; // the response begins later, from the producer's own turn
    });
    server.router().compile();
    const auto port = next_port();
    ASSERT_TRUE(server.listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
    auto client = qb::http3::make_client(https_origin(port));
    client->set_verify_peer(false);
    client->set_auto_reconnect(false);
    client->set_request_timeout(30s); // past the bound below: a client that waits is the failure, not its timeout
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/later")}, [&](qb::http::Response response) {
        ++answered;
        status = response.status();
    }));
    ASSERT_TRUE(pump([&] { return held != nullptr; }));

    probe->close_another_connection = true;
    probe->close_at_next_send_on    = 0; // the request's stream, the client's first: the head's send
    server.throw_on_close           = true;
    EXPECT_THROW(static_cast<void>(held->begin_stream()), std::runtime_error) << "what the hook threw was lost";
    server.throw_on_close = false;
    EXPECT_EQ(probe->injected, 1) << "the head's send delivered no close: the case proves nothing";
    EXPECT_EQ(server.closes, 1);
    EXPECT_TRUE(held->is_cancelled()) << "the request was left open after its head's send threw";
    EXPECT_TRUE(pump([&] { return answered == 1; })) << "the stream whose head left was never reset: the client waits";
    EXPECT_EQ(status, qb::http::status::BAD_GATEWAY) << "the client read a whole response";

    held.reset();
    client->disconnect();
    server.close();
}

namespace http3_head_failure_test {

/// What a deferred head's case reads: the request served, then the head begun from the test's own turn under an armed
/// backend, its exception, the context's state and what the client received.
struct Outcome {
    bool             threw     = false;
    bool             completed = false;
    bool             cancelled = false;
    int              answered  = 0;
    qb::http::status status    = qb::http::status::OK;
    std::string      body;
    bool             refused_all = false; ///< the backend refused every call it was armed to
    std::size_t      resets      = 0;     ///< the resets it took
};

} // namespace http3_head_failure_test

/// The loopback fixture, with the case that begins a held request's head from the test's own turn.
class Http3HeadFailureTest : public Http3LoopbackTest {
protected:
    using Outcome = http3_head_failure_test::Outcome;

    /// One request (`method` on /later), held by its handler and answered later: `arm` arms the backend and the hook
    /// just before a streamed response with no body is made from the test's turn.
    template <typename Arm>
    static Outcome
    begin_held_head(qb::http::method method, Arm arm) {
        return answer_held(method, arm, [](auto &held) {
            if (auto stream = held.begin_stream())
                stream->end();
        });
    }

    /// The same, the response made by `answer`.
    template <typename Arm, typename Answer>
    static Outcome
    answer_held(qb::http::method method, Arm arm, Answer answer) {
        using http3_abort_close_hook_test::AbortHookServer;
        using http3_abort_close_hook_test::AbortHookSession;
        Outcome                                              out;
        std::shared_ptr<qb::http::Context<AbortHookSession>> held;
        AbortHookServer                                      server;
        auto                                                 backend = std::make_unique<http3_abort_close_hook_test::CloseInjectingBackend>();
        auto                                                *probe   = backend.get();
        server.set_backend(std::move(backend));
        const auto hold = [&held](auto ctx) {
            ctx->response().status() = qb::http::status::OK;
            held                     = ctx; // the response begins later, from the producer's own turn
        };
        if (method == qb::http::method::HEAD)
            server.router().head("/later", hold);
        else
            server.router().get("/later", hold);
        server.router().compile();
        const auto port = next_port();
        if (!server.listen(qb::io::uri(https_origin(port)), cert_path(), key_path()))
            return out;
        auto client = qb::http3::make_client(https_origin(port));
        client->set_verify_peer(false);
        client->set_auto_reconnect(false);
        client->set_request_timeout(30s); // past the bound below: a client that waits is the failure, not its timeout
        if (!client->push_request(qb::http::Request{method, qb::io::uri("/later")}, [&out](qb::http::Response response) {
                ++out.answered;
                out.status = response.status();
                out.body   = response.body().as<std::string>();
            }))
            return out;
        if (!pump([&] { return held != nullptr; }))
            return out;
        arm(*probe, server);
        try {
            answer(*held);
        } catch (std::runtime_error const &) {
            out.threw = true;
        }
        server.throw_on_close = false;
        out.completed         = held->is_completed() && !held->is_cancelled();
        out.cancelled         = held->is_cancelled();
        pump([&] { return out.answered == 1; }); // the suite's bound: a loaded host is no failure of the server
        out.refused_all = probe->refuse_next_send_on == probe->kNoStream && probe->reset_refusals == 0;
        out.resets      = probe->reset_streams.size();
        held.reset();
        client->disconnect();
        server.close();
        return out;
    }
};

/**
 * @test A HEAD begun from the producer's turn, whose head's send delivers a hook that throws, is completed whole
 * @brief Huly QB-1283: the head is one call of the server's endpoint, so what a handler under its sends
 *        throws goes on once the HEAD's response left whole. The request was then cancelled (a first form of the fix, for
 *        a failure whose head may not have left): the client had its whole response, the context's observers read a
 *        cancellation. A head that left is completed, as begin_stream() completes one.
 */
TEST_F(Http3HeadFailureTest, AHeadBegunFromTheProducersTurnWhoseHeadsSendDeliversAThrowingHookIsCompletedWhole) {
    const auto out = begin_held_head(qb::http::method::HEAD, [](auto &probe, auto &server) {
        probe.close_another_connection = true;
        probe.close_at_next_send_on    = 0; // the request's stream: the head's send delivers the close
        server.throw_on_close          = true;
    });
    EXPECT_TRUE(out.threw) << "what the hook threw was lost";
    EXPECT_TRUE(out.completed) << "a HEAD whose response left whole was not completed";
    EXPECT_EQ(out.answered, 1) << "the client never had its response";
    EXPECT_EQ(out.status, qb::http::status::OK);
}

/**
 * @test A response the backend refuses to send leaves whole on the server's next turns, streamed or not, HEAD or not
 * @brief Huly QB-1284: what the transport refuses is its memory, of a response the connection has: nghttp3 offers it again
 *        to any drain, and the server asks for one by a timer of its own. Nothing else would come here: the client waits,
 *        and sends nothing. A whole response waited for the next event, for ever without one; a streamed one's head was
 *        reset at the first refusal.
 */
TEST_F(Http3HeadFailureTest, AResponseTheBackendRefusesToSendLeavesWholeOnTheServersNextTurns) {
    for (const int refusals : {1, 2, 9}) {
        const auto refuses = [refusals](auto &probe, auto &) {
            probe.refuse_next_send_on = 0; // the request's stream: the head's own send, and those that ask again
            probe.refusals            = refusals;
        };
        for (const auto method : {qb::http::method::GET, qb::http::method::HEAD}) {
            for (const bool streamed : {false, true}) {
                SCOPED_TRACE(std::string(streamed ? "streamed, " : "whole, ") + (method == qb::http::method::HEAD ? "HEAD, " : "GET, ")
                             + std::to_string(refusals) + " refusals");
                const auto out = streamed ? answer_held(method, refuses,
                                                        [](auto &held) {
                                                            auto stream = held.begin_stream();
                                                            ASSERT_TRUE(stream);
                                                            static_cast<void>(stream->write("the answer"));
                                                            stream->end();
                                                        })
                                          : answer_held(method, refuses, [](auto &held) { held.text("the answer"); });
                EXPECT_TRUE(out.refused_all) << "the case proves nothing: the backend took it at once";
                EXPECT_FALSE(out.threw) << "a refusal the server answers for reached the producer";
                EXPECT_TRUE(out.completed);
                EXPECT_FALSE(out.cancelled);
                EXPECT_EQ(out.answered, 1) << "the client waits for a response nobody writes";
                EXPECT_EQ(out.status, qb::http::status::OK);
                EXPECT_EQ(out.body, method == qb::http::method::HEAD ? "" : "the answer");
                EXPECT_EQ(out.resets, 0u);
            }
        }
    }
}

/**
 * @test The reset of a response given up leaves though the backend refuses it at first
 * @brief Huly QB-1284: the reset is the one word the client has of its request's end; refused, it was lost, and the client
 *        waited. The server asks again on its next turns.
 */
TEST_F(Http3HeadFailureTest, TheResetOfAResponseGivenUpLeavesThoughTheBackendRefusesItAtFirst) {
    for (const int refusals : {1, 9}) {
        SCOPED_TRACE(std::to_string(refusals) + " refusals");
        const auto out = answer_held(
            qb::http::method::GET, [refusals](auto &probe, auto &) { probe.reset_refusals = refusals; },
            [](auto &held) {
                auto stream = held.begin_stream();
                ASSERT_TRUE(stream);
                static_cast<void>(stream->write("a part of the answer"));
                stream->abort();
            });
        EXPECT_TRUE(out.refused_all) << "the case proves nothing: no reset was refused";
        EXPECT_FALSE(out.threw);
        EXPECT_TRUE(out.cancelled);
        EXPECT_EQ(out.answered, 1) << "the client waits for the rest of a response that was given up";
        EXPECT_EQ(out.status, qb::http::status::BAD_GATEWAY) << "the client read a whole response";
        EXPECT_EQ(out.resets, 1u);
    }
}

namespace http3_half_reset_test {

/// What a held request reads once the peer reset its half of the request's stream alone.
struct Outcome {
    bool        delivered = false; ///< the peer's half reset reached the server
    bool        cancelled = false;
    int         answered  = 0;
    std::size_t resets    = 0; ///< the resets of the request's stream
};

} // namespace http3_half_reset_test

/// The loopback fixture, with a request held by its handler whose peer resets its half alone (Huly QB-1283).
class Http3HalfResetTest : public Http3LoopbackTest {
protected:
    using Session = http3_abort_close_hook_test::AbortHookSession;
    using Context = qb::http::Context<Session>;

    /// One GET on /held, held by its handler: `begin` -- what its producer did so far, from the test's turn -- runs,
    /// then the peer's reset of its half alone arrives at the next drain.
    template <typename Begin>
    static http3_half_reset_test::Outcome
    reset_peers_half(Begin begin) {
        using http3_abort_close_hook_test::AbortHookServer;
        http3_half_reset_test::Outcome out;
        std::shared_ptr<Context>       held;
        AbortHookServer                server;
        auto                           backend = std::make_unique<http3_abort_close_hook_test::CloseInjectingBackend>();
        auto                          *probe   = backend.get();
        server.set_backend(std::move(backend));
        server.router().get("/held", [&held](auto ctx) {
            ctx->response().status() = qb::http::status::OK;
            held                     = ctx; // answered later, or never
        });
        server.router().compile();
        const auto port = next_port();
        if (!server.listen(qb::io::uri(https_origin(port)), cert_path(), key_path()))
            return out;
        auto client = qb::http3::make_client(https_origin(port));
        client->set_verify_peer(false);
        client->set_auto_reconnect(false);
        client->set_request_timeout(30s); // past the bound below: a client that waits is the failure, not its timeout
        if (!client->push_request(qb::http::Request{qb::io::uri("/held")}, [&out](qb::http::Response) { ++out.answered; }))
            return out;
        if (!pump([&] { return held != nullptr; }))
            return out;
        auto stream = begin(*held);
        probe->inject_half_reset(0);
        // Delivered by a drain of the server's own, now: left to the server's next drain, it waited for whatever woke
        // the server next -- a datagram, a timer --, which a loaded host delayed past a bound of 2 s (6 runs in 200 under
        // a full-core load), the verdict then the host's, not the server's.
        server.poll();
        pump([&] { return out.answered == 1 && probe->delivered_first == 1; });
        out.delivered = probe->delivered_first == 1;
        out.cancelled = held->is_cancelled();
        out.resets    = static_cast<std::size_t>(std::count(probe->reset_streams.begin(), probe->reset_streams.end(), std::uint64_t{0}));
        stream.reset();
        held.reset();
        client->disconnect();
        server.close();
        return out;
    }
};

/**
 * @test A request still in its handler whose peer resets its half alone has our half reset too
 * @brief Huly QB-1283: the server read every close as the exchange's end -- the request
 *        cancelled, nghttp3's stream freed -- and left our sending half open at a close of one half: never finished nor
 *        reset, the client waited for a response nobody would give, and the stream never closed (its slot never given
 *        back). Every direction still open is terminated (RFC 9114 §4.1.1).
 */
TEST_F(Http3HalfResetTest, ARequestStillInItsHandlerWhosePeerResetsItsHalfAloneHasOurHalfResetToo) {
    const auto out = reset_peers_half([](Context &) { return std::shared_ptr<qb::http::ResponseStream<Session>>{}; });
    ASSERT_TRUE(out.delivered) << "the peer's half reset never reached the server: the case proves nothing";
    EXPECT_TRUE(out.cancelled) << "the request whose peer cancelled went on";
    EXPECT_EQ(out.resets, 1u) << "our half was left open";
    EXPECT_EQ(out.answered, 1) << "the client waited for a response nobody would give";
}

/**
 * @test A streamed response under way whose peer resets its half alone has our half reset too
 * @brief Huly QB-1283: as above, the response's head and a first piece left: the producer is cancelled, and the rest of
 *        the response, which nobody would send, is reset.
 */
TEST_F(Http3HalfResetTest, AStreamedResponseUnderWayWhosePeerResetsItsHalfAloneHasOurHalfResetToo) {
    const auto out = reset_peers_half([](Context &ctx) {
        auto stream = ctx.begin_stream();
        if (stream)
            static_cast<void>(stream->write("a first piece"));
        return stream;
    });
    ASSERT_TRUE(out.delivered) << "the peer's half reset never reached the server: the case proves nothing";
    EXPECT_TRUE(out.cancelled) << "the producer whose peer cancelled went on";
    EXPECT_EQ(out.resets, 1u) << "our half was left open";
    EXPECT_EQ(out.answered, 1) << "the client waited for the rest of a response nobody would send";
}

/**
 * @test A response whose FIN went to QUIC is not reset when the peer resets its half afterwards
 * @brief Huly QB-1283, the control of the two cases above: our half is finished -- what is left of it is QUIC's to
 *        deliver --, and nothing of it is taken back.
 */
TEST_F(Http3HalfResetTest, AResponseWhoseFinWentIsNotResetWhenThePeerResetsItsHalfAfterwards) {
    const auto out = reset_peers_half([](Context &ctx) {
        auto stream = ctx.begin_stream();
        if (stream) {
            static_cast<void>(stream->write("whole"));
            stream->end(); // its FIN goes to QUIC here
        }
        return stream;
    });
    ASSERT_TRUE(out.delivered) << "the peer's half reset never reached the server: the case proves nothing";
    EXPECT_EQ(out.resets, 0u) << "a half whose FIN went was reset";
    EXPECT_EQ(out.answered, 1) << "the client never had its response";
}

/**
 * @test A drain ends when the close of its last request stream comes in the drain of that stream's own head or write
 * @brief A streamed response's head, or a piece of it, is handed from a callback of the loop; the peer's reset of the
 *        stream's half arrives in that call's own drain -- any event a backend holds may come in any drain --, with the
 *        HTTP/3 engine's call on the stack: the engine parks the stream's close and replays it as the call unwinds.
 *        Nothing asked after it whether the shutdown could end (send_response() and end_streamed_response() did, the
 *        head and the write did not): the drain, waiting for the stream it had last, reported its deadline. The drain
 *        reports `drained` at once, and the close carries the graceful shutdown's words.
 */
TEST_F(Http3HalfResetTest, ADrainEndsWhenItsLastStreamClosesInTheDrainOfThatStreamsOwnHeadOrWrite) {
    for (bool const heads : {true, false}) {
        SCOPED_TRACE(heads ? "in the head's drain" : "in a piece's drain");
        using http3_abort_close_hook_test::AbortHookServer;
        std::shared_ptr<Context>                           held;
        std::shared_ptr<qb::http::ResponseStream<Session>> stream;
        AbortHookServer                                    server;
        auto                                               backend = std::make_unique<http3_abort_close_hook_test::CloseInjectingBackend>();
        auto                                              *probe   = backend.get();
        server.set_backend(std::move(backend));
        server.router().get("/streamed", [&held, &stream, heads](auto ctx) {
            ctx->response().status() = qb::http::status::OK;
            if (!heads)
                stream = ctx->begin_stream();
            held = ctx;
        });
        server.router().compile();
        const auto port = next_port();
        ASSERT_TRUE(server.listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
        auto client = std::make_shared<http3_loopback_parked_close_test::PhraseClient>(https_origin(port));
        client->set_verify_peer(false);
        client->set_auto_reconnect(false);
        client->set_request_timeout(30s);
        ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/streamed")}, [](qb::http::Response) {}));
        ASSERT_TRUE(pump([&] { return held != nullptr; }));

        constexpr auto deadline = 10s;
        auto           outcome  = qb::http::drain_outcome::deadline;
        int            reports  = 0;
        auto           ended    = std::chrono::steady_clock::now();
        ASSERT_TRUE(server.drain(deadline, [&](qb::http::drain_outcome o) {
            outcome = o;
            ended   = std::chrono::steady_clock::now();
            ++reports;
        }));
        // The final GOAWAY asked and its stream acknowledged before the close: only the streamed request keeps the drain.
        ASSERT_TRUE(pump([&] { return qb::http3::ServerTestPeer::final_goaways_acknowledged(server); }, 10s))
            << "the case proves nothing: the final GOAWAY was not asked, or not acknowledged, before the close";
        ASSERT_EQ(reports, 0) << "the case proves nothing: the drain ended with its request in flight";

        int  in_the_call = -1;
        auto handed_at   = std::chrono::steady_clock::now();
        qb::io::async::callback([&] { // the loop's own callback: no transport event under it
            probe->inject_half_reset(0);
            handed_at = std::chrono::steady_clock::now();
            if (heads)
                stream = held->begin_stream();
            else
                (void) stream->write("piece");
            in_the_call = probe->delivered_first; // the reset came in the call's own drain
        });
        ASSERT_TRUE(pump([&] { return reports == 1; }, 2s)) << "the drain waited for its deadline, or never reported";
        const auto took = std::chrono::duration_cast<std::chrono::milliseconds>(ended - handed_at);
        std::cout << "[drain] the last stream's close in the drain of its own " << (heads ? "head" : "piece")
                  << " (delivered there: " << in_the_call << "): outcome "
                  << (outcome == qb::http::drain_outcome::drained ? "drained" : "deadline") << " " << took.count() << " ms after it"
                  << std::endl;
        ASSERT_EQ(in_the_call, 1) << "the case proves nothing: the peer's reset did not come in the call's drain";
        EXPECT_EQ(outcome, qb::http::drain_outcome::drained);
        ASSERT_TRUE(pump([&] { return client->closes > 0; }));
        EXPECT_EQ(client->told_words, "HTTP/3 graceful shutdown");
        EXPECT_EQ(client->told_code, std::uint64_t{NGHTTP3_H3_NO_ERROR});
        stream.reset();
        held.reset();
        client->disconnect();
        server.close();
    }
}

namespace http3_close_under_a_throw_test {

/// The call of the server's response the peer's reset of the last stream comes under.
enum class call { answer, head, piece, end };

inline char const *
name(call c) noexcept {
    switch (c) {
        case call::answer:
            return "a response answered from the loop's turn";
        case call::head:
            return "a streamed head begun from the producer's turn";
        case call::piece:
            return "a streamed piece written from the producer's turn";
        case call::end:
            return "a streamed end from the producer's turn";
    }
    return "?";
}

/// What a drain, or a graceful shutdown, read once the close of its last request stream came in a drain under which a
/// handler threw.
struct Outcome {
    int                       delivered = 0;     ///< the peer's reset came in the call's own drain
    int                       threw_in  = 0;     ///< the server's on(connection_closed) threw under the call
    bool                      went_on   = false; ///< what it threw went on from the call
    bool                      reported  = false; ///< the drain reported (drain form)
    qb::http::drain_outcome   outcome   = qb::http::drain_outcome::deadline;
    std::chrono::milliseconds took{}; ///< from the call to the drain's report, or to the client's close
    int                       closes = 0;
    std::string               words;
    std::uint64_t             code = 0;
};

} // namespace http3_close_under_a_throw_test

/// The half-reset fixture, with a case whose last request stream closes in the drain of a call under which a handler
/// throws.
class Http3CloseUnderAThrowTest : public Http3HalfResetTest {
protected:
    using call    = http3_close_under_a_throw_test::call;
    using Outcome = http3_close_under_a_throw_test::Outcome;

    /// One GET on /held, the server draining (`drains`, deadline 10 s) or shutting down gracefully: the response's call
    /// `c` is made from the loop's own turn, and in its drain come the close of the stream -- the last one the shutdown
    /// waits for: the peer's reset of its half, both halves' under a call that completes the response -- and the close of a connection the
    /// server never had, whose documented `on(connection_closed)` throws: held by the QUIC endpoint, it goes on from the outermost call.
    /// `own_close`: no other connection's close; the hook throws for the close the end of the shutdown makes, under that call.
    static Outcome
    close_under_a_throw(call c, bool drains, bool own_close = false) {
        using http3_abort_close_hook_test::AbortHookServer;
        Outcome                                            out;
        std::shared_ptr<Context>                           held;
        std::shared_ptr<qb::http::ResponseStream<Session>> stream;
        AbortHookServer                                    server;
        auto                                               backend = std::make_unique<http3_abort_close_hook_test::CloseInjectingBackend>();
        auto                                              *probe   = backend.get();
        server.set_backend(std::move(backend));
        const bool begun = c == call::piece || c == call::end;
        server.router().get("/held", [&held, &stream, begun](auto ctx) {
            ctx->response().status() = qb::http::status::OK;
            if (begun)
                stream = ctx->begin_stream();
            held = ctx;
        });
        server.router().compile();
        const auto port = next_port();
        if (!server.listen(qb::io::uri(https_origin(port)), cert_path(), key_path()))
            return out;
        auto client = std::make_shared<http3_loopback_parked_close_test::PhraseClient>(https_origin(port));
        client->set_verify_peer(false);
        client->set_auto_reconnect(false);
        client->set_request_timeout(60s); // past every bound below: the client's own timeout ends nothing here
        if (!client->push_request(qb::http::Request{qb::io::uri("/held")}, [](qb::http::Response) {}))
            return out;
        if (!pump([&] { return held != nullptr; }))
            return out;

        int  reports = 0;
        auto ended   = std::chrono::steady_clock::now();
        if (drains) {
            if (!server.drain(10s, [&](qb::http::drain_outcome o) {
                    out.outcome = o;
                    ended       = std::chrono::steady_clock::now();
                    ++reports;
                }))
                return out;
        } else
            server.graceful_shutdown();
        // The final GOAWAY asked and its stream acknowledged before the close: only the held request keeps the shutdown.
        if (!pump([&] { return qb::http3::ServerTestPeer::final_goaways_acknowledged(server); }, 10s)) {
            ADD_FAILURE() << "the case proves nothing: the final GOAWAY was not asked, or not acknowledged, before the close";
            return out;
        }
        if (reports != 0 || client->closes != 0) {
            ADD_FAILURE() << "the case proves nothing: the shutdown ended with its request in flight";
            return out;
        }

        auto handed_at = std::chrono::steady_clock::now();
        qb::io::async::callback([&] {                                    // the loop's own callback: no transport event under it
            probe->inject_reset(0, c == call::head || c == call::piece); // whole, under a response this call completes
            if (!own_close) {
                probe->close_another_connection = true;
                probe->close_at_next_send_on    = 0; // the stream's next send delivers the close the hook throws for
            }
            server.throw_on_close = true;
            handed_at             = std::chrono::steady_clock::now();
            try {
                switch (c) {
                    case call::answer:
                        held->text("held-ok"); // the context's completion contains what its send throws
                        break;
                    case call::head:
                        stream = held->begin_stream();
                        break;
                    case call::piece:
                        (void) stream->write("piece");
                        break;
                    case call::end:
                        stream->end();
                        break;
                }
            } catch (std::runtime_error const &) {
                out.went_on = true;
            }
            server.throw_on_close = false;
            out.delivered         = probe->delivered_first;
            out.threw_in          = server.closes;
        });
        if (drains) {
            out.reported = pump([&] { return reports == 1; }, 12s);
            out.took     = std::chrono::duration_cast<std::chrono::milliseconds>(ended - handed_at);
            pump([&] { return client->closes > 0; });
        } else {
            pump([&] { return client->closes > 0; }, 40s); // past the transport's idle timeout, 30 s
            out.took = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - handed_at);
        }
        out.closes = client->closes;
        out.words  = client->told_words;
        out.code   = client->told_code;
        stream.reset();
        held.reset();
        client->disconnect();
        server.close();
        return out;
    }
};

/**
 * @test A drain ends at the close of its last request stream when a handler throws in the drain that tells that close
 * @brief The close of the stream the drain waited for last comes in the drain of a response's own call -- after the
 *        peer's reset, any event a backend holds may come in any drain --, with the HTTP/3 engine's call
 *        on the stack: the engine parks it and replays it as the call unwinds. In the same drain a handler of the
 *        endpoint throws -- the documented `on(connection_closed)`, for a close of a connection the server never had
 *        --: the QUIC endpoint holds it, and it goes on from the outermost call. The drain reports `drained` at once,
 *        the close carrying the graceful shutdown's words, whichever call that is.
 */
TEST_F(Http3CloseUnderAThrowTest, ADrainEndsAtTheCloseOfItsLastStreamWhenAHandlerThrowsInTheDrainThatTellsIt) {
    for (const auto c : {call::answer, call::head, call::piece, call::end}) {
        SCOPED_TRACE(http3_close_under_a_throw_test::name(c));
        const auto out = close_under_a_throw(c, true);
        std::cout << "[drain] " << http3_close_under_a_throw_test::name(c) << ": reset delivered in the call " << out.delivered
                  << ", the hook threw " << out.threw_in << ", went on from the call " << out.went_on << "; outcome "
                  << (out.outcome == qb::http::drain_outcome::drained ? "drained" : "deadline") << " " << out.took.count()
                  << " ms after the call (deadline 10000 ms), the client told \"" << out.words << "\" (" << out.code << ")" << std::endl;
        ASSERT_EQ(out.delivered, 1) << "the case proves nothing: the peer's reset did not come in the call's drain";
        ASSERT_GE(out.threw_in, 1) << "the case proves nothing: no handler threw under the call";
        ASSERT_TRUE(out.reported) << "the drain never reported";
        EXPECT_EQ(out.outcome, qb::http::drain_outcome::drained);
        EXPECT_LT(out.took, 2s) << "the drain waited for its deadline";
        EXPECT_EQ(out.words, "HTTP/3 graceful shutdown");
        EXPECT_EQ(out.code, std::uint64_t{NGHTTP3_H3_NO_ERROR});
    }
}

/**
 * @test A graceful shutdown ends at the close of its last request stream when a handler throws in the drain that tells
 *       that close
 * @brief The same close under the same throw, the shutdown begun by graceful_shutdown(), which carries no deadline: the
 *        connection closes at once, H3_NO_ERROR, with the graceful shutdown's words -- not at the transport's idle
 *        timeout.
 */
TEST_F(Http3CloseUnderAThrowTest, AGracefulShutdownEndsAtTheCloseOfItsLastStreamWhenAHandlerThrowsInTheDrainThatTellsIt) {
    for (const auto c : {call::answer, call::piece}) {
        SCOPED_TRACE(http3_close_under_a_throw_test::name(c));
        const auto out = close_under_a_throw(c, false);
        std::cout << "[graceful] " << http3_close_under_a_throw_test::name(c) << ": reset delivered in the call " << out.delivered
                  << ", the hook threw " << out.threw_in << ", went on from the call " << out.went_on << "; the client told \"" << out.words
                  << "\" (" << out.code << ") " << out.took.count() << " ms after the call" << std::endl;
        ASSERT_EQ(out.delivered, 1) << "the case proves nothing: the peer's reset did not come in the call's drain";
        ASSERT_GE(out.threw_in, 1) << "the case proves nothing: no handler threw under the call";
        ASSERT_GT(out.closes, 0) << "the connection never closed";
        EXPECT_LT(out.took, 2s) << "the connection waited for the transport's idle timeout";
        EXPECT_EQ(out.words, "HTTP/3 graceful shutdown");
        EXPECT_EQ(out.code, std::uint64_t{NGHTTP3_H3_NO_ERROR});
    }
}

/**
 * @test The close that ends a graceful shutdown, made once the engine's call has replayed the last stream's close, is
 *       told to a documented hook that throws: the process lives and the exception goes on once, from the call
 * @brief The shutdown's close is asked by the engine as its parked close is replayed -- under the response's call, the
 *        server's endpoint call around the engine's drain being the outermost --, and the close the QUIC endpoint then
 *        tells reaches `on(connection_closed)`, which throws. The endpoint holds it: the engine's call ends, the
 *        connection is closed and reaped -- the drain reports `drained` --, and the exception goes on once from that
 *        call: out of a streamed piece's `write()`; under the context's own completion, which contains what a
 *        response's send throws, for a response.
 */
TEST_F(Http3CloseUnderAThrowTest, TheCloseThatEndsADrainToldToAThrowingHookGoesOnOnceFromTheCall) {
    for (const auto c : {call::answer, call::piece}) {
        SCOPED_TRACE(http3_close_under_a_throw_test::name(c));
        const auto out = close_under_a_throw(c, true, true);
        std::cout << "[drain] " << http3_close_under_a_throw_test::name(c)
                  << ", the hook throwing for the shutdown's own close: " << out.threw_in << " throw, went on from the call " << out.went_on
                  << "; outcome " << (out.outcome == qb::http::drain_outcome::drained ? "drained" : "deadline") << " " << out.took.count()
                  << " ms after the call, the client told \"" << out.words << "\" (" << out.code << ")" << std::endl;
        ASSERT_EQ(out.delivered, 1) << "the case proves nothing: the peer's reset did not come in the call's drain";
        EXPECT_EQ(out.threw_in, 1) << "the hook was not told the shutdown's close once, under the call";
        EXPECT_EQ(out.went_on, c == call::piece) << "what the hook threw did not go on from the piece's write() alone";
        ASSERT_TRUE(out.reported) << "the drain never reported";
        EXPECT_EQ(out.outcome, qb::http::drain_outcome::drained);
        EXPECT_LT(out.took, 2s) << "the drain waited for its deadline";
        EXPECT_EQ(out.words, "HTTP/3 graceful shutdown");
        EXPECT_EQ(out.code, std::uint64_t{NGHTTP3_H3_NO_ERROR});
    }
}

/**
 * @test A drain ends at the close of its last request stream when the close of a peer's unidirectional stream of a type
 *       HTTP/3 does not know comes after it in the same drain of the engine
 * @brief A graceful shutdown ends at the close of the last request stream it waited for, whatever close the engine
 *        holds behind it (Huly QB-1284). That close, both halves done, and then the close of the
 *        client's unidirectional stream of a reserved type come in the drain of the request's answer: the backend holds
 *        the second until then -- as many closes of that stream as it delivered. The engine parks them all and
 *        replays them in order as the answer's call unwinds: the first, told, ends the shutdown -- the server closes the
 *        connection there, and hears its close with every close of the unidirectional stream still parked; the reap
 *        then destroys the engine with them, and nghttp3 is never asked to close that stream. The drain reports
 *        `drained` at once, the connection closed with the graceful shutdown's words, H3_NO_ERROR. A close told under
 *        one call, and the ask once that call has returned, are held by http3-connection-direct.
 */
TEST_F(Http3HalfResetTest, ADrainEndsWhenAPeersUnidirectionalStreamsCloseComesAfterItsLastRequestStreamInOneDrain) {
    using http3_abort_close_hook_test::AbortHookServer;
    std::shared_ptr<Context>   held;
    AbortHookServer            server;
    std::vector<std::uint64_t> parked_at_close; ///< at the first close of a connection of the server's that it hears
    int                        closes_heard = 0;
    server.at_close = [&server, &parked_at_close, &closes_heard](qb::io::async::quic::event::connection_closed const &ev) {
        if (ev.connection_id != 0 && closes_heard++ == 0)
            parked_at_close = http3_abort_close_hook_test::parked_streams(server, ev.connection_id);
    };
    auto  backend = std::make_unique<http3_abort_close_hook_test::CloseInjectingBackend>();
    auto *probe   = backend.get();
    server.set_backend(std::move(backend));
    server.router().get("/held", [&held](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        held                     = ctx; // answered later, from the loop's own turn
    });
    server.router().compile();
    const auto port = next_port();
    ASSERT_TRUE(server.listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
    auto client = std::make_shared<http3_loopback_parked_close_test::PhraseClient>(https_origin(port));
    client->set_verify_peer(false);
    client->set_auto_reconnect(false);
    client->set_request_timeout(30s);
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/held")}, [](qb::http::Response) {}));
    ASSERT_TRUE(pump([&] { return held != nullptr; }));
    // A unidirectional stream of a reserved type (0x21, RFC 9114 section 6.2.3), whose close the backend holds.
    const auto unidirectional = client->open_unidirectional_stream().id();
    probe->hold_closes_of     = unidirectional;
    client->send_stream_data(unidirectional, std::string_view("\x21", 1), false);
    ASSERT_TRUE(pump([&] { return probe->held_closes() >= 1; })) << "the stream's close never came";

    constexpr auto deadline = 10s;
    auto           outcome  = qb::http::drain_outcome::deadline;
    int            reports  = 0;
    auto           ended    = std::chrono::steady_clock::now();
    ASSERT_TRUE(server.drain(deadline, [&](qb::http::drain_outcome o) {
        outcome = o;
        ended   = std::chrono::steady_clock::now();
        ++reports;
    }));
    // The final GOAWAY asked and its stream acknowledged before the close: only the held request keeps the drain.
    ASSERT_TRUE(pump([&] { return qb::http3::ServerTestPeer::final_goaways_acknowledged(server); }, 10s))
        << "the case proves nothing: the final GOAWAY was not asked, or not acknowledged, before the close";
    ASSERT_EQ(reports, 0) << "the case proves nothing: the drain ended with its request in flight";

    int  first = -1, released = -1;
    auto handed_at = std::chrono::steady_clock::now();
    qb::io::async::callback([&] {      // the loop's own callback: no transport event under it
        probe->inject_reset(0, false); // ahead of the drain's own events: the request stream's close
        probe->release_held_closes();  // after them: the unidirectional stream's
        handed_at = std::chrono::steady_clock::now();
        held->text("held-ok");
        first    = probe->delivered_first;
        released = probe->released_delivered;
    });
    ASSERT_TRUE(pump([&] { return reports == 1; }, 2s)) << "the drain waited for its deadline, or never reported";
    const auto took = std::chrono::duration_cast<std::chrono::milliseconds>(ended - handed_at);
    std::cout << "[drain] the last request stream's close, then a peer's unidirectional stream's, in the answer's drain (delivered there: "
              << first << ", " << released << "): outcome " << (outcome == qb::http::drain_outcome::drained ? "drained" : "deadline") << " "
              << took.count() << " ms after it; the closes still parked when the connection closed, by stream:";
    for (auto const stream : parked_at_close)
        std::cout << " " << stream;
    std::cout << " (the unidirectional stream " << unidirectional << ")" << std::endl;
    ASSERT_EQ(first, 1) << "the case proves nothing: the request stream's close did not come in the answer's drain";
    ASSERT_GE(released, 1) << "the case proves nothing: the unidirectional stream's close did not come in the answer's drain";
    EXPECT_EQ(outcome, qb::http::drain_outcome::drained);
    ASSERT_EQ(closes_heard, 1) << "the server did not hear its connection's close once";
    EXPECT_EQ(std::count(parked_at_close.begin(), parked_at_close.end(), unidirectional), released)
        << "the connection did not close with every close of the unidirectional stream still parked";
    ASSERT_TRUE(pump([&] { return client->closes > 0; }));
    EXPECT_EQ(client->told_words, "HTTP/3 graceful shutdown");
    EXPECT_EQ(client->told_code, std::uint64_t{NGHTTP3_H3_NO_ERROR});
    held.reset();
    client->disconnect();
    server.close();
}

/**
 * @test The final GOAWAY whose send delivers a close the server's hook throws for: the process lives
 * @brief Huly QB-1283: the notice's timer is `noexcept`, and the final GOAWAY it sends is
 *        the endpoint's outermost call there: what a handler under that send throws -- here the documented
 *        `on(connection_closed)`, for a close the send's own drain delivers -- went on into that frame,
 *        std::terminate(). The step is contained there, as the drain deadline's are: the process lives.
 *        The close the GOAWAY itself brings waits for the peer's acknowledgement (Huly QB-91), read in another frame:
 *        the backend delivers this one under the send, on the server's control stream -- the GOAWAY's. Run in a child
 *        process: the defect kills the process that has it.
 */
TEST_F(Http3LoopbackTest, AFinalGoawayWhoseSendDeliversAThrowingCloseHookLeavesTheProcessAlive) {
    GTEST_FLAG_SET(death_test_style, "threadsafe");
    const auto in_the_child = [] {
        http3_drain_close_hook_test::CloseHookServer server;
        auto                                         backend = std::make_unique<http3_abort_close_hook_test::CloseInjectingBackend>();
        auto                                        *probe   = backend.get();
        server.set_backend(std::move(backend));
        server.router().get("/ok", [](auto ctx) {
            ctx->response().status() = qb::http::status::OK;
            ctx->response().body()   = "ok";
            ctx->complete();
        });
        server.router().compile();
        const auto port = next_port();
        if (!server.listen(qb::io::uri(https_origin(port)), cert_path(), key_path()))
            std::_Exit(2);
        auto client = qb::http3::make_client(https_origin(port));
        client->set_verify_peer(false);
        bool answered = false;
        if (!client->push_request(qb::http::Request{qb::io::uri("/ok")}, [&](qb::http::Response) { answered = true; }))
            std::_Exit(3);
        if (!pump([&] { return answered; }))
            std::_Exit(4);
        if (!server.drain(30s)) // the notice leaves here; the final GOAWAY, from the notice's timer
            std::_Exit(5);
        probe->close_at_next_send_on = 3; // the server's control stream, the first it opens: the final GOAWAY's
        const bool injected          = pump([&] { return probe->injected == 1; });
        std::fprintf(stderr, "injected=%d hook=%d\n", injected ? 1 : 0, server.closes);
        std::fflush(stderr);
        std::_Exit(0); // nothing torn down: the verdict is the line above
    };
    EXPECT_EXIT(in_the_child(), ::testing::ExitedWithCode(0), "injected=1 hook=1");
}

/**
 * @test A drain whose notice's send delivers a close the hook throws for notices every connection, arms its deadline
 *       and reports
 * @brief Huly QB-1283: an earlier change made the HTTP/3 connection's drain() one call of the endpoint, and from
 *        the program's server.drain() that call was the outermost: what a handler under a notice's send threw -- here
 *        the documented on(connection_closed), for a close that send delivers -- went on from the middle of the
 *        notices. The connections after it were never noticed, the notice timer and the deadline never armed, and the
 *        drain, begun, never reported; no later drain() could restart it. drain() is one call of the server's endpoint
 *        now, and what it held is logged once every notice is out and the deadline armed: a drain that has begun throws
 *        nothing (Huly QB-1284). Two connections, each holding a request: only the deadline ends the drain. In a child.
 */
TEST_F(Http3LoopbackTest, ADrainWhoseNoticeDeliversAThrowingCloseHookStillNoticesEveryConnectionAndReports) {
    GTEST_FLAG_SET(death_test_style, "threadsafe");
    const auto in_the_child = [] {
        http3_drain_close_hook_test::CloseHookServer server;
        auto                                         backend = std::make_unique<http3_abort_close_hook_test::CloseInjectingBackend>();
        auto                                        *probe   = backend.get();
        server.set_backend(std::move(backend));
        std::vector<std::shared_ptr<void>> held;
        server.router().get("/hold", [&held](auto ctx) { held.push_back(ctx); });
        server.router().compile();
        const auto port = next_port();
        if (!server.listen(qb::io::uri(https_origin(port)), cert_path(), key_path()))
            std::_Exit(2);
        auto first  = qb::http3::make_client(https_origin(port));
        auto second = qb::http3::make_client(https_origin(port));
        for (auto *client : {first.get(), second.get()}) {
            client->set_verify_peer(false);
            if (!client->push_request(qb::http::Request{qb::io::uri("/hold")}, [](qb::http::Response) {}))
                std::_Exit(3);
        }
        if (!pump([&] { return held.size() == 2; }))
            std::_Exit(4);
        probe->close_at_next_send_on = 3; // the first notice's send, on its connection's control stream
        auto       outcome           = qb::http::drain_outcome::drained;
        int        reports           = 0;
        const bool threw             = [&] {
            try {
                static_cast<void>(server.drain(300ms, [&](qb::http::drain_outcome o) {
                    outcome = o;
                    ++reports;
                }));
            } catch (std::exception const &) {
                return true;
            }
            return false;
        }();
        const bool reported = pump([&] { return reports == 1; }, 3s);
        std::fprintf(stderr, "threw=%d injected=%d reported=%d deadline=%d\n", threw ? 1 : 0, probe->injected, reported ? 1 : 0,
                     outcome == qb::http::drain_outcome::deadline ? 1 : 0);
        std::fflush(stderr);
        std::_Exit(0); // nothing torn down: the verdict is the line above
    };
    EXPECT_EXIT(in_the_child(), ::testing::ExitedWithCode(0), "threw=0 injected=1 reported=1 deadline=1");
}

/**
 * @test A drain deadline whose GOAWAY's send delivers a close the hook throws a non-std exception for: the process
 *       lives
 * @brief Huly QB-1283: the deadline's GOAWAY step and contained_step()'s `catch (...)`
 *        had no witness -- the deadline's close-hook case throws a std::runtime_error under the close step. drain(0) reaches the deadline
 *        at once; the GOAWAY it sends to the connection, never noticed, delivers a close, and the documented hook
 *        throws something that is no std::exception. Uncontained, or caught as a std::exception alone, it went on into
 *        drain_deadline_reached(), `noexcept`: std::terminate(). Run in a child process.
 */
TEST_F(Http3LoopbackTest, ADrainDeadlineWhoseGoawayDeliversANonStdThrowLeavesTheProcessAliveAndReports) {
    GTEST_FLAG_SET(death_test_style, "threadsafe");
    const auto in_the_child = [] {
        using http3_abort_close_hook_test::AbortHookServer;
        AbortHookServer server;
        auto            backend = std::make_unique<http3_abort_close_hook_test::CloseInjectingBackend>();
        auto           *probe   = backend.get();
        server.set_backend(std::move(backend));
        server.router().get("/ok", [](auto ctx) {
            ctx->response().status() = qb::http::status::OK;
            ctx->response().body()   = "ok";
            ctx->complete();
        });
        server.router().compile();
        const auto port = next_port();
        if (!server.listen(qb::io::uri(https_origin(port)), cert_path(), key_path()))
            std::_Exit(2);
        auto client = qb::http3::make_client(https_origin(port));
        client->set_verify_peer(false);
        bool answered = false;
        if (!client->push_request(qb::http::Request{qb::io::uri("/ok")}, [&](qb::http::Response) { answered = true; }))
            std::_Exit(3);
        if (!pump([&] { return answered; }))
            std::_Exit(4);
        probe->close_at_next_send_on = 3; // the deadline's GOAWAY, on the connection's control stream
        server.throw_on_close        = true;
        server.throw_non_std         = true;
        auto outcome                 = qb::http::drain_outcome::drained;
        int  reports                 = 0;
        static_cast<void>(server.drain(qb::duration::zero(), [&](qb::http::drain_outcome o) {
            outcome = o;
            ++reports;
        }));
        std::fprintf(stderr, "injected=%d hook=%d reported=%d deadline=%d\n", probe->injected, server.closes >= 1 ? 1 : 0, reports,
                     outcome == qb::http::drain_outcome::deadline ? 1 : 0);
        std::fflush(stderr);
        std::_Exit(0); // nothing torn down: the verdict is the line above
    };
    EXPECT_EXIT(in_the_child(), ::testing::ExitedWithCode(0), "injected=1 hook=1 reported=1 deadline=1");
}

/**
 * @test A graceful shutdown whose notice's send delivers a close the hook throws for still notices every connection
 * @brief Huly QB-1283, graceful_shutdown()'s form: called by the program, the notice of the first
 *        connection was the endpoint's outermost call, and what the documented on(connection_closed) threw under its
 *        send went on from the middle of the notices -- the next connection never noticed, the notice timer never
 *        armed: it was never sent its final GOAWAY, and never closed. graceful_shutdown() is one call of the server's
 *        endpoint now, which logs what it held. Two idle connections; the first notice's send delivers a close (CloseInjectingBackend); the
 *        other must close once its final GOAWAY is acknowledged. Run in a child process.
 */
TEST_F(Http3LoopbackTest, AGracefulShutdownWhoseNoticeDeliversAThrowingCloseHookStillNoticesEveryConnection) {
    GTEST_FLAG_SET(death_test_style, "threadsafe");
    const auto in_the_child = [] {
        using http3_abort_close_hook_test::AbortHookServer;
        AbortHookServer server;
        auto            backend = std::make_unique<http3_abort_close_hook_test::CloseInjectingBackend>();
        auto           *probe   = backend.get();
        server.set_backend(std::move(backend));
        server.router().get("/ok", [](auto ctx) {
            ctx->response().status() = qb::http::status::OK;
            ctx->response().body()   = "ok";
            ctx->complete();
        });
        server.router().compile();
        const auto port = next_port();
        if (!server.listen(qb::io::uri(https_origin(port)), cert_path(), key_path()))
            std::_Exit(2);
        auto first    = qb::http3::make_client(https_origin(port));
        auto second   = qb::http3::make_client(https_origin(port));
        int  answered = 0;
        for (auto *client : {first.get(), second.get()}) {
            client->set_verify_peer(false);
            if (!client->push_request(qb::http::Request{qb::io::uri("/ok")}, [&](qb::http::Response) { ++answered; }))
                std::_Exit(3);
        }
        if (!pump([&] { return answered == 2; }))
            std::_Exit(4);
        probe->close_at_next_send_on = 3; // the first notice's send, on its connection's control stream
        server.throw_on_close        = true;
        const bool threw             = [&] {
            try {
                server.graceful_shutdown();
            } catch (std::exception const &) {
                return true;
            }
            return false;
        }();
        // The connection whose close was delivered under its notice is the server's to forget; the other one must be
        // sent its final GOAWAY and close: one client at least sees its connection end.
        const bool closed = pump([&] { return !first->is_connected() || !second->is_connected(); }, 3s);
        std::fprintf(stderr, "threw=%d injected=%d closed=%d\n", threw ? 1 : 0, probe->injected, closed ? 1 : 0);
        std::fflush(stderr);
        std::_Exit(0); // nothing torn down: the verdict is the line above
    };
    EXPECT_EXIT(in_the_child(), ::testing::ExitedWithCode(0), "threw=0 injected=1 closed=1");
}

// ------------------------------------------------------------------------------------------------ a hook's lifetime
// What a context's hook does to its own server, from each place the HTTP/3 session runs a hook or a cancellation
// (Huly QB-1284): the hook runs to its end on a live context, in a live closure, under a live session; it hears each
// point once; its request's client hears one outcome. AddressSanitizer names a use after a free; the calls are counted.
namespace http3_hook_lifetime_test {

using http3_abort_close_hook_test::CloseInjectingBackend;
class Session;
using Server  = qb::http3::Server<Session>;
using Context = qb::http::Context<Session>;
using Point   = qb::http::HookPoint;

/// What the hook does to its server once it acts.
enum class Does { reads, closes_its_connection, closes_the_server, replaces_the_backend, drains_at_once, cancels_and_answers_again };
/// What the hook reads once it has done it: its context; what its closure captured; or nothing -- it returns, and
/// what reads then is the module's own code.
enum class After { reads_its_context, reads_its_closure, reads_nothing };
/// The call at which the hook acts: the one its case watches, or the last it hears, as its context ends.
enum class Acts { when_told, as_its_context_ends };

/// What a case reads of its hook. Declared before the server: the hook's closure refers to it.
struct Watch {
    std::string   calls;                            ///< every call the hook heard, by point, in order
    int           acted = 0;                        ///< the calls it acted at: one
    std::string   read;                             ///< what it read after it acted
    std::uint64_t connection                   = 0; ///< its request's connection and stream, read by its handler
    std::uint64_t stream                       = 0;
    int           answered                     = 0;     ///< the outcomes its request's client heard
    int           running                      = 0;     ///< the calls of the hook on the stack
    bool          session_ended_under_its_hook = false; ///< its session was destroyed while its hook ran
};

/// The session of every case below. It tells its case when it ends: a session destroyed while its request's hook runs
/// under one of its own functions is read by that function after the hook -- which AddressSanitizer does not name
/// while a context still refers to the session, the storage of both being one.
class Session : public qb::http3::use<Session>::session<Server> {
public:
    using Base = qb::http3::use<Session>::session<Server>;

    explicit Session(Server &server)
        : Base(server) {}
    ~Session() {
        if (watch != nullptr && watch->running > 0)
            watch->session_ended_under_its_hook = true;
    }

    Watch *watch = nullptr; ///< the case that watches the request of this session, once its handler ran
};

[[nodiscard]] char const *
tag(Point point) noexcept {
    switch (point) {
        case Point::PRE_ROUTING:
            return "routing;";
        case Point::PRE_HANDLER_EXECUTION:
            return "handler;";
        case Point::POST_HANDLER_EXECUTION:
            return "handled;";
        case Point::PRE_RESPONSE_SEND:
            return "send;";
        case Point::POST_RESPONSE_SEND:
            return "sent;";
        case Point::REQUEST_COMPLETE:
            return "complete;";
    }
    return "?;";
}

[[nodiscard]] char const *
name(Does does) noexcept {
    switch (does) {
        case Does::reads:
            return "Reads";
        case Does::closes_its_connection:
            return "ClosesItsConnection";
        case Does::closes_the_server:
            return "ClosesTheServer";
        case Does::replaces_the_backend:
            return "ReplacesTheBackend";
        case Does::drains_at_once:
            return "DrainsTheServerAtOnce";
        case Does::cancels_and_answers_again:
            return "CancelsAndAnswersAgain";
    }
    return "?";
}

/// The hook of every case below: it counts each call and, at its first call at @p at, does @p does to its server and
/// reads @p after. It keeps no reference to its context nor to its session: the module's own hold them, or nothing does.
[[nodiscard]] std::function<void(Context &, Point)>
watching(Server *server, Watch &watch, Point at, Does does, After after) {
    return [server, &watch, at, does, after](Context &ctx, Point point) {
        Watch      &seen = watch; // read from the closure before the hook acts: what it reads after is what its case says
        const After then = after;
        const struct Running {
            int &count;
            explicit Running(int &running) noexcept
                : count(running) {
                ++count;
            }
            ~Running() {
                --count;
            }
        } running(seen.running);
        seen.calls += tag(point);
        if (point != at || seen.acted++ != 0)
            return;
        switch (does) {
            case Does::reads:
                break;
            case Does::closes_its_connection:
                server->close_connection(seen.connection, NGHTTP3_H3_NO_ERROR, "closed by a hook of its request");
                break;
            case Does::closes_the_server:
                server->close();
                break;
            case Does::replaces_the_backend:
                server->set_backend(qb::io::quic::make_native_backend());
                break;
            case Does::drains_at_once:
                (void) server->drain(0s);
                break;
            case Does::cancels_and_answers_again:
                ctx.cancel("cancelled again by its hook");
                ctx.text("answered again by its hook");
                break;
        }
        if (then == After::reads_its_context)
            seen.read = std::string(ctx.request().uri().path());
        else if (then == After::reads_its_closure)
            seen.read = after == then ? "its closure" : "another's";
    };
}

/// The handler of a watched request: it reads where its request came from and registers the hook.
void
watch_from(Context &ctx, Watch &watch, std::function<void(Context &, Point)> hook) {
    const auto session = ctx.session();
    watch.connection   = session->connection_id();
    watch.stream       = session->id();
    session->watch     = &watch;
    ctx.add_lifecycle_hook(std::move(hook));
}

/// How the response of the watched request is told sent: under its own answer, made after its handler returned, on a
/// context the caller of that answer holds; or its FIN leaves in the drain of another request's answer -- the
/// transport refused its own send --, and the server is told at that drain's end, or from the catch of a second
/// refusal, the other answer's, on a context its session alone holds.
enum class Told { under_its_own_answer, at_the_drains_end, from_the_refusals_catch };

[[nodiscard]] char const *
name(Told told) noexcept {
    switch (told) {
        case Told::under_its_own_answer:
            return "UnderItsOwnAnswer";
        case Told::at_the_drains_end:
            return "AtTheDrainsEnd";
        case Told::from_the_refusals_catch:
            return "FromTheRefusalsCatch";
    }
    return "?";
}

/// How the watched request ends, each from a place the server cancels a session at: its client gives it up (real
/// packets: its stream's close, or its STOP_SENDING where that is heard first); its client's STOP_SENDING told at its
/// receipt (`dispatch(peer_stop_sending)`) and its client's reset of its half alone (`dispatch(stream_closed)`), both
/// delivered by the server's backend; its client leaves, or the program closes its connection
/// (`dispatch(connection_closed)`); the program replaces the backend (`end_generation()`).
enum class Ends {
    its_client_gives_it_up,
    its_stop_is_heard,
    its_stream_is_reset,
    its_client_leaves,
    its_connection_is_closed,
    its_generation_ends
};
/// Who holds the context of the watched request: its session alone, or the program too (its handler kept it).
enum class Holds { its_session_alone, the_program_too };

/// What the hook hears of a request cancelled at @p ends when it does @p does at its cancellation: the response a
/// cancelled request answers leaves, and is told sent, where its connection is still there and nobody asked its close.
[[nodiscard]] std::string
calls_of_a_cancelled_request(Ends ends, Does does, Acts acts) {
    const bool gone_at_the_cancellation =
        ends == Ends::its_client_leaves || ends == Ends::its_connection_is_closed || ends == Ends::its_generation_ends;
    const bool gone_by_the_hook = acts == Acts::when_told && does != Does::reads && does != Does::cancels_and_answers_again;
    return gone_at_the_cancellation || gone_by_the_hook ? "handled;send;complete;" : "handled;send;sent;complete;";
}

/// What attaching a context runs: the POST_RESPONSE_SEND hook of a response its handler answered whole, already handed
/// to the transport; or the cancellation of a request whose generation ended under its handler.
enum class Attached { answered_by_its_handler, cancelled_under_its_handler };

using ToldCase      = std::tuple<Told, Does, After, Acts>;
using CancelledCase = std::tuple<Ends, Does, Acts, Holds>;
using AttachedCase  = std::tuple<Attached, Does, Acts>;

[[nodiscard]] std::string
told_name(::testing::TestParamInfo<ToldCase> const &info) {
    const auto [told, does, after, acts] = info.param;
    return std::string(name(told)) + "_" + name(does)
           + (after == After::reads_its_context   ? "_ThenReadsItsContext"
              : after == After::reads_its_closure ? "_ThenReadsItsClosure"
                                                  : "_ThenReadsNothing")
           + (acts == Acts::when_told ? "" : "_AsItsContextEnds");
}

[[nodiscard]] char const *
name(Ends ends) noexcept {
    switch (ends) {
        case Ends::its_client_gives_it_up:
            return "ItsClientGivesItUp";
        case Ends::its_stop_is_heard:
            return "ItsStopIsHeard";
        case Ends::its_stream_is_reset:
            return "ItsStreamIsReset";
        case Ends::its_client_leaves:
            return "ItsClientLeaves";
        case Ends::its_connection_is_closed:
            return "ItsConnectionIsClosed";
        case Ends::its_generation_ends:
            return "ItsGenerationEnds";
    }
    return "?";
}

[[nodiscard]] std::string
cancelled_name(::testing::TestParamInfo<CancelledCase> const &info) {
    const auto [ends, does, acts, holds] = info.param;
    return std::string(name(ends)) + "_" + name(does) + (acts == Acts::when_told ? "" : "_AsItsContextEnds")
           + (holds == Holds::its_session_alone ? "" : "_HeldByTheProgram");
}

[[nodiscard]] std::string
attached_name(::testing::TestParamInfo<AttachedCase> const &info) {
    const auto [attached, does, acts] = info.param;
    return std::string(attached == Attached::answered_by_its_handler ? "AnsweredByItsHandler_" : "CancelledUnderItsHandler_") + name(does)
           + (acts == Acts::when_told ? "" : "_AsItsContextEnds");
}

const auto kEveryDeed = ::testing::Values(Does::reads, Does::closes_its_connection, Does::closes_the_server, Does::replaces_the_backend,
                                          Does::drains_at_once, Does::cancels_and_answers_again);

/// The cases of a response told sent under another's answer: each way it is told, each deed, each reading after it;
/// then each deed done as the context ends.
const auto kTold = ::testing::Combine(::testing::Values(Told::under_its_own_answer, Told::at_the_drains_end, Told::from_the_refusals_catch),
                                      kEveryDeed, ::testing::Values(After::reads_its_context, After::reads_its_closure, After::reads_nothing),
                                      ::testing::Values(Acts::when_told));
const auto kToldAtTheContextsEnd =
    ::testing::Combine(::testing::Values(Told::at_the_drains_end, Told::from_the_refusals_catch), kEveryDeed,
                       ::testing::Values(After::reads_its_context), ::testing::Values(Acts::as_its_context_ends));
/// The cases of a cancelled request: each place the server cancels a session at, each deed; each deed done as the
/// context ends, where its session is still in the server's map; and the contexts the program holds too.
const auto kCancelled =
    ::testing::Combine(::testing::Values(Ends::its_client_gives_it_up, Ends::its_stop_is_heard, Ends::its_stream_is_reset,
                                         Ends::its_client_leaves, Ends::its_connection_is_closed, Ends::its_generation_ends),
                       kEveryDeed, ::testing::Values(Acts::when_told), ::testing::Values(Holds::its_session_alone));
const auto kCancelledAtTheContextsEnd =
    ::testing::Combine(::testing::Values(Ends::its_stop_is_heard, Ends::its_stream_is_reset), kEveryDeed,
                       ::testing::Values(Acts::as_its_context_ends), ::testing::Values(Holds::its_session_alone));
const auto kCancelledHeldByTheProgram = ::testing::Combine(::testing::Values(Ends::its_stop_is_heard, Ends::its_stream_is_reset),
                                                           ::testing::Values(Does::reads, Does::replaces_the_backend, Does::closes_the_server),
                                                           ::testing::Values(Acts::when_told), ::testing::Values(Holds::the_program_too));
/// The cases of an attached context: both things the attach runs, each deed, when told and as the context ends.
const auto kAttached = ::testing::Combine(::testing::Values(Attached::answered_by_its_handler, Attached::cancelled_under_its_handler),
                                          kEveryDeed, ::testing::Values(Acts::when_told, Acts::as_its_context_ends));

} // namespace http3_hook_lifetime_test

/// The loopback fixture, with a watched request ended each way the server's session runs a hook or a cancellation.
class Http3HookLifetimeTest : public Http3LoopbackTest {
protected:
    using Server                = http3_hook_lifetime_test::Server;
    using Context               = http3_hook_lifetime_test::Context;
    using Point                 = http3_hook_lifetime_test::Point;
    using Watch                 = http3_hook_lifetime_test::Watch;
    using Does                  = http3_hook_lifetime_test::Does;
    using After                 = http3_hook_lifetime_test::After;
    using Acts                  = http3_hook_lifetime_test::Acts;
    using Told                  = http3_hook_lifetime_test::Told;
    using Ends                  = http3_hook_lifetime_test::Ends;
    using Holds                 = http3_hook_lifetime_test::Holds;
    using Attached              = http3_hook_lifetime_test::Attached;
    using CloseInjectingBackend = http3_abort_close_hook_test::CloseInjectingBackend;

    /// A request answered whole whose send the transport refuses, told sent under another request's answer: its
    /// POST_RESPONSE_SEND hook runs there (`mark_response_sent()`), its context held by its session alone, its session by
    /// the server's map alone, no call of the endpoint but the other answer's on the stack.
    static void
    told_sent_under_another_answer(Told told, Does does, After after, Acts acts) {
        Watch                    watch;
        int                      answered_other = 0;
        std::shared_ptr<Context> held, other;
        auto                     server  = qb::http3::make_server<http3_hook_lifetime_test::Session>();
        auto *const              srv     = server.get();
        auto                     backend = std::make_unique<CloseInjectingBackend>();
        auto *const              probe   = backend.get();
        server->set_backend(std::move(backend));
        const Point at = acts == Acts::when_told ? Point::POST_RESPONSE_SEND : Point::REQUEST_COMPLETE;
        server->router().get("/watched", [&, at](auto ctx) {
            watch_from(*ctx, watch, watching(srv, watch, at, does, after));
            held = ctx;
        });
        server->router().get("/other", [&other](auto ctx) { other = ctx; });
        server->router().compile();
        const auto port = next_port();
        ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
        auto client = qb::http3::make_client(https_origin(port));
        client->set_verify_peer(false);
        client->set_auto_reconnect(false);
        client->set_request_timeout(30s); // past every bound below: a client that waits is the failure, not its timeout
        ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/watched")}, [&watch](qb::http::Response) { ++watch.answered; }));
        ASSERT_TRUE(
            client->push_request(qb::http::Request{qb::io::uri("/other")}, [&answered_other](qb::http::Response) { ++answered_other; }));
        ASSERT_TRUE(pump([&] { return held != nullptr && other != nullptr; }));

        // The watched request is answered from the case's own turn -- no transport event under it. Told under its own
        // answer: its response leaves in that drain, and its hook runs there. Told under another's: the transport
        // refuses its send, and its response waits whole in the engine, its handler's reference let go.
        const auto other_stream = other->session()->id();
        if (told != Told::under_its_own_answer)
            probe->refuse_next_send_on = watch.stream;
        std::exchange(held, nullptr)->text("watched, answered whole");
        if (told != Told::under_its_own_answer) {
            ASSERT_EQ(probe->refuse_next_send_on, CloseInjectingBackend::kNoStream) << "the case proves nothing: no send was refused";
            ASSERT_EQ(watch.calls, "handled;send;") << "the case proves nothing: the response was told sent by its own answer";

            // The other request's answer, from the case's own turn too: its drain hands the watched response, FIN
            // included; its own send is refused where the case tells from the catch. The hook that replaces the
            // backend destroys the one that refuses: its mark is not read after it.
            if (told == Told::from_the_refusals_catch)
                probe->refuse_next_send_on = other_stream;
            std::exchange(other, nullptr)->text("the other, answered whole");
            if (does != Does::replaces_the_backend) {
                ASSERT_EQ(probe->refuse_next_send_on, CloseInjectingBackend::kNoStream)
                    << "the case proves nothing: the other answer's send was not refused";
            }
        }
        std::cout << "[hook lifetime] told sent " << name(told) << ", the hook " << name(does)
                  << (acts == Acts::when_told ? "" : " as its context ends") << ": calls \"" << watch.calls << "\", acted " << watch.acted
                  << ", read \"" << watch.read << "\"" << std::endl;
        EXPECT_EQ(watch.acted, 1) << "the hook did not run under the answer its case names";
        if (acts == Acts::when_told) { // as its context ends, the session's function reads nothing more of the session
            EXPECT_FALSE(watch.session_ended_under_its_hook) << "the session ended under the hook its own function runs";
        }
        EXPECT_EQ(watch.read, after == After::reads_its_context ? "/watched" : after == After::reads_its_closure ? "its closure" : "");
        EXPECT_EQ(watch.calls, "handled;send;sent;complete;") << "a point was told twice, or never";

        // Both answers arrive where nothing was refused a second time and the hook ended nothing; elsewhere the
        // client's own end tells what its connection's end, or nobody, told.
        const bool ended_nothing = does == Does::reads || does == Does::cancels_and_answers_again;
        if (other != nullptr && ended_nothing)
            std::exchange(other, nullptr)->text("the other, answered whole");
        other.reset(); // cancelled with its connection where the hook ended it: its handler's reference goes unanswered
        if (told != Told::from_the_refusals_catch && ended_nothing) {
            EXPECT_TRUE(pump([&] { return watch.answered == 1 && answered_other == 1; }));
        }
        client->disconnect();
        server->close();
        EXPECT_EQ(watch.answered, 1) << "the watched request's client heard " << watch.answered << " outcomes";
        EXPECT_EQ(answered_other, 1) << "the other request's client heard " << answered_other << " outcomes";
        EXPECT_EQ(watch.calls, "handled;send;sent;complete;");
    }

    /// A request in flight, cancelled by the server's session (`cancel_context()`): the cancellation runs the request's
    /// hooks -- POST_HANDLER_EXECUTION first --, and the context ends there when its session held it alone.
    static void
    cancelled_under_its_hook(Ends ends, Does does, Acts acts, Holds holds) {
        Watch                    watch;
        int                      routed = 0;
        std::shared_ptr<Context> held;
        auto                     server = qb::http3::make_server<http3_hook_lifetime_test::Session>();
        auto *const              srv    = server.get();
        CloseInjectingBackend   *probe  = nullptr;
        if (ends == Ends::its_stop_is_heard || ends == Ends::its_stream_is_reset) {
            auto backend = std::make_unique<CloseInjectingBackend>();
            probe        = backend.get();
            server->set_backend(std::move(backend));
        }
        const Point at = acts == Acts::when_told ? Point::POST_HANDLER_EXECUTION : Point::REQUEST_COMPLETE;
        server->router().get("/watched", [&, at](auto ctx) {
            ++routed;
            watch_from(*ctx, watch, watching(srv, watch, at, does, After::reads_its_context));
            if (holds == Holds::the_program_too)
                held = ctx;
        });
        server->router().compile();
        const auto port = next_port();
        ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
        auto client = qb::http3::make_client(https_origin(port));
        client->set_verify_peer(false);
        client->set_auto_reconnect(false);
        client->set_request_timeout(30s); // past every bound below: a client that waits is the failure, not its timeout
        const auto id =
            client->push_request_with_id(qb::http::Request{qb::io::uri("/watched")}, [&watch](qb::http::Response) { ++watch.answered; });
        ASSERT_NE(id, 0u);
        ASSERT_TRUE(pump([&] { return routed == 1; }));
        ASSERT_EQ(watch.calls, "") << "the case proves nothing: the hook ran before the cancellation";

        switch (ends) {
            case Ends::its_client_gives_it_up:
                ASSERT_TRUE(client->cancel_request(id));
                break;
            case Ends::its_stop_is_heard:
                probe->inject_stop(watch.stream);
                server->poll(); // delivered by a drain of the server's own, now
                break;
            case Ends::its_stream_is_reset:
                probe->inject_half_reset(watch.stream);
                server->poll(); // delivered by a drain of the server's own, now
                break;
            case Ends::its_client_leaves:
                client->disconnect();
                break;
            case Ends::its_connection_is_closed: // from the case's own turn: the close is told inside the call
                server->close_connection(watch.connection, NGHTTP3_H3_NO_ERROR, "closed by the case");
                break;
            case Ends::its_generation_ends: // from the case's own turn too
                server->set_backend(qb::io::quic::make_native_backend());
                break;
        }
        ASSERT_TRUE(pump([&] { return watch.calls.find("handled;") != std::string::npos; })) << "the request was never cancelled";
        if (holds == Holds::the_program_too) {
            ASSERT_NE(held, nullptr);
            EXPECT_TRUE(held->is_cancelled());
            held.reset(); // the program lets go: the context ends here
        }
        std::cout << "[hook lifetime] cancelled as " << name(ends) << ", the hook " << name(does)
                  << (acts == Acts::when_told ? "" : " as its context ends") << (holds == Holds::the_program_too ? ", held by the program" : "")
                  << ": calls \"" << watch.calls << "\", acted " << watch.acted << ", read \"" << watch.read << "\"" << std::endl;
        EXPECT_EQ(watch.acted, 1) << "the hook did not act";
        EXPECT_FALSE(watch.session_ended_under_its_hook) << "the session ended under the hook its own function runs";
        EXPECT_EQ(watch.read, "/watched");
        EXPECT_EQ(watch.calls, calls_of_a_cancelled_request(ends, does, acts)) << "a point was told twice, or never";

        client->disconnect(); // what nobody told its request, its own end tells
        server->close();
        EXPECT_EQ(watch.answered, 1) << "the request's client heard " << watch.answered << " outcomes";
        EXPECT_EQ(watch.calls, calls_of_a_cancelled_request(ends, does, acts));
    }

    /// A context attached once its request was routed (`attach_context()`, under the read of the request): the hook runs
    /// there on a context and a session the server's call holds.
    static void
    attached_under_its_hook(Attached attached, Does does, Acts acts) {
        Watch       watch;
        auto        server = qb::http3::make_server<http3_hook_lifetime_test::Session>();
        auto *const srv    = server.get();
        const Point at     = acts == Acts::as_its_context_ends               ? Point::REQUEST_COMPLETE
                             : attached == Attached::answered_by_its_handler ? Point::POST_RESPONSE_SEND
                                                                             : Point::POST_HANDLER_EXECUTION;
        server->router().get("/watched", [&, at](auto ctx) {
            watch_from(*ctx, watch, watching(srv, watch, at, does, After::reads_its_context));
            if (attached == Attached::answered_by_its_handler)
                ctx->text("watched, answered whole by its handler");
            else
                srv->set_backend(qb::io::quic::make_native_backend()); // its generation ends under its handler, which answers nothing
        });
        server->router().compile();
        const auto port = next_port();
        ASSERT_TRUE(server->listen(qb::io::uri(https_origin(port)), cert_path(), key_path()));
        auto client = qb::http3::make_client(https_origin(port));
        client->set_verify_peer(false);
        client->set_auto_reconnect(false);
        client->set_request_timeout(30s);
        ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/watched")}, [&watch](qb::http::Response) { ++watch.answered; }));
        ASSERT_TRUE(pump([&] { return watch.calls.find("complete;") != std::string::npos; }))
            << "the request never ended: calls \"" << watch.calls << "\"";
        const std::string expected = attached == Attached::answered_by_its_handler ? "handled;send;sent;complete;" : "handled;send;complete;";
        std::cout << "[hook lifetime] attached " << (attached == Attached::answered_by_its_handler ? "answered" : "cancelled") << ", the hook "
                  << name(does) << (acts == Acts::when_told ? "" : " as its context ends") << ": calls \"" << watch.calls << "\", acted "
                  << watch.acted << ", read \"" << watch.read << "\"" << std::endl;
        EXPECT_EQ(watch.acted, 1) << "the hook did not act";
        EXPECT_FALSE(watch.session_ended_under_its_hook) << "the session ended under the hook its own function runs";
        EXPECT_EQ(watch.read, "/watched");
        EXPECT_EQ(watch.calls, expected) << "a point was told twice, or never";

        if (attached == Attached::answered_by_its_handler && acts == Acts::when_told
            && (does == Does::reads || does == Does::cancels_and_answers_again)) {
            EXPECT_TRUE(pump([&] { return watch.answered == 1; }));
        }
        client->disconnect(); // what nobody told its request, its own end tells
        server->close();
        EXPECT_EQ(watch.answered, 1) << "the request's client heard " << watch.answered << " outcomes";
        EXPECT_EQ(watch.calls, expected);
    }
};

class Http3HookToldSent
    : public Http3HookLifetimeTest
    , public ::testing::WithParamInterface<http3_hook_lifetime_test::ToldCase> {};
class Http3HookCancelled
    : public Http3HookLifetimeTest
    , public ::testing::WithParamInterface<http3_hook_lifetime_test::CancelledCase> {};
class Http3HookAttached
    : public Http3HookLifetimeTest
    , public ::testing::WithParamInterface<http3_hook_lifetime_test::AttachedCase> {};

// A response told sent under another request's answer: the hook of its request runs to its end on a live context.
TEST_P(Http3HookToldSent, ItsHookRunsToItsEndOnALiveContextUnderALiveSession) {
    const auto [told, does, after, acts] = GetParam();
    told_sent_under_another_answer(told, does, after, acts);
}
INSTANTIATE_TEST_SUITE_P(Whole, Http3HookToldSent, http3_hook_lifetime_test::kTold, http3_hook_lifetime_test::told_name);
INSTANTIATE_TEST_SUITE_P(AtTheContextsEnd, Http3HookToldSent, http3_hook_lifetime_test::kToldAtTheContextsEnd,
                         http3_hook_lifetime_test::told_name);

// A request the server cancels: the hook its cancellation runs goes to its end on a live context.
TEST_P(Http3HookCancelled, ItsHookRunsToItsEndOnALiveContextUnderALiveSession) {
    const auto [ends, does, acts, holds] = GetParam();
    cancelled_under_its_hook(ends, does, acts, holds);
}
INSTANTIATE_TEST_SUITE_P(Whole, Http3HookCancelled, http3_hook_lifetime_test::kCancelled, http3_hook_lifetime_test::cancelled_name);
INSTANTIATE_TEST_SUITE_P(AtTheContextsEnd, Http3HookCancelled, http3_hook_lifetime_test::kCancelledAtTheContextsEnd,
                         http3_hook_lifetime_test::cancelled_name);
INSTANTIATE_TEST_SUITE_P(HeldByTheProgram, Http3HookCancelled, http3_hook_lifetime_test::kCancelledHeldByTheProgram,
                         http3_hook_lifetime_test::cancelled_name);

// A context attached once its request was routed: the hook that call runs goes to its end on a live context.
TEST_P(Http3HookAttached, ItsHookRunsToItsEndOnALiveContextUnderALiveSession) {
    const auto [attached, does, acts] = GetParam();
    attached_under_its_hook(attached, does, acts);
}
INSTANTIATE_TEST_SUITE_P(Whole, Http3HookAttached, http3_hook_lifetime_test::kAttached, http3_hook_lifetime_test::attached_name);
