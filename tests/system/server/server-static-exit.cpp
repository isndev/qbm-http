/**
 * @file qbm/http/tests/system/server/server-static-exit.cpp
 * @brief `std::exit()` from a server's own callbacks exits: the server -- static, or owned by a static
 *        `std::unique_ptr` -- is destroyed by the program's end under frames that never resume (Huly QB-1284).
 *
 * The servers' contract: a server is not destroyed from inside its own handlers, hooks, middleware, cancel or
 * completion callbacks -- what happens then is undefined, as in 3.3.0 --, and `std::exit()` from any of them is legal.
 * These cases hold the legal half. Each is a CHILD process (a death test, re-executed) whose `atexit` handler,
 * registered before the server is made, writes one line: the process must end with code 0 and that line, the server
 * destroyed before it by the program's end. The HTTP/3 server from a route handler, a middleware, a cancel callback (a
 * client gone mid-request) and a POST_RESPONSE_SEND hook -- the direct call the session and the engine make when a
 * response's FIN left --, static and owned by a static `std::unique_ptr`; the HTTP/1.1 and the HTTP/2 servers from a
 * route handler, so the three are held alike.
 *
 * Platforms: compiled wherever the module builds with TLS (Linux, macOS, Windows), registered `REQUIRES ssl live`, the
 * HTTP/3 cases where the module builds HTTP/3 (`QBM_HTTP_HAS_HTTP3`). Death tests re-executed (threadsafe style), on
 * every platform gtest runs them. A child changes nothing of the parent: no descriptor, signal disposition or working
 * directory is left behind by a case.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>

#include <gtest/gtest.h>

#include "../../shared/loopback_server.h"
#include "../../shared/ssl_test_resource.h"

#include <qb/io/tcp/socket.h>
#include <qbm/http/2/client.h>
#include <qbm/http/2/http2.h>
#include <qbm/http/http.h>
#ifdef QBM_HTTP_HAS_HTTP3
#include <qbm/http/3/client.h>
#include <qbm/http/3/http3.h>
#endif

using namespace std::chrono_literals;

namespace server_static_exit_test {

enum class owner { static_server, static_unique_ptr };
enum class where { handler, middleware, cancel, post_response_send };

/// The line the child's atexit handler writes: the program's end came, the server destroyed before it.
constexpr char const *k_reached = "the program ended and its atexit handler ran";

inline void
judge() {
    std::fputs(k_reached, stderr);
    std::fputs("\n", stderr);
}

/// Set once a cancel case's request is held by the middleware: the client may go.
inline bool g_held = false;

/// A middleware that exits from its process() or, holding the request, from its cancel().
template <typename Session>
class Exiting final : public qb::http::IMiddleware<Session> {
    bool                                        _on_cancel;
    std::shared_ptr<qb::http::Context<Session>> _held;

public:
    explicit Exiting(bool const on_cancel)
        : _on_cancel(on_cancel) {}
    void
    process(std::shared_ptr<qb::http::Context<Session>> ctx) override {
        if (!_on_cancel)
            std::exit(0);
        _held  = std::move(ctx); // answered by no one: in flight until its client goes
        g_held = true;
    }
    std::string
    name() const override {
        return "Exiting";
    }
    void
    cancel() noexcept override {
        std::exit(0);
    }
};

template <typename Session, typename Server>
void
wire(Server &server, where const w) {
    using Ctx  = qb::http::Context<Session>;
    auto group = server.router().group("/x");
    if (w == where::middleware || w == where::cancel)
        group->use(std::make_shared<Exiting<Session>>(w == where::cancel));
    if (w == where::post_response_send)
        server.router().add_lifecycle_hook([](auto &, qb::http::HookPoint const point) {
            if (point == qb::http::HookPoint::POST_RESPONSE_SEND)
                std::exit(0);
        });
    group->get("/go", [w](std::shared_ptr<Ctx> ctx) {
        if (w == where::handler)
            std::exit(0);
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = "ok";
        ctx->complete();
    });
    server.router().compile();
}

/// The server, made where @p o says: a function-local static, or owned by a static std::unique_ptr.
template <typename Server>
Server &
make(owner const o) {
    if (o == owner::static_server) {
        static Server server;
        return server;
    }
    static std::unique_ptr<Server> owned;
    owned = std::make_unique<Server>();
    return *owned;
}

/// The loop, until the process ends -- or 10 s: the callback never exited, and the child says so with code 7.
template <typename Pred>
[[noreturn]] void
pump_until_exit(Pred &&on_turn) {
    const auto end = std::chrono::steady_clock::now() + 10s;
    while (std::chrono::steady_clock::now() < end) {
        qb::io::async::run(EVRUN_NOWAIT);
        on_turn();
    }
    std::fputs("[exit] the callback never exited\n", stderr);
    std::exit(7);
}

#ifdef QBM_HTTP_HAS_HTTP3
[[noreturn]] inline void
run_http3(owner const o, where const w) {
    std::atexit(judge);
    qb::io::async::init();
    auto &server = make<qb::http3::Server<>>(o);
    wire<qb::http3::DefaultSession>(server, w);
    const auto        port   = qb::http::test::ephemeral_udp_port();
    const std::string origin = "https://127.0.0.1:" + std::to_string(port);
    if (!server.listen(qb::io::uri(origin), qb::http::test::ssl_cert_path(), qb::http::test::ssl_key_path()))
        std::exit(5);
    auto client = std::make_shared<qb::http3::Client>(origin);
    client->set_verify_peer(false);
    client->push_request(qb::http::Request{qb::io::uri(origin + "/x/go")}, [](qb::http::Response) {});
    bool gone = false;
    pump_until_exit([&] {
        if (w == where::cancel && g_held && !gone) {
            gone = true;
            client->disconnect(); // the client goes mid-request: the server cancels it
        }
    });
}
#endif

[[noreturn]] inline void
run_http1(owner const o) {
    std::atexit(judge);
    qb::io::async::init();
    auto &server = make<qb::http::Server<>>(o);
    wire<qb::http::DefaultSession>(server, where::handler);
    if (server.transport().listen_v4(0, "127.0.0.1") != 0)
        std::exit(5);
    server.start();
    const auto          port = server.transport().local_endpoint().port();
    qb::io::tcp::socket sock;
    if (sock.connect_v4("127.0.0.1", port) != 0)
        std::exit(6);
    const std::string request = "GET /x/go HTTP/1.1\r\nHost: localhost\r\n\r\n";
    if (sock.write(request.data(), request.size()) != static_cast<int>(request.size()))
        std::exit(6);
    pump_until_exit([] {});
}

[[noreturn]] inline void
run_http2(owner const o) {
    std::atexit(judge);
    qb::io::async::init();
    auto &server = make<qb::http2::Server<>>(o);
    wire<qb::http2::DefaultSession>(server, where::handler);
    server.transport().init(
        qb::io::ssl::Context::server(qb::http::test::ssl_cert_path().string(), qb::http::test::ssl_key_path().string()).alpn({"h2"}));
    if (server.transport().listen_v4(0, "127.0.0.1") != 0)
        std::exit(5);
    server.start();
    auto client = qb::http2::make_client("https://localhost:" + std::to_string(server.transport().local_endpoint().port()));
    client->set_verify_peer(false);
    client->push_request(qb::http::Request{qb::http::method::GET, qb::io::uri("/x/go")}, [](auto) {});
    pump_until_exit([] {});
}

} // namespace server_static_exit_test

class ServerStaticExitDeathTest : public ::testing::Test {
protected:
    void
    SetUp() override {
        GTEST_FLAG_SET(death_test_style, "threadsafe");
        ASSERT_TRUE(qb::http::test::certs_available());
    }
};

using server_static_exit_test::k_reached;
using server_static_exit_test::owner;
using server_static_exit_test::where;

#ifdef QBM_HTTP_HAS_HTTP3
TEST_F(ServerStaticExitDeathTest, Http3FromARouteHandler) {
    EXPECT_EXIT(server_static_exit_test::run_http3(owner::static_server, where::handler), ::testing::ExitedWithCode(0), k_reached);
    EXPECT_EXIT(server_static_exit_test::run_http3(owner::static_unique_ptr, where::handler), ::testing::ExitedWithCode(0), k_reached);
}
TEST_F(ServerStaticExitDeathTest, Http3FromAMiddleware) {
    EXPECT_EXIT(server_static_exit_test::run_http3(owner::static_server, where::middleware), ::testing::ExitedWithCode(0), k_reached);
    EXPECT_EXIT(server_static_exit_test::run_http3(owner::static_unique_ptr, where::middleware), ::testing::ExitedWithCode(0), k_reached);
}
TEST_F(ServerStaticExitDeathTest, Http3FromACancelCallbackOfAClientGoneMidRequest) {
    EXPECT_EXIT(server_static_exit_test::run_http3(owner::static_server, where::cancel), ::testing::ExitedWithCode(0), k_reached);
    EXPECT_EXIT(server_static_exit_test::run_http3(owner::static_unique_ptr, where::cancel), ::testing::ExitedWithCode(0), k_reached);
}
TEST_F(ServerStaticExitDeathTest, Http3FromAPostResponseSendHook) {
    EXPECT_EXIT(server_static_exit_test::run_http3(owner::static_server, where::post_response_send), ::testing::ExitedWithCode(0), k_reached);
    EXPECT_EXIT(server_static_exit_test::run_http3(owner::static_unique_ptr, where::post_response_send), ::testing::ExitedWithCode(0),
                k_reached);
}
#endif

TEST_F(ServerStaticExitDeathTest, Http1FromARouteHandler) {
    EXPECT_EXIT(server_static_exit_test::run_http1(owner::static_server), ::testing::ExitedWithCode(0), k_reached);
}

TEST_F(ServerStaticExitDeathTest, Http2FromARouteHandler) {
    EXPECT_EXIT(server_static_exit_test::run_http2(owner::static_server), ::testing::ExitedWithCode(0), k_reached);
}
