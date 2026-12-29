/**
 * @file qbm/http/tests/system/server/routing-throws.cpp
 * @brief What throws while a request is routed ends that request alone, on the module's own servers (Huly QB-1284).
 *
 * Routing runs from functions of the protocols that are noexcept. Before a handler is called it copies each hook of the
 * router into the request's context: the copy constructor of a program's callable may throw, and an allocation may be
 * refused. The request is answered by a failure, once; on HTTP/2 and HTTP/3 the others of its connection go on, on
 * HTTP/1.1 the connection closes; the next request is served. The binary replaces the global operator new, so it shares
 * its binary with no other test.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <gtest/gtest.h>

#include <cstddef>
#include <functional>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "../../shared/context_server.h"
#include "qb_test_global_allocation.h" // qb's tests/shared: the twenty global allocation forms, replaced

#if defined(_ITERATOR_DEBUG_LEVEL) && _ITERATOR_DEBUG_LEVEL > 0
#define QBM_ROUTING_ALLOC_SKIP_IN_MSVC_DEBUG() \
    GTEST_SKIP() << "MSVC's debug STL allocates a container proxy in noexcept moves: an injected failure there terminates in the library"
#else
#define QBM_ROUTING_ALLOC_SKIP_IN_MSVC_DEBUG() static_cast<void>(0)
#endif

namespace routing_throws_test {

using namespace qb::http::test::context_server;
using qb::http::HookPoint;

/// 0: every allocation of this thread succeeds. k > 0: the k-th from now throws std::bad_alloc, and the next ones succeed.
thread_local std::size_t t_fail_in = 0;
thread_local bool        t_fired   = false;
/// Set: the next allocation that is a whole number of requests, a queue's, is the one refused.
thread_local bool t_no_request = false;

/// A hook whose copies run code of the program.
struct Hook {
    std::function<void()> const *at_copy;
    explicit Hook(std::function<void()> const *const act) noexcept
        : at_copy(act) {}
    Hook(Hook const &other)
        : at_copy(other.at_copy) {
        if (*at_copy)
            (*at_copy)();
    }
    Hook(Hook &&) noexcept = default;
    template <typename Ctx>
    void
    operator()(Ctx &, HookPoint) const {}
};

template <typename Protocol>
class RoutingThrows : public ::testing::Test {
protected:
    using Session                     = typename Protocol::Session;
    using Ctx                         = qb::http::Context<Session>;
    static constexpr bool multiplexed = !std::is_same_v<typename Protocol::Client, qb::http1::Client>;

    std::function<void()>                      at_copy;
    std::shared_ptr<Ctx>                       kept;
    std::unique_ptr<typename Protocol::Server> server;
    std::shared_ptr<typename Protocol::Client> client;
    std::string                                origin;

    void
    SetUp() override {
        qb::io::async::init();
        ASSERT_TRUE(qb::http::test::certs_available());
        server = std::make_unique<typename Protocol::Server>();
        server->router().add_lifecycle_hook(Hook(&at_copy));
        server->router().get("/hold", [this](std::shared_ptr<Ctx> ctx) { kept = std::move(ctx); });
        server->router().get("/ping", [](std::shared_ptr<Ctx> ctx) {
            t_fail_in = 0; // routed: what the answer asks for is granted
            ctx->complete();
        });
        server->router().set_not_found_handler([](std::shared_ptr<Ctx> ctx) {
            t_fail_in                = 0;
            ctx->response().status() = qb::http::status::NOT_FOUND;
            ctx->complete();
        });
        server->router().compile();
        origin = Protocol::listen(*server);
        client = std::make_shared<typename Protocol::Client>(origin);
        client->set_verify_peer(false);
    }
    void
    TearDown() override {
        kept.reset();
        client.reset();
        server.reset();
        for (int turn = 0; turn < 20; ++turn)
            qb::io::async::run(EVRUN_NOWAIT);
    }

    void
    ask(char const *const path, std::vector<int> &heard) {
        if constexpr (!multiplexed)
            client->disconnect(); // a connection of its own: the server may be closing the one before
        ASSERT_TRUE(
            client->push_request(qb::http::Request{qb::http::method::GET, qb::io::uri(origin + path)},
                                 [&heard](qb::http::Response const &answer) { heard.push_back(static_cast<int>(answer.status().code())); }));
    }

    /// One request whose routing runs @p act at the copy of the hook, another one in flight on its connection where the
    /// protocol has several; then one more. Returns what the first was answered.
    int
    route_with(std::function<void()> act, char const *const path = "/ping") {
        std::vector<int> held, asked, next;
        if constexpr (multiplexed) {
            ask("/hold", held);
            EXPECT_TRUE(pump([this] { return kept != nullptr; }));
        }
        at_copy = std::move(act);
        ask(path, asked);
        EXPECT_TRUE(pump([&] { return !asked.empty(); }));
        t_fail_in = 0;
        at_copy   = nullptr;
        if constexpr (multiplexed) {
            if (kept) {
                EXPECT_FALSE(kept->is_cancelled()) << "the connection ended with the request";
                kept->complete();
                kept.reset();
            }
            EXPECT_TRUE(pump([&] { return !held.empty(); }));
            EXPECT_EQ(held, std::vector<int>{200});
        }
        ask("/ping", next);
        EXPECT_TRUE(pump([&] { return !next.empty(); }));
        EXPECT_EQ(next, std::vector<int>{200});
        EXPECT_EQ(asked.size(), 1u);
        return asked.empty() ? 0 : asked.front();
    }
};
#if defined(QBM_HTTP_HAS_HTTP3)
using Servers = ::testing::Types<Http1, Http1OnHttp2, Http2, Http3>;
#else
using Servers = ::testing::Types<Http1, Http1OnHttp2, Http2>;
#endif
TYPED_TEST_SUITE(RoutingThrows, Servers, Names);

} // namespace routing_throws_test

bool
qb::test::global_allocation::admit(std::size_t const size) noexcept {
    using namespace routing_throws_test;
    if (t_no_request && size % sizeof(qb::http::Request) == 0) {
        t_no_request = false;
        return false;
    }
    return t_fail_in == 0 || --t_fail_in != 0 || (t_fired = true, false);
}

using namespace routing_throws_test;

TYPED_TEST(RoutingThrows, TheCopyOfAHookEndsItsRequestAlone) {
    EXPECT_GE(this->route_with([] { throw std::runtime_error("the copy of a hook"); }), 500);
    EXPECT_GE(this->route_with([] { throw 1; }), 500);
}

// Each allocation from the copy of the hook to the handler, refused in turn.
TYPED_TEST(RoutingThrows, AnAllocationRefusedEndsItsRequestAlone) {
    QBM_ROUTING_ALLOC_SKIP_IN_MSVC_DEBUG();
    for (auto const &[path, status] : {std::pair{"/ping", 200}, {"/none", 404}}) {
        int refused = 0;
        for (std::size_t nth = 1;; ++nth) {
            SCOPED_TRACE(std::string(path) + ", allocation " + std::to_string(nth));
            ASSERT_LT(nth, 100u) << "no end to the allocations of one routing";
            t_fired           = false;
            const auto answer = this->route_with(
                [nth, first = true]() mutable {
                    if (std::exchange(first, false))
                        t_fail_in = nth;
                },
                path);
            if (this->HasFatalFailure())
                return;
            if (!t_fired) {
                EXPECT_EQ(answer, status);
                break;
            }
            ++refused;
            // refused inside a hook or a handler's adapter, it is contained there
            EXPECT_TRUE(answer == status || answer >= 500) << answer;
        }
        EXPECT_GT(refused, 0);
    }
}

// A request received behind the one being answered waits in its session, which asks for memory to keep it.
TEST(RoutingThrowsPipelined, ARequestThatCannotWaitClosesItsConnection) {
    QBM_ROUTING_ALLOC_SKIP_IN_MSVC_DEBUG();
    using Ctx = qb::http::Context<Http1::Session>;
    qb::io::async::init();
    std::shared_ptr<Ctx> kept;
    int                  served = 0;
    Http1::Server        server;
    server.router().get("/hold", [&](std::shared_ptr<Ctx> ctx) { kept = std::move(ctx); });
    server.router().get("/ping", [&](std::shared_ptr<Ctx> ctx) {
        ++served;
        ctx->complete();
    });
    server.router().compile();
    const auto port = qb::io::uri(Http1::listen(server)).u_port();

    qb::io::tcp::socket peer;
    ASSERT_EQ(peer.connect_v4("127.0.0.1", port), 0);
    ASSERT_EQ(peer.set_nonblocking(true), 0);
    const std::string held = "GET /hold HTTP/1.1\r\nHost: a\r\n\r\n", behind = "GET /ping HTTP/1.1\r\nHost: a\r\n\r\n";
    ASSERT_EQ(peer.write(held.data(), held.size()), static_cast<int>(held.size()));
    ASSERT_TRUE(pump([&] { return kept != nullptr; }));

    bool closed = false;
    for (int sent = 0; sent < 64 && !closed; ++sent) { // a queue asks for memory now and then
        t_no_request = true;
        ASSERT_GT(peer.write(behind.data(), behind.size()), 0);
        static_cast<void>(pump([&] { return closed = server.sessions().empty(); }, 20ms));
    }
    t_no_request = false;
    EXPECT_TRUE(closed);
    kept->complete(); // to nobody
    kept.reset();
    EXPECT_EQ(served, 0);
}
