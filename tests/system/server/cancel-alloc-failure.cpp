/**
 * @file qbm/http/tests/system/server/cancel-alloc-failure.cpp
 * @brief A cancellation cancels when there is no memory for its reason, on the module's own servers (Huly QB-1284).
 *
 * `cancel()` and what the sessions end a context by are noexcept: an allocation refused there ended the process. Each of
 * the allocations of such a call is refused in turn: the request ends cancelled, its hooks and its observers are told once,
 * and its reason reads whole, or present and empty. The binary replaces the global operator new, so it shares its binary
 * with no other test.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <gtest/gtest.h>

#include <cstddef>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "../../shared/context_server.h"
#include "qb_test_global_allocation.h" // qb's tests/shared: the twenty global allocation forms, replaced

// MSVC's debug STL allocates a container proxy in noexcept moves: an injected failure there terminates in the library.
#if defined(_ITERATOR_DEBUG_LEVEL) && _ITERATOR_DEBUG_LEVEL > 0
#define QBM_CANCEL_ALLOC_SKIP_IN_MSVC_DEBUG() GTEST_SKIP() << "MSVC's debug STL allocates in its noexcept moves"
#else
#define QBM_CANCEL_ALLOC_SKIP_IN_MSVC_DEBUG() static_cast<void>(0)
#endif

namespace cancel_alloc_failure_test {

using namespace qb::http::test::context_server;
using qb::http::HookPoint;

/// 0: every allocation of this thread succeeds. k > 0: the k-th from now throws std::bad_alloc, and the next ones succeed.
thread_local std::size_t t_fail_in = 0;
thread_local bool        t_fired   = false;

template <typename Call>
[[nodiscard]] bool
fired_in(std::size_t const nth, Call const &call) {
    t_fired   = false;
    t_fail_in = nth;
    call();
    t_fail_in = 0;
    return t_fired;
}

template <typename Protocol>
class CancelAllocFailure : public ::testing::Test {
protected:
    using Session = typename Protocol::Session;
    using Ctx     = qb::http::Context<Session>;

    int                                        ends = 0, told = 0;
    std::unique_ptr<typename Protocol::Server> server;
    std::shared_ptr<typename Protocol::Client> client;
    std::shared_ptr<Ctx>                       kept;

    struct Observer : qb::http::IRequestObserver<Session> {
        int &told;
        explicit Observer(int &count)
            : told(count) {}
        void
        on_request(Ctx const &) noexcept override {}
        void
        on_response(Ctx const &, qb::http::RequestEnd const &) noexcept override {
            ++told;
        }
    };

    void
    SetUp() override {
        qb::io::async::init();
        ASSERT_TRUE(qb::http::test::certs_available());
    }
    void
    TearDown() override {
        kept.reset();
        client.reset();
        server.reset();
        for (int turn = 0; turn < 20; ++turn)
            qb::io::async::run(EVRUN_NOWAIT);
    }

    /// Runs @p call on the context of a request in flight, once for each allocation it makes, that one refused.
    template <typename Call>
    void
    each_allocation_refused(Call const &call) {
        int unread = 0;
        for (std::size_t nth = 1;; ++nth) {
            ASSERT_LT(nth, 500u) << "no end to the allocations of one call";
            SCOPED_TRACE("allocation " + std::to_string(nth));
            ends = told = 0;
            server      = std::make_unique<typename Protocol::Server>();
            server->router().get("/hold", [this](std::shared_ptr<Ctx> ctx) {
                ctx->add_lifecycle_hook([this](Ctx &, HookPoint const point) { ends += point == HookPoint::REQUEST_COMPLETE; });
                kept = std::move(ctx);
            });
            server->router().add_observer(std::make_shared<Observer>(told));
            server->router().compile();
            const auto origin = Protocol::listen(*server);
            client            = std::make_shared<typename Protocol::Client>(origin);
            if constexpr (requires { client->set_verify_peer(false); })
                client->set_verify_peer(false);
            ASSERT_TRUE(client->push_request(qb::http::Request{qb::http::method::GET, qb::io::uri(origin + "/hold")},
                                             [](qb::http::Response const &) {}));
            ASSERT_TRUE(pump([this] { return kept != nullptr; }));
            for (int turn = 0; turn < 20; ++turn)
                qb::io::async::run(EVRUN_NOWAIT); // the route has returned: the session holds its context

            const auto ctx   = kept;
            const bool fired = fired_in(nth, [&] { call(*ctx); });
            EXPECT_TRUE(ctx->is_cancelled());
            EXPECT_TRUE(ctx->is_completed());
            EXPECT_EQ(told, 1);
            ASSERT_TRUE(ctx->cancellation_reason().has_value());
            unread += ctx->cancellation_reason()->empty();
            if (!fired) {
                EXPECT_FALSE(ctx->cancellation_reason()->empty());
                if (ctx->cancellation_reason()->size() > std::string{}.capacity()) {
                    EXPECT_GT(unread, 0) << "no allocation refused was the reason's";
                }
            }
            TearDown();
            if (!fired)
                return;
        }
    }
};
TYPED_TEST_SUITE(CancelAllocFailure, Protocols, Names);

} // namespace cancel_alloc_failure_test

bool
qb::test::global_allocation::admit(std::size_t) noexcept {
    using namespace cancel_alloc_failure_test;
    return t_fail_in == 0 || --t_fail_in != 0 || (t_fired = true, false);
}

using namespace cancel_alloc_failure_test;

TYPED_TEST(CancelAllocFailure, ByTheProgram) {
    QBM_CANCEL_ALLOC_SKIP_IN_MSVC_DEBUG();
    const std::string reason(200, 'r');
    this->each_allocation_refused([&](auto &ctx) { ctx.cancel(reason); });
}

TYPED_TEST(CancelAllocFailure, ByTheAbortOfItsStream) {
    QBM_CANCEL_ALLOC_SKIP_IN_MSVC_DEBUG();
    std::shared_ptr<qb::http::ResponseStream<typename TypeParam::Session>> stream;
    this->each_allocation_refused([&](auto &ctx) {
        const auto nth = std::exchange(t_fail_in, 0);
        stream         = ctx.begin_stream();
        t_fail_in      = nth;
        stream->abort();
    });
}
