/**
 * @file qbm/http/tests/system/client/batch-alloc-failure.cpp
 * @brief A push_requests() that throws leaves nothing of its batch in the client (Huly QB-1284).
 *
 * Each allocation of the call is refused in turn, on the HTTP/1.1, HTTP/2 and HTTP/3 clients: with no connection, with a
 * connect() under way, and connected. The exception reaches the caller; the callback of the batch has ended unheard; no
 * later pass sends one of its requests; the next request is answered. The binary replaces the global operator new, so it
 * shares its binary with no other test.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <memory>
#include <new>
#include <string>
#include <utility>
#include <vector>

#include "../../shared/context_server.h"
#include "qb_test_global_allocation.h" // qb's tests/shared: the twenty global allocation forms, replaced

#if defined(_ITERATOR_DEBUG_LEVEL) && _ITERATOR_DEBUG_LEVEL > 0
#define QBM_BATCH_ALLOC_SKIP_IN_MSVC_DEBUG() \
    GTEST_SKIP() << "MSVC's debug STL allocates a container proxy in noexcept moves: an injected failure there terminates in the library"
#else
#define QBM_BATCH_ALLOC_SKIP_IN_MSVC_DEBUG() static_cast<void>(0)
#endif

namespace batch_alloc_failure_test {

using namespace qb::http::test::context_server;

/// 0: every allocation of this thread succeeds. k > 0: the k-th from now throws std::bad_alloc, and the next ones succeed.
thread_local std::size_t t_fail_in = 0;
thread_local bool        t_fired   = false;
/// The sizes a qb-io TCP client asks for as it is built, in a constructor that is noexcept: refused there, an allocation ends
/// the process whatever this module does. Admitted where the HTTP/1.1 client dials.
thread_local std::vector<std::size_t> const *t_admitted = nullptr;
thread_local std::vector<std::size_t>       *t_recorded = nullptr;

/// What qb-io builds under every HTTP/1.1 connection.
struct Bare : qb::io::async::tcp::client<Bare, qb::io::transport::tcp> {
    template <typename Event>
    void
    on(Event &&) {}
};
[[nodiscard]] std::vector<std::size_t> const &
sizes_of_a_bare_client() {
    static const auto sizes = [] {
        std::vector<std::size_t> made;
        made.reserve(64);
        t_recorded = &made;
        alignas(Bare) std::byte place[sizeof(Bare)];
        auto *const             bare = new (place) Bare;
        t_recorded                   = nullptr;
        bare->~Bare();
        return made;
    }();
    return sizes;
}

enum class Link { none, under_way, up };

template <typename Protocol>
class BatchAllocFailure : public ::testing::Test {
protected:
    using Client = typename Protocol::Client;
    using Ctx    = qb::http::Context<typename Protocol::Session>;

    std::unique_ptr<typename Protocol::Server> server;
    std::string                                origin;
    int                                        served = 0; ///< the members of a batch the server was asked for

    void
    SetUp() override {
        qb::io::async::init();
        ASSERT_TRUE(qb::http::test::certs_available());
        server = std::make_unique<typename Protocol::Server>();
        server->router().get("/member", [this](std::shared_ptr<Ctx> ctx) {
            ++served;
            ctx->complete();
        });
        server->router().get("/next", [](std::shared_ptr<Ctx> ctx) { ctx->complete(); });
        server->router().compile();
        origin = Protocol::listen(*server);
    }
    void
    TearDown() override {
        server.reset();
        for (int turn = 0; turn < 20; ++turn)
            qb::io::async::run(EVRUN_NOWAIT);
    }

    [[nodiscard]] qb::http::Request
    to(std::string const &path) const {
        return qb::http::Request{qb::http::method::GET, qb::io::uri(path.front() == '/' ? origin + path : path)};
    }

    [[nodiscard]] std::shared_ptr<Client>
    make_client(Link const link) {
        auto client = std::make_shared<Client>(origin);
        client->set_verify_peer(false);
        if (link != Link::none) {
            EXPECT_TRUE(client->connect([](bool, std::string const &) {}));
        }
        if (link == Link::up) {
            EXPECT_TRUE(pump([&] { return client->is_connected(); }));
        }
        return client;
    }

    /// Runs @p act on a client whose connection is @p link, each allocation of it refused in turn. What @p act is given holds
    /// the program's token; @p unheard reads that its callback was not called. The next request is answered.
    template <typename Act, typename Unheard>
    void
    each_allocation(Link const link, Act &&act, Unheard &&unheard) {
        int refused = 0;
        for (std::size_t nth = 1;; ++nth) {
            SCOPED_TRACE("allocation " + std::to_string(nth));
            ASSERT_LT(nth, 400u) << "no end to the allocations of one call";
            served      = 0;
            auto client = make_client(link);
            if (this->HasFailure())
                return;
            auto                     held  = std::make_shared<int>(0);
            const std::weak_ptr<int> alive = held;
            t_admitted                     = std::is_same_v<Protocol, Http1> && link == Link::none ? &sizes_of_a_bare_client() : nullptr;
            const bool threw               = act(*client, std::move(held), nth);
            t_admitted                     = nullptr;
            if (threw) {
                ++refused;
                EXPECT_TRUE(alive.expired()) << "the client keeps the callback of a call that threw";
            }
            int next = 0;
            ASSERT_TRUE(client->push_request(to("/next"), [&](qb::http::Response answer) { next = answer.status().code(); }));
            EXPECT_TRUE(pump([&] { return next != 0 && (threw || !unheard()); })) << "the client is stuck";
            if (threw || !t_fired) { // else the call may be answered by a failure -- a lookup with no memory --, this one with it
                EXPECT_EQ(next, 200);
            }
            if (threw) {
                EXPECT_TRUE(unheard()) << "thrown at and answered";
                if (link != Link::up) { // connected, a request may leave before the allocation refused
                    EXPECT_EQ(served, 0) << "a request of a push that threw was sent";
                }
            }
            client->disconnect();
            client.reset();
            if (this->HasFailure())
                return;
            if (!t_fired)
                break;
        }
        EXPECT_GT(refused, 0) << "no call threw";
    }

    /// @p call with its @p nth allocation refused: whether it threw.
    template <typename Call>
    [[nodiscard]] static bool
    throws(std::size_t const nth, Call &&call) {
        bool threw = false;
        t_fired    = false;
        t_fail_in  = nth;
        try {
            call();
        } catch (std::bad_alloc const &) {
            threw = true;
        }
        t_fail_in = 0;
        return threw;
    }

    /// Three requests, the second refused where it is pushed.
    void
    each_allocation_of_a_batch(Link const link) {
        std::vector<int> heard;
        each_allocation(
            link,
            [&](Client &client, std::shared_ptr<int> held, std::size_t const nth) {
                heard.clear();
                std::vector<qb::http::Request> batch;
                batch.push_back(to("/member"));
                batch.push_back(to("https://127.0.0.2:1/elsewhere"));
                batch.push_back(to("/member"));
                std::function<void(std::vector<qb::http::Response>)> callback =
                    [&heard, held = std::move(held), apart = std::array<char, 96>{}](std::vector<qb::http::Response> answers) {
                        for (auto const &answer : answers)
                            heard.push_back(static_cast<int>(answer.status().code()) + apart[0]);
                    };
                const bool threw = throws(nth, [&] { EXPECT_TRUE(client.push_requests(std::move(batch), std::move(callback))); });
                if (!threw) {
                    EXPECT_TRUE(pump([&] { return !heard.empty(); }));
                    if (!t_fired) {
                        EXPECT_EQ(heard, (std::vector<int>{200, 400, 200}));
                    }
                }
                return threw;
            },
            [&] { return heard.empty(); });
    }
};
#if defined(QBM_HTTP_HAS_HTTP3)
using Protocols = ::testing::Types<Http1, Http2, Http3>;
using Connected = ::testing::Types<Http1, Http3>;
#else
using Protocols = ::testing::Types<Http1, Http2>;
using Connected = ::testing::Types<Http1>;
#endif
TYPED_TEST_SUITE(BatchAllocFailure, Protocols, Names);

/// The clients whose requests are written where an allocation may be refused: the HTTP/2 protocol's send_request() is
/// noexcept -- the state of its header compression is the connection's --, so one refused under it ends the process.
template <typename Protocol>
class ConnectedBatchAllocFailure : public BatchAllocFailure<Protocol> {};
TYPED_TEST_SUITE(ConnectedBatchAllocFailure, Connected, Names);

} // namespace batch_alloc_failure_test

bool
qb::test::global_allocation::admit(std::size_t const size) noexcept {
    using namespace batch_alloc_failure_test;
    if (t_recorded)
        t_recorded->push_back(size); // within its capacity
    if (t_admitted && std::find(t_admitted->begin(), t_admitted->end(), size) != t_admitted->end())
        return true;
    return t_fail_in == 0 || --t_fail_in != 0 || (t_fired = true, false);
}

using namespace batch_alloc_failure_test;

TYPED_TEST(BatchAllocFailure, APushThatThrowsLeavesNothingInAClientNotConnected) {
    QBM_BATCH_ALLOC_SKIP_IN_MSVC_DEBUG();
    this->each_allocation_of_a_batch(Link::none);
}

TYPED_TEST(BatchAllocFailure, APushThatThrowsLeavesNothingInAClientThatConnects) {
    QBM_BATCH_ALLOC_SKIP_IN_MSVC_DEBUG();
    this->each_allocation_of_a_batch(Link::under_way);
}

TYPED_TEST(ConnectedBatchAllocFailure, APushThatThrowsLeavesNothingInTheClient) {
    QBM_BATCH_ALLOC_SKIP_IN_MSVC_DEBUG();
    this->each_allocation_of_a_batch(Link::up);
}

// The dial a push asks for when nothing connects, asked by the program.
TYPED_TEST(BatchAllocFailure, AConnectThatThrowsLeavesNothingThatConnects) {
    QBM_BATCH_ALLOC_SKIP_IN_MSVC_DEBUG();
    using Client = typename TypeParam::Client;
    int heard    = 0;
    this->each_allocation(
        Link::none,
        [&](Client &client, std::shared_ptr<int> held, std::size_t const nth) {
            heard                                                   = 0;
            std::function<void(bool, std::string const &)> callback = [&heard, held = std::move(held),
                                                                       apart = std::array<char, 96>{}](bool, std::string const &) {
                heard += 1 + apart[0];
            };
            return this->throws(nth, [&] { EXPECT_TRUE(client.connect(std::move(callback))); });
        },
        [&] { return heard == 0; });
}
