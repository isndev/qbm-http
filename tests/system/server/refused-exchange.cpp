/**
 * @file qbm/http/tests/system/server/refused-exchange.cpp
 * @brief An exchange with an allocation refused, on the module's own servers and clients: the program goes on, the one who
 *        asked hears once, and the next request is served (Huly QB-1284).
 *
 * What a connection receives is read from functions of the protocols that are noexcept: an exception that left one ended the
 * process. Here a client asks and its server answers on one loop, a body each way, and each allocation made between the push
 * and the answer -- the client's, the server's, the frames', the headers', the cookies' -- is refused in turn, once; then a
 * request is pushed again, and answered 200. A cookie of the request reaches the handler, or the handler is not called; one
 * of the answer reaches the one who asked, or its request fails. Nobody waits for a deadline: what cannot be answered fails
 * when its memory is refused. The handler is a function, or a coroutine; and the exchange has a loop used already, or a
 * thread of its own, whose loop and pool of coroutine frames are new: what a warm one serves itself is asked for there. Or
 * four requests wait together, two of them a batch: each is told once, by the push that threw or by its callback. And
 * the refusal is the first of all that follow, for some turns of the loop: the one who asked hears once all the same, at its
 * deadline at the latest -- where the close of a QUIC connection finds no memory either, its peer learns nothing before.
 *
 * And a server drained with a connection idle and another at work, each allocation from the call to the report refused in
 * turn: the call that throws has begun nothing, and the drain it did begin ends well before its deadline, told once.
 *
 * The binary replaces the global operator new, so it shares its binary with no other test.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <cstddef>
#include <iostream>
#include <memory>
#include <new>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include "../../shared/context_server.h"
#if defined(QBM_HTTP_HAS_HTTP3)
#include <qbm/http/3/dual_stack.h>
#endif
#include "qb_test_global_allocation.h" // qb's tests/shared: the twenty global allocation forms, replaced

namespace refused_exchange_test {

using namespace qb::http::test::context_server;

/// 0: every allocation of this thread succeeds. k > 0: the k-th from now throws std::bad_alloc, and the next ones succeed.
thread_local std::size_t t_fail_in = 0;
thread_local bool        t_fired   = false;
thread_local bool        t_dry     = false; ///< the one refused is the first of all that follow

/// Past the first 4 KiB of a pipe, and of a frame of HTTP/2.
std::string const kBody(20000, 'b');
std::string const kCookie = "a-value-past-the-small-string-of-every-library";

template <typename Protocol>
class RefusedExchange : public ::testing::Test {
protected:
    using Ctx = qb::http::Context<typename Protocol::Session>;
    /// The dual-stack server answers one HTTP/1.1 request a connection, then closes it.
    static constexpr bool one_exchange = std::is_same_v<Protocol, Http1OnHttp2>;

    std::unique_ptr<typename Protocol::Server> server;
    std::shared_ptr<typename Protocol::Client> client;
    std::string                                origin;

    static void
    answers(Ctx &ctx) {
        const auto *const session = ctx.request().cookie("session");
        if (!session || session->value() != kCookie) {
            ctx.response().status() = qb::http::status::FORBIDDEN;
            return;
        }
        ctx.response().body() = std::move(ctx.request().body());
        ctx.response().add_cookie("session", kCookie);
        ctx.response().set_header("x-answer", "a value past the small string of every library");
    }

    /// The server and its client, on the loop of the thread that calls it, which calls close() too.
    void
    open() {
        qb::io::async::init();
        server = std::make_unique<typename Protocol::Server>();
        server->router().post("/echo", [](std::shared_ptr<Ctx> ctx) {
            answers(*ctx);
            ctx->complete();
        });
        server->router().post("/echo/later", [](std::shared_ptr<Ctx> ctx) -> qb::io::async::task<void> {
            co_await qb::io::async::sleep(std::chrono::microseconds(1));
            answers(*ctx);
        });
        server->router().compile();
        origin = Protocol::listen(*server);
        anew();
    }
    void
    close() {
        client.reset();
        server.reset();
        for (int turn = 0; turn < 20; ++turn)
            qb::io::async::run(EVRUN_NOWAIT);
    }
    void
    SetUp() override {
        ASSERT_TRUE(qb::http::test::certs_available());
        open();
    }
    void
    TearDown() override {
        close();
    }

    void
    anew() {
        client = std::make_shared<typename Protocol::Client>(origin);
        client->set_verify_peer(false);
    }

    [[nodiscard]] qb::http::Request
    asked(char const *const path) const {
        qb::http::Request request{qb::http::method::POST, qb::io::uri(origin + path)};
        request.body() = kBody;
        request.set_header("x-question", "a value past the small string of every library");
        request.set_header("Cookie", "first=1; session=" + kCookie);
        return request;
    }

    /// One request pushed and answered, or refused by its push: what was heard, in order.
    struct Heard {
        std::vector<int> answers;
        std::string      body;
        std::string      cookie;
        bool             threw = false;
    };
    /// @p dry_limit: the deadline of a request whose allocations are refused for a while, which is what ends most of them.
    std::shared_ptr<Heard>
    ask(char const *const path, std::size_t const nth, std::chrono::milliseconds const dry_limit = 100ms) {
        auto request = asked(path);
        auto kept    = std::make_shared<Heard>(); // its callback's too: one never called ends with the client
        auto told    = [kept](qb::http::Response const &answer) {
            t_fail_in = 0; // the program's own code is granted what it asks for
            t_dry     = false;
            kept->answers.push_back(static_cast<int>(answer.status().code()));
            kept->body = answer.body().template as<std::string>();
            if (const auto *const session = answer.cookies().get("session"))
                kept->cookie = session->value();
        };
        Heard &heard = *kept;
        if constexpr (one_exchange)
            client->disconnect(); // the server may be closing the connection before
        client->set_request_timeout(t_dry ? dry_limit : 30s);
        const std::chrono::milliseconds patience = t_dry ? dry_limit + 2s : 2s;

        t_fired   = false;
        t_fail_in = nth;
        try {
            static_cast<void>(client->push_request(std::move(request), told));
        } catch (std::bad_alloc const &) {
            heard.threw = true;
        }
        int turns_dry = 0;
        if (!heard.threw) {
            EXPECT_TRUE(pump(
                [&] {
                    if (t_dry && t_fired && ++turns_dry > 20)
                        t_dry = false, t_fail_in = 0;
                    return !heard.answers.empty();
                },
                patience))
                << "nobody told the one who asked";
        }
        t_dry     = false;
        t_fail_in = 0;
        return kept;
    }

    int refused = 0, answered = 0, threw = 0;

    /// One exchange with its @p nth allocation refused, and the next one with none; returns whether one was.
    /// @p warm: on a connection that has served a request already.
    bool
    goes_on(char const *const path, std::size_t const nth, bool const warm) {
        if (warm) {
            EXPECT_EQ(ask(path, 0)->answers, std::vector<int>{200});
        }
        const bool dry  = t_dry;
        auto       told = ask(path, nth);
        // On a busy machine the short deadline can pass before that allocation is asked for: nothing was refused, ask again.
        for (auto limit = 1000ms; dry && !t_fired && told->answers != std::vector<int>{200} && limit < 60s; limit *= 4) {
            anew();
            t_dry = true;
            told  = ask(path, nth, limit);
        }
        const auto &heard = *told;
        const bool  fired = t_fired;
        for (int turn = 0; turn < 3; ++turn)
            qb::io::async::run(EVRUN_NOWAIT);
        EXPECT_EQ(heard.answers.size(), heard.threw ? 0u : 1u);
        if (!heard.answers.empty() && heard.answers.front() == 200) {
            EXPECT_TRUE(heard.body == kBody) << "part of a body: " << heard.body.size();
            EXPECT_EQ(heard.cookie, kCookie) << "an answer without its cookie";
        }
        if (!heard.answers.empty()) {
            EXPECT_NE(heard.answers.front(), 403) << "the handler was given the request without its cookie";
        }
        if (dry)
            anew(); // the server goes on; a QUIC connection it has ended lasts at its client until its own deadline
        const auto next = ask(path, 0);
        EXPECT_EQ(next->answers, std::vector<int>{200}) << "the request after it";
        EXPECT_TRUE(next->body == kBody);
        EXPECT_EQ(next->cookie, kCookie);
        if (!fired) {
            EXPECT_EQ(heard.answers, std::vector<int>{200});
            return false;
        }
        ++refused;
        threw += heard.threw;
        answered += !heard.answers.empty() && heard.answers.front() == 200;
        return true;
    }

    /// Four requests pushed one after another, two of them a batch, with the @p nth allocation from the first push on refused:
    /// each push that returned is heard once, and the next request is served. Returns whether one was.
    bool
    several_go_on(std::size_t const nth) {
        struct Told {
            std::vector<int> one, other, batch; ///< the statuses each callback was given, one after the other
            int              batches = 0;
        };
        auto       kept  = std::make_shared<Told>();
        const auto notes = [kept](std::vector<int> &into, qb::http::Response const &answer) {
            into.push_back(static_cast<int>(answer.status().code()));
        };
        const auto granted = [](auto const &work) { // the program's own code is granted what it asks for
            const auto left = std::exchange(t_fail_in, 0);
            work();
            t_fail_in = left;
        };
        auto one = asked("/echo"), other = asked("/echo");
        auto both      = std::vector<qb::http::Request>{asked("/echo"), asked("/echo")};
        bool threw_one = false, threw_other = false, threw_batch = false;
        t_fired   = false;
        t_fail_in = nth;
        try {
            static_cast<void>(
                client->push_request(std::move(one), [=](qb::http::Response const &answer) { granted([&] { notes(kept->one, answer); }); }));
        } catch (std::bad_alloc const &) {
            threw_one = true;
        }
        try {
            static_cast<void>(client->push_requests(std::move(both), [=](std::vector<qb::http::Response> const &answers) {
                granted([&] {
                    ++kept->batches;
                    for (auto const &answer : answers)
                        notes(kept->batch, answer);
                });
            }));
        } catch (std::bad_alloc const &) {
            threw_batch = true;
        }
        try {
            static_cast<void>(client->push_request(std::move(other),
                                                   [=](qb::http::Response const &answer) { granted([&] { notes(kept->other, answer); }); }));
        } catch (std::bad_alloc const &) {
            threw_other = true;
        }
        EXPECT_TRUE(pump(
            [&] { return (threw_one || !kept->one.empty()) && (threw_other || !kept->other.empty()) && (threw_batch || kept->batches != 0); },
            2s))
            << "nobody told one who asked";
        t_fail_in        = 0;
        const bool fired = t_fired;
        for (int turn = 0; turn < 3; ++turn)
            qb::io::async::run(EVRUN_NOWAIT);
        EXPECT_EQ(kept->one.size(), threw_one ? 0u : 1u);
        EXPECT_EQ(kept->other.size(), threw_other ? 0u : 1u);
        EXPECT_EQ(kept->batches, threw_batch ? 0 : 1);
        EXPECT_EQ(kept->batch.size(), threw_batch ? 0u : 2u);
        const auto next = ask("/echo", 0);
        EXPECT_EQ(next->answers, std::vector<int>{200}) << "the request after them";
        if (!fired) {
            EXPECT_EQ(kept->one, std::vector<int>{200});
            EXPECT_EQ(kept->other, std::vector<int>{200});
            EXPECT_EQ(kept->batch, (std::vector<int>{200, 200}));
            return false;
        }
        ++refused;
        threw += threw_one || threw_other || threw_batch;
        answered += kept->one == std::vector<int>{200} && kept->other == std::vector<int>{200} && kept->batch == std::vector<int>{200, 200};
        return true;
    }

    /// Each allocation of one exchange refused in turn, or one of @p step, by @p one: goes_on(), on the loop it is given.
    template <typename One>
    void
    each_refused(One const &one, std::size_t const step = 1) {
        refused = answered = threw = 0;
        for (std::size_t nth = 1;; nth += step) {
            SCOPED_TRACE("allocation " + std::to_string(nth));
            ASSERT_LT(nth, 5000u) << "no end to the allocations of one exchange";
            if (!one(nth) || this->HasFailure())
                break;
        }
        std::cout << "[refused in turn] " << refused << ": " << threw << " by the push, " << answered << " answered all the same" << std::endl;
        EXPECT_GT(refused, 0);
    }
    void
    each_refused(char const *const path, bool const warm) {
        each_refused([&](std::size_t const nth) {
            anew();
            return goes_on(path, nth, warm);
        });
    }
};
/// drain() with its nth allocation refused, the loop's to the report included. Returns whether one was refused.
template <typename Protocol>
bool
drained_with_one_refused(std::size_t const nth, int &threw) {
    using Ctx = qb::http::Context<typename Protocol::Session>;
    std::shared_ptr<Ctx> held;
    auto                 server = std::make_unique<typename Protocol::Server>();
    server->router().get("/now", [](std::shared_ptr<Ctx> ctx) { ctx->complete(); });
    server->router().get("/held", [&held](std::shared_ptr<Ctx> ctx) { held = std::move(ctx); });
    server->router().compile();
    const auto origin = Protocol::listen(*server);
    const auto asked  = [&](char const *const path, std::vector<int> &answers) {
        auto client = std::make_shared<typename Protocol::Client>(origin);
        client->set_verify_peer(false);
        client->set_request_timeout(std::chrono::seconds(30));
        static_cast<void>(client->push_request(qb::http::Request{qb::http::method::GET, qb::io::uri(origin + path)},
                                               [&answers](qb::http::Response const &answer) {
                                                   const auto left = std::exchange(t_fail_in, 0);
                                                   answers.push_back(static_cast<int>(answer.status().code()));
                                                   t_fail_in = left;
                                               }));
        return client;
    };
    std::vector<int>                     now, later;
    std::vector<qb::http::drain_outcome> outcomes;
    outcomes.reserve(4);
    const auto idle = asked("/now", now);
    EXPECT_TRUE(pump([&] { return !now.empty(); }, 5s));
    const auto at_work = asked("/held", later);
    EXPECT_TRUE(pump([&] { return held != nullptr; }, 5s));

    const auto told = [&outcomes](qb::http::drain_outcome const how) {
        outcomes.push_back(how);
    };
    bool begun = false;
    t_fired    = false;
    t_fail_in  = nth;
    try {
        begun = server->drain(20s, told);
    } catch (std::bad_alloc const &) {
        ++threw;
    }
    const auto left = std::exchange(t_fail_in, 0);
    EXPECT_EQ(server->draining(), begun);
    if (!begun) {
        EXPECT_TRUE(outcomes.empty());
        EXPECT_TRUE(server->drain(20s, told)) << "a drain there was no memory for can be asked again";
    }
    std::exchange(held, nullptr)->complete(); // the program's own call: granted what it asks for
    t_fail_in = begun ? left : 0;
    EXPECT_TRUE(pump([&] { return !outcomes.empty(); }, 3s)) << "nobody told how the drain ended";
    EXPECT_TRUE(pump([&] { return !later.empty(); }, 3s)) << "nobody told the one who asked";
    t_fail_in = 0;
    EXPECT_EQ(outcomes, std::vector<qb::http::drain_outcome>{qb::http::drain_outcome::drained});
    EXPECT_EQ(later.size(), 1u);
    EXPECT_FALSE(server->drain(20s));
    return t_fired;
}

// One source, a binary for each protocol the client speaks: together they were past half the tier's timeout.
#if QB_REFUSED_EXCHANGE_OVER == 1
using Servers = ::testing::Types<Http1, Http1OnHttp2>;
#elif QB_REFUSED_EXCHANGE_OVER == 2
using Servers = ::testing::Types<Http2>;
#elif QB_REFUSED_EXCHANGE_OVER == 3
using Servers = ::testing::Types<Http3>;
#else
#error "QB_REFUSED_EXCHANGE_OVER=<1|2|3> names the HTTP version this binary's clients speak (qbm/http/tests/CMakeLists.txt)"
#endif
TYPED_TEST_SUITE(RefusedExchange, Servers, Names);

} // namespace refused_exchange_test

bool
qb::test::global_allocation::admit([[maybe_unused]] std::size_t bytes) noexcept {
#if defined(_ITERATOR_DEBUG_LEVEL) && _ITERATOR_DEBUG_LEVEL != 0
    // MSVC's debug library asks for a proxy in moves that are noexcept: granted, and any other request of its size with
    // it -- in that library's build alone; every other build refuses each request, that host's release one included.
    if (bytes == sizeof(std::_Container_proxy))
        return true;
#endif
    using namespace refused_exchange_test;
    if (t_fail_in == 0 || --t_fail_in != 0)
        return true;
    t_fired   = true;
    t_fail_in = t_dry ? 1 : 0;
    return false;
}

using namespace refused_exchange_test;

TYPED_TEST(RefusedExchange, OnAConnectionInUse) {
    if constexpr (!TestFixture::one_exchange)
        this->each_refused("/echo", true);
}

TYPED_TEST(RefusedExchange, OnAConnectionItOpens) {
    this->each_refused("/echo", false);
}

TYPED_TEST(RefusedExchange, AnsweredByACoroutine) {
    this->each_refused("/echo/later", !TestFixture::one_exchange);
}

TYPED_TEST(RefusedExchange, SeveralWaitingTogether) {
    this->each_refused([&](std::size_t const nth) {
        this->anew();
        return this->several_go_on(nth);
    });
}

// The memory comes back after some turns of the loop: the one who asked hears once all the same.
TYPED_TEST(RefusedExchange, WithEveryAllocationRefusedForAWhile) {
    this->each_refused(
        [&](std::size_t const nth) {
            this->anew();
            t_dry = true;
            return this->goes_on("/echo/later", nth, false);
        },
        3);
}

TYPED_TEST(RefusedExchange, OnAThreadOfItsOwn) {
    this->close();
    this->each_refused([&](std::size_t const nth) {
        bool one = false;
        std::thread([&] {
            this->open();
            one = this->goes_on("/echo/later", nth, false);
            this->close();
        }).join();
        return one;
    });
}

TYPED_TEST(RefusedExchange, ADrainEndsEveryConnection) {
    this->client.reset();
    int         threw = 0;
    std::size_t nth   = 1;
    for (;; ++nth) {
        SCOPED_TRACE("allocation " + std::to_string(nth));
        ASSERT_LT(nth, 5000u) << "no end to the allocations of one drain";
        const bool refused = drained_with_one_refused<TypeParam>(nth, threw);
        if (this->HasFailure() || !refused)
            break;
    }
    std::cout << "[refused in turn] " << nth - 1 << ": " << threw << " by the call" << std::endl;
    EXPECT_GT(threw, 0);
    EXPECT_GT(static_cast<int>(nth), threw + 1) << "nothing refused after the call";
}

#if QB_REFUSED_EXCHANGE_OVER == 3
// The two servers of a dual stack drain together, or neither when there is no memory for one of them.
TEST(RefusedDrain, OfADualStackBeginsForBothServersOrNeither) {
    qb::io::async::init();
    int threw = 0;
    for (std::size_t nth = 1;; ++nth) {
        SCOPED_TRACE("allocation " + std::to_string(nth));
        ASSERT_LT(nth, 100u);
        qb::http::dual_stack_server<>        both;
        std::vector<qb::http::drain_outcome> outcomes;
        outcomes.reserve(4);
        const auto told = [&outcomes](qb::http::drain_outcome const how) {
            outcomes.push_back(how);
        };
        bool begun = false;
        t_fired    = false;
        t_fail_in  = nth;
        try {
            begun = both.drain(20s, told);
        } catch (std::bad_alloc const &) {
            ++threw;
        }
        t_fail_in = 0;
        if (!begun) {
            EXPECT_FALSE(both.http2_server().draining());
            EXPECT_FALSE(both.http3_server().draining());
            EXPECT_TRUE(outcomes.empty());
            EXPECT_TRUE(both.drain(20s, told));
        }
        EXPECT_EQ(outcomes, std::vector<qb::http::drain_outcome>{qb::http::drain_outcome::drained});
        if (HasFailure() || !t_fired)
            break;
    }
    EXPECT_GT(threw, 0);
}
#endif
