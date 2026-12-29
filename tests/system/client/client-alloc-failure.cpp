/**
 * @file qbm/http/tests/system/client/client-alloc-failure.cpp
 * @brief A client -- HTTP/1.1, HTTP/2, HTTP/3 -- that keeps an answer for its turn while an allocation fails: the process
 *        goes on, and the callback is heard (Huly QB-1284).
 *
 * An answer the client gives by itself behind another one is kept for its turn: a closure in its queue, and a task asked of
 * the loop, each of which allocates. With no memory for the first the answer is heard at once, inside the call that gives
 * it; with none for the second it is heard with the next turn. Neither ends the process, and neither loses the answer. What
 * its closure's end pushes is kept for the client's turn there as well: it is not heard from inside that end.
 *
 * This binary replaces the global allocation functions -- every form, qb's qb_test_global_allocation.h -- with ones that
 * can be told to fail the n-th allocation of the thread from now, once. Each case runs again with every n in turn until a
 * run makes fewer than n allocations, twice: the task a client asks of the loop allocates only where the loop's queue has no
 * room left, with a standard library that keeps a small closure in place, so the second time that queue is filled first.
 *
 * A client destroyed with no memory left -- the n-th allocation fails, and every one after it -- gives every answer all the
 * same: an answer the client makes itself keeps its status and its failure whatever its text could be given. The process goes
 * on here too, whatever the standard library allocates to make an empty container (a std::deque, with libstdc++).
 *
 * MSVC's debug STL allocates a container proxy in operations the standard makes noexcept: an injected failure there ends
 * the process inside the library, so the cases skip under _ITERATOR_DEBUG_LEVEL > 0.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <array>
#include <chrono>
#include <cstddef>
#include <functional>
#include <iostream>
#include <memory>
#include <new>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include <qb/io/async.h>

#include <qbm/http/http.h>

#if QB_HAS_SSL
#include <openssl/ssl.h>
#include <qb/io/tcp/ssl/listener.h>

#include "../../shared/tls_identity.h"
#endif
#include "../../shared/closure_end.h"
#include "qb_test_global_allocation.h" // qb's tests/shared: the twenty global allocation forms, replaced

// The typed cases of closure_end.h are the clients' own suites': this one takes its helpers alone.
namespace closure_end_test {
GTEST_ALLOW_UNINSTANTIATED_PARAMETERIZED_TEST(ClosureEnd);
}

namespace client_alloc_failure_test {

using closure_end_test::pump;
using closure_end_test::turns;

/// 0: every allocation of this thread succeeds. k > 0: the k-th from now throws std::bad_alloc, and the next ones succeed.
thread_local std::size_t t_fail_in = 0;
/// The armed allocation was reached, and failed.
thread_local bool t_fired = false;
/// Once it failed, every one after it fails too.
thread_local bool t_all_after = false;

void
arm(std::size_t const nth, bool const all_after = false) noexcept {
    t_fired     = false;
    t_fail_in   = nth;
    t_all_after = all_after;
}

/// Disarms, and tells whether the armed allocation failed.
bool
disarm() noexcept {
    t_fail_in = 0;
    return t_fired;
}

/// The program's own allocations, admitted while this stands.
struct Admitted {
    std::size_t const fail_in             = std::exchange(t_fail_in, 0);
    Admitted()                            = default;
    Admitted(Admitted const &)            = delete;
    Admitted &operator=(Admitted const &) = delete;
    ~Admitted() {
        t_fail_in = fail_in;
    }
};

/// Whether the allocation this thread is about to make is made: false for the armed one.
bool
admits() noexcept {
    if (t_fail_in != 0 && --t_fail_in == 0) {
        t_fired   = true;
        t_fail_in = t_all_after ? 1 : 0;
        return false;
    }
    return true;
}

} // namespace client_alloc_failure_test

// Every allocation of the whole program, whichever of the twenty forms makes it -- the aligned ones included -- is shown
// to admits() first (qb_test_global_allocation.h, in qb's tests/shared).
bool
qb::test::global_allocation::admit(std::size_t) noexcept {
    return client_alloc_failure_test::admits();
}

#if defined(_ITERATOR_DEBUG_LEVEL) && _ITERATOR_DEBUG_LEVEL > 0
#define QBM_CLIENT_ALLOC_SKIP_IN_MSVC_DEBUG() \
    GTEST_SKIP() << "MSVC's debug STL allocates a container proxy in noexcept moves: an injected failure there terminates in the library"
#else
#define QBM_CLIENT_ALLOC_SKIP_IN_MSVC_DEBUG() static_cast<void>(0)
#endif

namespace client_alloc_failure_test {

/// What one run reads.
struct Told {
    int  heard              = 0; ///< the calls of the watched callback
    int  ends               = 0; ///< the ends of its closure
    int  ending             = 0; ///< those on the stack
    int  again_under_an_end = 0; ///< the refusals of what those ends push, heard from inside one
    int  before             = 0; ///< the calls of the callbacks of the answers owed before it
    bool threw              = false;
    bool destroying         = false; ///< the case lets go of the client
    bool fired              = false; ///< the armed allocation was reached
};

struct Http1 {
    using client_type                    = qb::http1::Client;
    static constexpr char const *origin  = "http://127.0.0.1:1";
    static constexpr char const *another = "http://127.0.0.1:2/f"; ///< of another origin: refused inside its push
    static constexpr auto        make    = [](std::string const &uri) {
        return qb::http1::make_client(uri);
    };
};
#if QB_HAS_SSL
struct Http2 {
    using client_type                    = qb::http2::Client;
    static constexpr char const *origin  = "https://127.0.0.1:1";
    static constexpr char const *another = "https://127.0.0.1:2/f";
    static constexpr auto        make    = [](std::string const &uri) {
        return qb::http2::make_client(uri);
    };
};
#endif
#if QBM_HTTP_HAS_HTTP3
struct Http3 {
    using client_type                    = qb::http3::Client;
    static constexpr char const *origin  = "https://127.0.0.1:1";
    static constexpr char const *another = "https://127.0.0.1:2/f";
    static constexpr auto        make    = [](std::string const &uri) {
        return qb::http3::make_client(uri);
    };
};
#endif

/// A client of @p Kit's protocol that no server answers.
template <typename Kit>
std::shared_ptr<typename Kit::client_type>
make_client() {
    auto client = Kit::make(Kit::origin);
    client->set_request_timeout(std::chrono::seconds(30));
    return client;
}

/// Leaves an answer owed to the turn of @p client, no callback of it on the stack: a refusal heard inside its push, whose
/// callback pushes another refused request.
template <typename Kit>
void
owe_one(typename Kit::client_type &client, Told &run) {
    const qb::http::Request elsewhere{qb::io::uri{Kit::another}};
    ASSERT_TRUE(client.push_request(elsewhere, [&client, &run, &elsewhere](qb::http::Response) {
        ++run.before;
        ASSERT_TRUE(client.push_request(elsewhere, [&run](qb::http::Response) { ++run.before; }));
    }));
    ASSERT_EQ(run.before, 1) << "the second refusal was not kept for the client's turn";
}

/// The watched callback, kept apart from its callback object: the end of what it holds pushes a refused request back.
template <typename Kit>
std::function<void(qb::http::Response)>
watched(typename Kit::client_type &client, Told &run) {
    struct PushesBack {
        typename Kit::client_type &client;
        Told                      &run;
        ~PushesBack() {
            disarm(); // one failure a run, and none in the program's own push
            ++run.ends;
            ++run.ending;
            static_cast<void>(client.push_request(qb::http::Request{qb::io::uri{Kit::another}}, [&run = run](qb::http::Response) {
                run.again_under_an_end += run.destroying ? 0 : run.ending;
            }));
            --run.ending;
        }
    };
    std::shared_ptr<PushesBack> held(new PushesBack{client, run});
    return [held = std::move(held), &run, apart = std::array<char, 96>{}](qb::http::Response response) {
        run.heard += 1 + apart[0];
        EXPECT_NE(response.status(), qb::http::status::OK);
    };
}

/// Fills this thread's loop queue, with calls that do nothing, up to the point where its next push asks for memory: each push
/// is made with its allocation armed to fail, and the first that fails leaves the queue as it was (std::deque's push_back
/// gives the strong guarantee). False when no push of 1024 allocated: the queue's blocks cannot be found here.
bool
fill_the_loops_queue() {
    for (int i = 0; i < 1024; ++i) {
        std::function<void()> nothing = [] {
        };
        arm(1);
        try {
            qb::io::async::defer(std::move(nothing));
        } catch (std::bad_alloc const &) {
            disarm();
            return true;
        }
        disarm();
    }
    return false;
}

/// Runs @p once with the n-th allocation of its armed part failing, for every n that part reaches: with the loop's queue as
/// it is, then with a queue whose next task asks for memory first. @p owed answers are heard before the watched one.
template <typename Once>
void
every_allocation(Once &&once, int const owed = 2) {
    for (bool const full : {false, true}) {
        int runs = 0, heard = 0;
        for (std::size_t nth = 1;; ++nth) {
            Told run;
            once(nth, run, full);
            if (::testing::Test::HasFatalFailure())
                return;
            const auto which = "allocation " + std::to_string(nth) + (full ? ", the loop's queue full" : "");
            EXPECT_EQ(run.ends, 1) << which;
            EXPECT_EQ(run.before, owed) << which << ": an answer owed before was lost";
            EXPECT_EQ(run.heard, 1) << which << ": the answer was lost";
            EXPECT_EQ(run.again_under_an_end, 0) << which << ": a refusal was heard from inside the end of a closure";
            if (!run.fired)
                break;
            ++runs;
            heard += run.heard;
            ASSERT_LT(nth, 4000u) << "the armed part never ends";
        }
        std::cout << "[allocations failed in turn" << (full ? ", the loop's queue full" : "") << "] " << runs << ", the callback heard in "
                  << heard << std::endl;
        if (owed != 0 || full) { // with room in the loop's queue, an answer given at once may ask for its response alone
            EXPECT_GT(heard, 0) << "no failure reached the place where the answer is kept, or given";
        }
    }
}

/// A queued request that disconnect() fails, every allocation of that call failing in turn: behind an answer the client owes
/// when @p owed, or with none, where it is given inside the call.
template <typename Kit>
void
failed_by_its_disconnect(bool const owed) {
    every_allocation(
        [owed](std::size_t const nth, Told &run, bool const full) {
            auto client = make_client<Kit>();
            ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri{std::string(Kit::origin) + "/f"}}, watched<Kit>(*client, run)));
            ASSERT_EQ(run.heard, 0);
            if (owed)
                owe_one<Kit>(*client, run);
            if (::testing::Test::HasFatalFailure())
                return;
            if (full) {
                ASSERT_TRUE(fill_the_loops_queue());
            }
            arm(nth);
            try {
                client->disconnect();
            } catch (std::bad_alloc const &) {
                run.threw = true; // the client is as it was, or part of the way: its destructor answers the rest
            }
            run.fired = disarm();
            turns(4);
            run.destroying = true; // no turn is left to hear a refusal on: the first is answered inside its push
            client.reset();
            turns();
            EXPECT_LE(run.heard, 1) << "allocation " << nth;
        },
        owed ? 2 : 0);
}

} // namespace client_alloc_failure_test

using namespace client_alloc_failure_test;

using Clients = ::testing::Types<Http1
#if QB_HAS_SSL
                                 ,
                                 Http2
#endif
#if QBM_HTTP_HAS_HTTP3
                                 ,
                                 Http3
#endif
                                 >;

template <typename Kit>
class ClientAllocFailure : public ::testing::Test {};
TYPED_TEST_SUITE(ClientAllocFailure, Clients);

// A refused request pushed while an answer is owed: its refusal is kept for the client's turn. One outcome for the push,
// whichever of its allocations fails: the exception, or the callback heard -- inside the push, ahead of the answer owed, when
// there is no memory to keep the refusal.
TYPED_TEST(ClientAllocFailure, ARefusalKeptForTheClientsTurnIsHeardOrItsPushThrows) {
    QBM_CLIENT_ALLOC_SKIP_IN_MSVC_DEBUG();
    qb::io::async::init();
    every_allocation([](std::size_t const nth, Told &run, bool const full) {
        auto client = make_client<TypeParam>();
        owe_one<TypeParam>(*client, run);
        if (::testing::Test::HasFatalFailure())
            return;
        qb::http::Request elsewhere{qb::io::uri{TypeParam::another}};
        auto              callback = watched<TypeParam>(*client, run);
        if (full) {
            ASSERT_TRUE(fill_the_loops_queue());
        }
        arm(nth);
        try {
            static_cast<void>(client->push_request(std::move(elsewhere), std::move(callback)));
        } catch (std::bad_alloc const &) {
            run.threw = true;
        }
        run.fired = disarm();
        callback  = nullptr;
        EXPECT_EQ(run.before, 1) << "allocation " << nth << ": the answer owed is heard on the turn, " << (run.heard ? "behind" : "before")
                                 << " ours";
        turns(4);
        EXPECT_EQ(run.heard + (run.threw ? 1 : 0), 1) << "allocation " << nth << ": heard " << run.heard << ", threw " << run.threw;
        run.destroying = true; // no turn is left to hear a refusal on: the first is answered inside its push
        client.reset();
        turns();
    });
}

// The same with nothing owed, pushed from a callback of the client's: the turn that hears its refusal is asked of the loop by
// this push. Refused that too, the refusal is heard inside the push: nothing else is due to ask a turn, and nobody was told.
TYPED_TEST(ClientAllocFailure, ARefusalNoTurnCanBeAskedForIsHeardOrItsPushThrows) {
    QBM_CLIENT_ALLOC_SKIP_IN_MSVC_DEBUG();
    qb::io::async::init();
    every_allocation(
        [](std::size_t const nth, Told &run, bool const full) {
            auto              client = make_client<TypeParam>();
            qb::http::Request elsewhere{qb::io::uri{TypeParam::another}};
            auto              again    = elsewhere;
            auto              callback = watched<TypeParam>(*client, run);
            if (full) {
                ASSERT_TRUE(fill_the_loops_queue());
            }
            ASSERT_TRUE(client->push_request(elsewhere, [&](qb::http::Response) {
                ++run.before;
                arm(nth);
                try {
                    static_cast<void>(client->push_request(std::move(again), std::move(callback)));
                } catch (std::bad_alloc const &) {
                    run.threw = true;
                }
                run.fired = disarm();
                callback  = nullptr;
            }));
            turns(4);
            EXPECT_EQ(run.heard + (run.threw ? 1 : 0), 1) << "allocation " << nth << ": heard " << run.heard << ", threw " << run.threw;
            run.destroying = true;
            client.reset();
            turns();
        },
        1);
}

// A queued request that disconnect() fails while an answer is owed: its answer is given where the client has no caller to hear
// of a failure. An allocation that fails there is logged, or leaves disconnect(), or the answer is heard at once: the process
// goes on, what was owed before is heard, and the closure ends once.
TYPED_TEST(ClientAllocFailure, AQueuedRequestFailedBehindAKeptAnswerNeverEndsTheProcess) {
    QBM_CLIENT_ALLOC_SKIP_IN_MSVC_DEBUG();
    qb::io::async::init();
    failed_by_its_disconnect<TypeParam>(true);
}

// The same with nothing owed: the answer is given inside the disconnect(), and what the client asks of the loop to outlive
// the callback may be refused too.
TYPED_TEST(ClientAllocFailure, AQueuedRequestAnsweredAtOnceNeverEndsTheProcess) {
    QBM_CLIENT_ALLOC_SKIP_IN_MSVC_DEBUG();
    qb::io::async::init();
    failed_by_its_disconnect<TypeParam>(false);
}

// A client destroyed with no memory left, whichever allocation of its destructor is the first to fail. Two requests queued, a
// batch and a connect(): each callback is heard and ends once, and what its end asks finds the client whole.
TYPED_TEST(ClientAllocFailure, AClientDestroyedWithNoMemoryLeftEndsEveryCallbackOnce) {
    QBM_CLIENT_ALLOC_SKIP_IN_MSVC_DEBUG();
    qb::io::async::init();
    using client_type = typename TypeParam::client_type;
    struct Asks {
        client_type &client;
        int         &ends;
        int         &refused; ///< Ends of the callbacks the client refused under these ends
        ~Asks() {
            const Admitted own;
            ++ends;
            static_cast<void>(client.push_request(qb::http::Request{qb::io::uri{TypeParam::another}}, [](qb::http::Response) {}));
            const std::shared_ptr<int> other(&refused, [](int *const at) { ++*at; });
            EXPECT_FALSE(client.connect([other](bool, std::string const &) {}));
            client.disconnect();
        }
    };
    for (std::size_t nth = 1;; ++nth) {
        int        ends = 0, heard = 0, refused = 0;
        auto       client = make_client<TypeParam>();
        const auto held   = [&] {
            return std::shared_ptr<Asks>(new Asks{*client, ends, refused});
        };
        const qb::http::Request request{qb::io::uri{std::string(TypeParam::origin) + "/f"}};
        for (int i = 0; i < 2; ++i) {
            ASSERT_TRUE(client->push_request(request, [&heard, held = held()](qb::http::Response) { ++heard; }));
        }
        ASSERT_TRUE(client->push_requests({request, request}, [&heard, held = held()](std::vector<qb::http::Response>) { ++heard; }));
        ASSERT_TRUE(client->connect([&heard, held = held()](bool, std::string const &) { ++heard; }));
        ASSERT_EQ(heard + ends, 0);
        arm(nth, true);
        client.reset();
        const bool fired = disarm();
        EXPECT_EQ(ends, 4) << "no memory from allocation " << nth << " on";
        EXPECT_EQ(refused, 4) << "no memory from allocation " << nth << " on: a refused callback never ended";
        EXPECT_EQ(heard, 4) << "no memory from allocation " << nth << " on: a callback ended unheard";
        turns();
        if (!fired)
            break;
        ASSERT_LT(nth, 4000u) << "the destructor never ends";
    }
}

// Queued requests alone, and the end of the first unheard closes the client again: the queue it empties is not the one being
// destroyed. Where a std::deque's move asks for memory (libstdc++), the close of the destructor leaves them all in it.
TYPED_TEST(ClientAllocFailure, AQueuedRequestThatEndsUnheardMayCloseItsClient) {
    QBM_CLIENT_ALLOC_SKIP_IN_MSVC_DEBUG();
    qb::io::async::init();
    using client_type = typename TypeParam::client_type;
    struct Closes {
        client_type &client;
        int         &ends;
        ~Closes() {
            const Admitted own;
            ++ends;
            client.disconnect();
        }
    };
    for (std::size_t nth = 1;; ++nth) {
        int                     ends = 0, heard = 0;
        auto                    client = make_client<TypeParam>();
        const qb::http::Request request{qb::io::uri{std::string(TypeParam::origin) + "/f"}};
        for (int i = 0; i < 3; ++i) {
            std::shared_ptr<Closes> held(new Closes{*client, ends});
            ASSERT_TRUE(client->push_request(request, [&heard, held = std::move(held)](qb::http::Response) { ++heard; }));
        }
        arm(nth, true);
        client.reset();
        const bool fired = disarm();
        EXPECT_EQ(ends, 3) << "no memory from allocation " << nth << " on";
        EXPECT_LE(heard, 3);
        turns();
        if (!fired) {
            EXPECT_EQ(heard, 3) << "with no failure";
            break;
        }
        ASSERT_LT(nth, 4000u) << "the destructor never ends";
    }
}

#if QB_HAS_SSL
// A request that waits until what came behind an answer is read goes on the client's turn (Huly QB-1471). Refused the memory to
// ask for that turn, it goes at once: behind a TLS session ticket, which ends nothing, no other event would send it.
TEST(ClientAllocFailureHttp1, ARequestNoTurnCanBeAskedForGoesAtOnce) {
    QBM_CLIENT_ALLOC_SKIP_IN_MSVC_DEBUG();
    using namespace std::chrono_literals;
    qb::io::async::init();
    const qb::http::test::tls_identity identity("127.0.0.1");
    for (std::size_t nth = 1;; ++nth) {
        qb::io::tcp::ssl::listener listener;
        listener.init(identity.context());
        ASSERT_EQ(listener.listen_v4(0, "127.0.0.1"), 0);
        ASSERT_EQ(listener.set_nonblocking(true), 0);
        const auto origin = "https://127.0.0.1:" + std::to_string(listener.local_endpoint().port());
        auto       client = qb::http1::make_client(origin);
        client->set_verify_peer(false);
        client->set_request_timeout(qb::duration::zero());
        bool       armed = false, fired = false, ticket = false;
        int        heard = 0;
        const auto get   = [&origin](char const *path) {
            return qb::http::Request{qb::io::uri{origin + path}};
        };
        ASSERT_TRUE(client->push_request(get("/a"), [&](qb::http::Response) {
            armed = fill_the_loops_queue();
            arm(nth);
        }));
        ASSERT_TRUE(client->push_request(get("/b"), [&heard](qb::http::Response) { ++heard; }));
        qb::io::tcp::ssl::socket server;
        for (const auto end = std::chrono::steady_clock::now() + 10s; heard == 0 && std::chrono::steady_clock::now() < end;) {
            qb::io::async::run(EVRUN_NOWAIT);
            if (std::exchange(armed, false))
                fired = disarm();
            if (!server.is_open()) {
                server = listener.accept();
                if (server.is_open())
                    server.set_nonblocking(true);
                continue;
            }
            char octets[4096];
            if (server.read(octets, sizeof(octets)) <= 0)
                continue;
            constexpr std::string_view ok = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
            ASSERT_EQ(server.write(ok.data(), ok.size()), static_cast<int>(ok.size()));
            if (!std::exchange(ticket, true)) {
                auto *const ssl = server.ssl_handle();
                ASSERT_TRUE(SSL_new_session_ticket(ssl) == 1 && SSL_do_handshake(ssl) == 1);
            }
        }
        ASSERT_EQ(heard, 1) << "allocation " << nth << ": the second request waits for ever";
        client->disconnect();
        turns(4);
        if (!fired) {
            EXPECT_GT(nth, 1u) << "no allocation was refused";
            break;
        }
        ASSERT_LT(nth, 4000u) << "the armed part never ends";
    }
}

// Arming the reconnection cannot fail: with no memory left, the policy asked for is the one the client follows.
TEST(ClientAllocFailureHttp2, AReconnectionPolicyIsArmedWithNoMemoryLeft) {
    QBM_CLIENT_ALLOC_SKIP_IN_MSVC_DEBUG();
    using namespace std::chrono_literals;
    qb::io::async::init();
    auto       client = make_client<Http2>();
    int        first = 0, second = 0;
    const auto soon = [](int &told) {
        return qb::http2::RetryPolicy{}.with_initial_delay(1ms).with_multiplier(1.0).with_jitter(false).with_max_attempts(3).with_on_retry(
            [&told, apart = std::array<char, 96>{}](int, qb::duration) { told += 1 + apart[0]; });
    };
    for (int *const told : {&first, &second}) {
        auto policy = soon(*told);
        arm(1, true);
        client->enable_auto_reconnect(std::move(policy));
        EXPECT_FALSE(disarm()) << "an allocation was asked for";
    }
    // Pushed back as it fails: the client waits between two attempts, and tells the hook before each wait.
    std::function<void(qb::http::Response const &)> again = [&](qb::http::Response const &) {
        if (first + second == 0)
            static_cast<void>(client->push_request(qb::http::Request{qb::io::uri{std::string(Http2::origin) + "/f"}}, again));
    };
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri{std::string(Http2::origin) + "/f"}}, again));
    ASSERT_TRUE(pump([&] { return first + second > 0; }, 30s)) << "no hook was told of a wait";
    client->disconnect();
    turns();
    EXPECT_EQ(first, 0);
    EXPECT_GT(second, 0) << "the policy armed with no memory left was dropped";
}
#endif
