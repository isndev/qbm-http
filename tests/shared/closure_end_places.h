/**
 * @file closure_end_places.h (qbm-http tests)
 * @brief Where the module ends the closure of a callback that is not answered as a request is: a push the client takes back,
 *        a connect(), a refusal pushed back, a push made while the client is destroyed, a stream's on_drain() (Huly QB-1284).
 *
 * The end of a closure is the program's code: it may push, connect, disconnect, abort a stream. The callbacks held are ended
 * where such a call is legal -- no table is being read, and nothing that call adds is lost. Each case has the end of a
 * closure do one of these where a callback is let go of, and reads what the program hears: every callback accepted, once.
 * AddressSanitizer names a table that was read across such an end. The last case reads whose object each of them calls.
 *
 * Uses the kits and the helpers of closure_end.h; the kits of the clients that carry several requests at a time also say
 * how many (`carries(client, count)`).
 *
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 */
#pragma once

#include <algorithm>
#include <array>
#include <functional>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "closure_end.h"

namespace closure_end_test {

/// A request for @p path of the kit's server.
[[nodiscard]] inline qb::http::Request
get(char const *const path) {
    qb::http::Request request;
    request.method() = qb::http::Method::GET;
    request.uri()    = qb::io::uri(path);
    return request;
}

/// A request whose field no client can write: it is refused where it is sent.
[[nodiscard]] inline qb::http::Request
unwritable() {
    auto request = get("/ok");
    request.set_header("X-Broken", "a\r\nb: c");
    return request;
}

// ---- a push taken back
// The pass of a push sends what waited before it: the callback of a request refused there throws out of that push, whose own
// request is taken back unheard. Where the client finds it is the case's: in the queue, in flight, or answered already --
// refused, its answer owed to the client's turn --, sent there by a pass that the throwing callback ran by pushing.

enum class Found { queued, in_flight, owed };

/// The callback of the push that is taken back.
[[nodiscard]] inline std::function<void(qb::http::Response)>
taken_back_callback(Plan &plan, Kept const kept, bool const shared) {
    if (shared) {
        return [acts = std::make_shared<Acts>(plan), apart = std::array<char, 96>{}](qb::http::Response) {
            acts->seen().answered += 1 + apart[0];
        };
    }
    if (kept == Kept::in_place) {
        return [acts = Acts{plan}](qb::http::Response) {
            ++acts.seen().answered;
        };
    }
    return [acts = Acts{plan}, apart = std::array<char, 96>{}](qb::http::Response) {
        acts.seen().answered += 1 + apart[0];
    };
}

/// @p does is what the end of the closure does; @p owed_before the answers owed as the push is taken back, @p refused_by_its_end
/// the pushes that end makes and the client refuses, whose answers are owed too, whatever was owed before.
template <typename Kit>
void
taken_back(Found const found, Does const does, Kept const kept, bool const shared, int const owed_before = 0,
           int const refused_by_its_end = 0) {
    ASSERT_TRUE(Kit::ready());
    qb::io::async::init();
    Seen                                                                        seen;
    Plan                                                                        plan(seen);
    int                                                                         behind  = 0; // answers to the push that runs a pass
    int                                                                         refused = 0;
    int                                                                         asked   = 0; // pushes of another origin, and their answers
    std::vector<std::shared_ptr<qb::http::Context<typename Kit::session_type>>> in_flight;
    const auto                                                                  hold = get("/hold");
    const auto                                                                  ok   = get("/ok");
    const qb::http::Request elsewhere{qb::io::uri("http://127.0.0.1:1/ok")}; // refused inside its push: its answer is owed
    Kit                     kit;
    kit.server->router().get("/hold", [&in_flight](auto ctx) { in_flight.push_back(std::move(ctx)); });
    kit.server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
    kit.server->router().compile();
    ASSERT_TRUE(kit.listen());
    auto        client = kit.client();
    auto *const raw    = client.get();
    client->set_request_timeout(30s);
    Kit::carries(*client, 1);
    ASSERT_TRUE(client->push_request(hold, [&seen](qb::http::Response) { ++seen.first; }));
    ASSERT_TRUE(pump([&in_flight] { return in_flight.size() == 1; })) << "the request never reached the server";

    const auto refuse = [&, raw](int const count) {
        for (int i = 0; i < count; ++i) {
            ++asked;
            static_cast<void>(raw->push_request(elsewhere, [&refused](qb::http::Response) { ++refused; }));
        }
    };
    // Queued behind the first: the pass of the push below refuses it, and its callback throws out of that push.
    ASSERT_TRUE(client->push_request(unwritable(), [&, raw](qb::http::Response) {
        plan.armed = true; // what ends from here is what the client lets go of
        if (found != Found::queued)
            static_cast<void>(raw->push_request(ok, [&behind](qb::http::Response) { ++behind; })); // its pass sends what waits
        refuse(owed_before);
        throw std::runtime_error("the callback of a refused request");
    }));
    Kit::carries(*client, 100);
    const auto act = deed(does, client, seen, ok);
    plan.then      = [&, act] {
        act();
        if (plan.acted == 1) {
            const int heard = refused;
            refuse(refused_by_its_end);
            EXPECT_EQ(refused, heard) << "a refusal of a push its end makes was heard inside that end";
        }
    };
    EXPECT_THROW(static_cast<void>(client->push_request(found == Found::owed ? unwritable() : ok, taken_back_callback(plan, kept, shared))),
                 std::runtime_error);
    ASSERT_GE(plan.acted, 1) << "the closure of the push taken back never ended";
    EXPECT_TRUE(pump([&] {
        return refused == asked && behind == (found == Found::queued ? 0 : 1) && (does != Does::pushes || seen.second == plan.acted)
               && (does != Does::disconnects || seen.first == 1);
    })) << "refusals heard "
        << refused << " of " << asked << ", the push of the pass " << behind << ", pushes of the closure's end " << seen.second << " of "
        << plan.acted << ", the first request " << seen.first;
    turns();
    plan.armed = false; // what ends from here ends with the client
    in_flight.clear();
    client.reset();
    turns();
    kit.server.reset();
    turns();
    EXPECT_EQ(seen.answered, 0) << "a request taken back was answered";
    EXPECT_EQ(refused, asked);
    EXPECT_EQ(seen.second, does == Does::pushes ? plan.acted : 0);
}

template <typename Kit>
class TakenBackClosureEnd : public ::testing::Test {};
TYPED_TEST_SUITE_P(TakenBackClosureEnd);
GTEST_ALLOW_UNINSTANTIATED_PARAMETERIZED_TEST(TakenBackClosureEnd); // the HTTP/1.1 client takes no push back

TYPED_TEST_P(TakenBackClosureEnd, ControlItsEndDoesNothing) {
    taken_back<TypeParam>(Found::queued, Does::nothing, Kept::in_place, false);
}
TYPED_TEST_P(TakenBackClosureEnd, FromTheQueueItsEndsDisconnect) {
    taken_back<TypeParam>(Found::queued, Does::disconnects, Kept::in_place, false);
}
TYPED_TEST_P(TakenBackClosureEnd, FromTheQueueItsEndsPush) {
    taken_back<TypeParam>(Found::queued, Does::pushes, Kept::in_place, false);
}
TYPED_TEST_P(TakenBackClosureEnd, FromTheQueueASharedObjectsEndDisconnects) {
    taken_back<TypeParam>(Found::queued, Does::disconnects, Kept::apart, true);
}
TYPED_TEST_P(TakenBackClosureEnd, FromTheQueueASharedObjectsEndPushes) {
    taken_back<TypeParam>(Found::queued, Does::pushes, Kept::apart, true, 0, 1);
}
TYPED_TEST_P(TakenBackClosureEnd, InFlightItsEndsDisconnect) {
    taken_back<TypeParam>(Found::in_flight, Does::disconnects, Kept::in_place, false);
}
TYPED_TEST_P(TakenBackClosureEnd, InFlightTheEndOfAClosureKeptApartDisconnects) {
    taken_back<TypeParam>(Found::in_flight, Does::disconnects, Kept::apart, false);
}
TYPED_TEST_P(TakenBackClosureEnd, InFlightASharedObjectsEndDisconnects) {
    taken_back<TypeParam>(Found::in_flight, Does::disconnects, Kept::apart, true);
}
TYPED_TEST_P(TakenBackClosureEnd, InFlightASharedObjectsEndPushes) {
    taken_back<TypeParam>(Found::in_flight, Does::pushes, Kept::apart, true);
}
TYPED_TEST_P(TakenBackClosureEnd, WithItsAnswerOwedASharedObjectsEndDisconnects) {
    taken_back<TypeParam>(Found::owed, Does::disconnects, Kept::apart, true);
}
TYPED_TEST_P(TakenBackClosureEnd, WithItsAnswerOwedASharedObjectsEndPushesFourHundredRefusals) {
    taken_back<TypeParam>(Found::owed, Does::nothing, Kept::apart, true, 4, 400);
}
TYPED_TEST_P(TakenBackClosureEnd, WithItsAnswerOwedBehindManyItsEndsPushFourHundredRefusals) {
    taken_back<TypeParam>(Found::owed, Does::nothing, Kept::in_place, false, 200, 400);
}

REGISTER_TYPED_TEST_SUITE_P(TakenBackClosureEnd, ControlItsEndDoesNothing, FromTheQueueItsEndsDisconnect, FromTheQueueItsEndsPush,
                            FromTheQueueASharedObjectsEndDisconnects, FromTheQueueASharedObjectsEndPushes, InFlightItsEndsDisconnect,
                            InFlightTheEndOfAClosureKeptApartDisconnects, InFlightASharedObjectsEndDisconnects, InFlightASharedObjectsEndPushes,
                            WithItsAnswerOwedASharedObjectsEndDisconnects, WithItsAnswerOwedASharedObjectsEndPushesFourHundredRefusals,
                            WithItsAnswerOwedBehindManyItsEndsPushFourHundredRefusals);

// ---- a connect()
/// Several connect() callbacks waiting for one attempt, each closure holding its object by value: every end of every copy
/// the client makes -- as it keeps the next one, as it hands them over, as it tells them -- asks for another connection, six
/// times at most, and once a closure at least: one a library keeps apart ends once. Every callback of a connect() the client accepted is heard
/// once, those ends' included; @p served or not.
template <typename Kit>
void
several_connects(bool const served) {
    ASSERT_TRUE(Kit::ready());
    qb::io::async::init();
    Seen seen;
    Plan plan(seen);
    int  accepted = 0; // connect() calls that started or joined an attempt
    Kit  kit;
    kit.server->router().compile();
    if (served) {
        ASSERT_TRUE(kit.listen());
    }
    auto        client = kit.client();
    auto *const raw    = client.get();
    client->set_connect_timeout(served ? 30s : 500ms); // with no server, HTTP/3 hears of its failure when it passes

    int  more = 6;
    bool over = false;
    plan.then = [&] {
        if (over || more == 0)
            return;
        --more;
        if (raw->connect([&seen](bool, std::string const &) { ++seen.connects; }))
            ++accepted;
    };
    std::vector<std::function<void(bool, std::string const &)>> made; // the case hands copies, and ends its own unarmed
    for (int i = 0; i < 5; ++i)
        made.push_back([acts = Acts{plan}](bool, std::string const &) { ++acts.seen().connects; });
    plan.armed = true;
    for (auto const &callback : made) {
        if (raw->connect(callback))
            ++accepted;
    }
    plan.armed = false;
    made.clear();
    plan.armed = true;
    EXPECT_TRUE(pump([&] { return seen.connects == accepted; })) << "heard " << seen.connects << " of " << accepted;
    turns();
    over = true;
    EXPECT_LE(more, 6 - 5) << "the closures' ends did not ask for the connections of the case";
    client.reset();
    turns();
    kit.server.reset();
    turns();
    EXPECT_EQ(seen.connects, accepted);
}

template <typename Kit>
class ConnectClosureEnd : public ::testing::Test {};
TYPED_TEST_SUITE_P(ConnectClosureEnd);

TYPED_TEST_P(ConnectClosureEnd, EveryEndConnectsAndEachCallbackIsHeardOnce) {
    several_connects<TypeParam>(true);
}
TYPED_TEST_P(ConnectClosureEnd, WithNoServerEveryEndConnectsAndEachCallbackIsHeardOnce) {
    several_connects<TypeParam>(false);
}

REGISTER_TYPED_TEST_SUITE_P(ConnectClosureEnd, EveryEndConnectsAndEachCallbackIsHeardOnce,
                            WithNoServerEveryEndConnectsAndEachCallbackIsHeardOnce);

// ---- a request pushed back by the end of its callback's closure

/// What the links of a chain of requests read: each one's closure holds a link, whose end pushes the next request.
struct Chain {
    int                   heard              = 0;
    int                   refused            = 0; ///< pushes refused by their return value alone
    int                   ending             = 0; ///< ends of a link on the stack
    int                   deepest            = 0; ///< the most of them at once
    int                   heard_under_an_end = 0;
    int                   left               = 0; ///< requests the ends still push
    std::function<void()> push;
};

struct Link {
    Chain &chain;

    explicit Link(Chain &of) noexcept
        : chain(of) {}
    Link(Link const &)            = delete;
    Link &operator=(Link const &) = delete;
    ~Link() {
        chain.deepest = std::max(chain.deepest, ++chain.ending);
        if (chain.left > 0) {
            --chain.left;
            chain.push();
        }
        --chain.ending;
    }
};

/// The callback of one request of the chain, or of one batch: @p Answered is what it is told.
template <typename Answered = qb::http::Response>
[[nodiscard]] std::function<void(Answered)>
linked(Chain &chain, Kept const kept) {
    auto link = std::make_shared<Link>(chain);
    if (kept == Kept::in_place) {
        return [link = std::move(link)](Answered) {
            ++link->chain.heard;
            link->chain.heard_under_an_end += link->chain.ending;
        };
    }
    return [link = std::move(link), apart = std::array<char, 96>{}](Answered) {
        link->chain.heard += 1 + apart[0];
        link->chain.heard_under_an_end += link->chain.ending;
    };
}

/// What the ends push back: a request of another origin, refused before it is queued, one with a field that cannot be
/// written, refused where it is sent, a batch of two of the first, or an empty batch, answered by the client as well.
enum class Refusal { of_its_origin, where_it_is_sent, of_a_batch, of_nothing };

/// @p length requests the client refuses, each pushed by the end of the closure of the one before it: every refusal is heard
/// on a turn of the client, none from inside the end of a closure, however many.
template <typename Kit>
void
refusals_pushed_back(Refusal const refusal, Kept const kept, int const length) {
    ASSERT_TRUE(Kit::ready());
    qb::io::async::init();
    Chain                   chain;
    int                     first = 0;
    const qb::http::Request refused =
        refusal == Refusal::where_it_is_sent ? unwritable() : qb::http::Request{qb::io::uri("http://127.0.0.1:1/ok")};
    Kit kit;
    kit.server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
    kit.server->router().compile();
    ASSERT_TRUE(kit.listen());
    auto        client = kit.client();
    auto *const raw    = client.get();
    client->set_request_timeout(30s);
    ASSERT_TRUE(client->push_request(get("/ok"), [&first](qb::http::Response) { ++first; }));
    ASSERT_TRUE(pump([&first] { return first == 1; })) << "the client never had its connection";

    chain.left = length - 1;
    chain.push = [&, raw] {
        const bool batch = refusal == Refusal::of_a_batch || refusal == Refusal::of_nothing;
        const auto of    = std::vector<qb::http::Request>(refusal == Refusal::of_a_batch ? 2u : 0u, refused);
        if (!(batch ? raw->push_requests(of, linked<std::vector<qb::http::Response>>(chain, kept))
                    : raw->push_request(refused, linked(chain, kept))))
            ++chain.refused;
    };
    chain.push();
    EXPECT_TRUE(pump([&] { return chain.heard == length; }, 60s)) << "heard " << chain.heard << " of " << length;
    turns();
    EXPECT_EQ(chain.heard, length);
    EXPECT_EQ(chain.refused, 0);
    EXPECT_EQ(chain.left, 0);
    EXPECT_EQ(chain.heard_under_an_end, 0) << "a refusal was heard from inside the end of a closure";
    EXPECT_LE(chain.deepest, 2) << "the ends of the closures are nested";
    client.reset();
    turns();
    kit.server.reset();
    turns();
}

/// A client destroyed with a request in flight, whose closure's end pushes another request, and so on, @p length times: each
/// push is answered there -- heard, or refused by its return value --, and the ends are nested to a depth of their own.
template <typename Kit>
void
pushed_back_while_the_client_is_destroyed(Kept const kept, int const length) {
    ASSERT_TRUE(Kit::ready());
    qb::io::async::init();
    Chain                                                                       chain;
    std::vector<std::shared_ptr<qb::http::Context<typename Kit::session_type>>> in_flight;
    const auto                                                                  hold = get("/hold");
    Kit                                                                         kit;
    kit.server->router().get("/hold", [&in_flight](auto ctx) { in_flight.push_back(std::move(ctx)); });
    kit.server->router().compile();
    ASSERT_TRUE(kit.listen());
    auto        client = kit.client();
    auto *const raw    = client.get();
    client->set_request_timeout(30s);
    chain.left = length;
    chain.push = [&, raw] {
        if (!raw->push_request(hold, linked(chain, kept)))
            ++chain.refused;
    };
    chain.push();
    ASSERT_TRUE(pump([&in_flight] { return in_flight.size() == 1; })) << "the request never reached the server";
    client.reset();
    EXPECT_EQ(chain.left, 0);
    EXPECT_EQ(chain.heard + chain.refused, length + 1) << "a push was neither answered nor refused";
    EXPECT_LE(chain.deepest, 3) << "the ends of the closures are nested";
    in_flight.clear();
    turns();
    kit.server.reset();
    turns();
}

/// A batch answered by its server, its callback's closure holding an object by value: every end of every copy the client
/// makes as it retires the batch pushes another batch, forty times at most, into the table the first one leaves. Every
/// batch is heard once.
template <typename Kit>
void
batches_pushed_by_the_ends_of_a_batch() {
    ASSERT_TRUE(Kit::ready());
    qb::io::async::init();
    Seen seen;
    Plan plan(seen);
    int  pushed = 0;
    Kit  kit;
    kit.server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
    kit.server->router().compile();
    ASSERT_TRUE(kit.listen());
    auto        client = kit.client();
    auto *const raw    = client.get();
    client->set_request_timeout(30s);
    const std::vector<qb::http::Request> two(2, get("/ok"));
    plan.then = [&, raw] {
        while (pushed < 40) {
            ++pushed; // first: the end of a copy the push below makes finds its share taken
            ASSERT_TRUE(raw->push_requests(
                two, [&seen](std::vector<qb::http::Response> const &responses) { seen.second += static_cast<int>(responses.size()); }));
        }
    };
    {
        std::function<void(std::vector<qb::http::Response>)> callback = [acts = Acts{plan}](std::vector<qb::http::Response> const &) {
            ++acts.seen().answered;
        };
        ASSERT_TRUE(raw->push_requests(two, callback));
    } // the case's own copy ends unarmed
    plan.armed = true;
    EXPECT_TRUE(pump([&] { return seen.answered == 1 && seen.second == 80; }, 30s))
        << "the batch heard " << seen.answered << ", answers of the others " << seen.second << " of 80";
    turns();
    EXPECT_EQ(seen.answered, 1);
    EXPECT_EQ(seen.second, 80);
    EXPECT_GE(plan.acted, 1);
    plan.armed = false;
    client.reset();
    turns();
    kit.server.reset();
    turns();
}

/// The callback of a connect(): what its closure's end pushes, a request the client refuses, is heard on the client's turn as
/// what the callback itself pushes is, and so is the next, nine in all. @p connected: the connection is up already.
template <typename Kit>
void
refusals_pushed_by_the_end_of_a_connect(bool const connected) {
    ASSERT_TRUE(Kit::ready());
    qb::io::async::init();
    Chain                   chain;
    int                     told = 0, first = 0;
    const qb::http::Request refused{qb::io::uri("http://127.0.0.1:1/ok")};
    Kit                     kit;
    kit.server->router().compile();
    ASSERT_TRUE(kit.listen());
    auto        client = kit.client();
    auto *const raw    = client.get();
    if (connected) {
        ASSERT_TRUE(raw->connect([&first](bool ok, std::string const &) { first += ok ? 1 : 0; }));
        ASSERT_TRUE(pump([&first] { return first == 1; })) << "the client never had its connection";
    }
    chain.left = 9;
    chain.push = [&, raw] {
        if (!raw->push_request(refused, linked(chain, Kept::apart)))
            ++chain.refused;
    };
    ASSERT_TRUE(raw->connect([link = std::make_shared<Link>(chain), &told](bool ok, std::string const &) { told += ok ? 1 : 0; }));
    EXPECT_TRUE(pump([&] { return told == 1 && chain.heard == 9; })) << "told " << told << ", heard " << chain.heard << " of 9";
    turns();
    EXPECT_EQ(told, 1);
    EXPECT_EQ(chain.heard, 9);
    EXPECT_EQ(chain.refused, 0);
    EXPECT_EQ(chain.heard_under_an_end, 0) << "a refusal was heard from inside the end of a closure";
    client.reset();
    turns();
    kit.server.reset();
    turns();
}

template <typename Kit>
class PushedBackClosureEnd : public ::testing::Test {};
TYPED_TEST_SUITE_P(PushedBackClosureEnd);

TYPED_TEST_P(PushedBackClosureEnd, ARefusalIsHeardOnTheClientsTurn) {
    refusals_pushed_back<TypeParam>(Refusal::of_its_origin, Kept::apart, 9);
}
TYPED_TEST_P(PushedBackClosureEnd, ARefusalToAClosureKeptInPlaceIsHeardOnTheClientsTurn) {
    refusals_pushed_back<TypeParam>(Refusal::of_its_origin, Kept::in_place, 9);
}
TYPED_TEST_P(PushedBackClosureEnd, ARefusalWhereTheRequestIsSentIsHeardOnTheClientsTurn) {
    refusals_pushed_back<TypeParam>(Refusal::where_it_is_sent, Kept::apart, 9);
}
TYPED_TEST_P(PushedBackClosureEnd, ARefusalWhereTheRequestIsSentToAClosureKeptInPlaceIsHeardOnTheClientsTurn) {
    refusals_pushed_back<TypeParam>(Refusal::where_it_is_sent, Kept::in_place, 9);
}
TYPED_TEST_P(PushedBackClosureEnd, ARefusedBatchIsHeardOnTheClientsTurn) {
    refusals_pushed_back<TypeParam>(Refusal::of_a_batch, Kept::apart, 9);
}
TYPED_TEST_P(PushedBackClosureEnd, ARefusedBatchToAClosureKeptInPlaceIsHeardOnTheClientsTurn) {
    refusals_pushed_back<TypeParam>(Refusal::of_a_batch, Kept::in_place, 9);
}
TYPED_TEST_P(PushedBackClosureEnd, AnEmptyBatchIsHeardOnTheClientsTurn) {
    refusals_pushed_back<TypeParam>(Refusal::of_nothing, Kept::apart, 9);
}
TYPED_TEST_P(PushedBackClosureEnd, ARefusalPushedByTheEndOfAConnectIsHeardOnTheClientsTurn) {
    refusals_pushed_by_the_end_of_a_connect<TypeParam>(false);
}
TYPED_TEST_P(PushedBackClosureEnd, ARefusalPushedByTheEndOfAConnectOfAConnectedClientIsHeardOnTheClientsTurn) {
    refusals_pushed_by_the_end_of_a_connect<TypeParam>(true);
}
TYPED_TEST_P(PushedBackClosureEnd, ABatchWhoseEndsPushBatches) {
    batches_pushed_by_the_ends_of_a_batch<TypeParam>();
}
TYPED_TEST_P(PushedBackClosureEnd, FourThousandRefusalsAreHeardOnTheClientsTurns) { // a loop turn each
    refusals_pushed_back<TypeParam>(Refusal::of_its_origin, Kept::apart, 4000);
}
TYPED_TEST_P(PushedBackClosureEnd, WhileTheClientIsDestroyedTwentyThousandPushesAreAnsweredAtABoundedDepth) {
    pushed_back_while_the_client_is_destroyed<TypeParam>(Kept::apart, 20000);
}
TYPED_TEST_P(PushedBackClosureEnd, WhileTheClientIsDestroyedTwentyThousandClosuresKeptInPlaceEndAtABoundedDepth) {
    pushed_back_while_the_client_is_destroyed<TypeParam>(Kept::in_place, 20000);
}

REGISTER_TYPED_TEST_SUITE_P(PushedBackClosureEnd, ARefusalIsHeardOnTheClientsTurn, ARefusalToAClosureKeptInPlaceIsHeardOnTheClientsTurn,
                            ARefusalWhereTheRequestIsSentIsHeardOnTheClientsTurn,
                            ARefusalWhereTheRequestIsSentToAClosureKeptInPlaceIsHeardOnTheClientsTurn, ARefusedBatchIsHeardOnTheClientsTurn,
                            ARefusedBatchToAClosureKeptInPlaceIsHeardOnTheClientsTurn, AnEmptyBatchIsHeardOnTheClientsTurn,
                            ARefusalPushedByTheEndOfAConnectIsHeardOnTheClientsTurn,
                            ARefusalPushedByTheEndOfAConnectOfAConnectedClientIsHeardOnTheClientsTurn, ABatchWhoseEndsPushBatches,
                            FourThousandRefusalsAreHeardOnTheClientsTurns,
                            WhileTheClientIsDestroyedTwentyThousandPushesAreAnsweredAtABoundedDepth,
                            WhileTheClientIsDestroyedTwentyThousandClosuresKeptInPlaceEndAtABoundedDepth);

// ---- the on_drain() callback of a streamed response
enum class Told { as_the_peer_reads, by_a_lost_connection };
/// What the end of an on_drain() callback's closure does to the streams of its connection.
enum class ToTheStreams { nothing, aborts_every_one, aborts_the_next_one, ends_every_one };

/// Streamed responses of one connection, each with more output than the peer has taken and an on_drain() callback waiting:
/// the session tells them all from one pass, as the peer reads or as the connection goes. The end of a callback's closure
/// aborts or ends the streams, which leave the session's table there. Every callback is heard once.
template <typename Kit>
void
drained(Told const told, ToTheStreams const does, Kept const kept) {
    ASSERT_TRUE(Kit::ready());
    qb::io::async::init();
    using session_type = typename Kit::session_type;
    Seen                                                                 seen;
    Plan                                                                 plan(seen);
    int                                                                  answers = 0;
    std::vector<std::shared_ptr<qb::http::ResponseStream<session_type>>> streams;
    std::vector<std::shared_ptr<qb::http::Context<session_type>>>        contexts;
    const std::size_t                                                    count = Kit::carries_one_request_at_a_time ? 1 : 5;
    Kit                                                                  kit;
    kit.server->router().get("/stream", [&](auto ctx) {
        if (auto stream = ctx->begin_stream()) {
            streams.push_back(std::move(stream));
            contexts.push_back(std::move(ctx));
        }
    });
    kit.server->router().compile();
    ASSERT_TRUE(kit.listen());
    auto client = kit.client();
    client->set_request_timeout(30s);
    for (std::size_t i = 0; i < count; ++i)
        ASSERT_TRUE(client->push_request(get("/stream"), [&answers](qb::http::Response) { ++answers; }));
    ASSERT_TRUE(pump([&] { return streams.size() == count; })) << streams.size() << " streams of " << count;
    client->set_auto_reconnect(false);

    plan.then = [&streams, does] {
        const auto held = streams; // the program's own references
        for (auto const &stream : held) {
            if (stream->aborted())
                continue;
            switch (does) {
                case ToTheStreams::nothing:
                    break;
                case ToTheStreams::aborts_every_one:
                    stream->abort();
                    break;
                case ToTheStreams::aborts_the_next_one:
                    stream->abort();
                    return;
                case ToTheStreams::ends_every_one:
                    static_cast<void>(stream->end());
                    break;
            }
        }
    };
    const std::string piece(3 * 1024 * 1024, 'x'); // past what a connection holds for a peer that does not read
    for (auto const &stream : streams)
        ASSERT_EQ(stream->write(piece), qb::http::ResponseStream<session_type>::write_result::taken);
    for (auto const &stream : streams) {
        ASSERT_GT(stream->pending(), stream->low_watermark()) << "nothing to wait for";
        if (kept == Kept::in_place)
            EXPECT_TRUE(stream->on_drain([acts = Acts{plan}] { ++acts.seen().answered; }));
        else
            EXPECT_TRUE(stream->on_drain([acts = Acts{plan}, apart = std::array<char, 96>{}] { acts.seen().answered += 1 + apart[0]; }));
    }
    ASSERT_EQ(seen.answered, 0);
    plan.armed = true;
    if (told == Told::by_a_lost_connection)
        client->disconnect();
    EXPECT_TRUE(pump([&] { return seen.answered == static_cast<int>(count); })) << "heard " << seen.answered << " of " << count;
    turns();
    plan.armed = false;
    EXPECT_GE(plan.acted, static_cast<int>(count));
    for (auto const &stream : streams)
        static_cast<void>(stream->end());
    client.reset();
    turns();
    streams.clear();
    contexts.clear();
    kit.server.reset();
    turns();
    EXPECT_EQ(seen.answered, static_cast<int>(count));
}

/// The refused callback releases its capture. A third registration from that destructor is refused too.
template <typename Kit>
void
drain_callback_refused() {
    ASSERT_TRUE(Kit::ready());
    qb::io::async::init();
    using session_type                                            = typename Kit::session_type;
    int                                                     first = 0, second = 0, third = 0, answers = 0;
    std::shared_ptr<qb::http::ResponseStream<session_type>> stream;
    std::shared_ptr<qb::http::Context<session_type>>        context;
    Kit                                                     kit;
    kit.server->router().get("/stream", [&](auto ctx) {
        stream  = ctx->begin_stream();
        context = std::move(ctx);
    });
    kit.server->router().compile();
    ASSERT_TRUE(kit.listen());
    auto client = kit.client();
    client->set_request_timeout(30s);
    ASSERT_TRUE(client->push_request(get("/stream"), [&answers](qb::http::Response) { ++answers; }));
    ASSERT_TRUE(pump([&stream] { return stream != nullptr; }));
    ASSERT_EQ(stream->write(std::string(3 * 1024 * 1024, 'x')), qb::http::ResponseStream<session_type>::write_result::taken);
    ASSERT_GT(stream->pending(), stream->low_watermark()) << "nothing to wait for";
    {
        Seen seen;
        auto held  = std::make_shared<Held>(seen);
        held->then = [&stream, &third] {
            EXPECT_FALSE(stream->on_drain([&third] { ++third; }));
        };
        EXPECT_TRUE(stream->on_drain([&first] { ++first; }));
        EXPECT_FALSE(stream->on_drain([held = std::move(held), &second] { ++second; }));
        EXPECT_EQ(seen.ends, 1);
    }
    EXPECT_TRUE(pump([&] { return first == 1; })) << "the first callback was lost";
    turns();
    static_cast<void>(stream->end());
    EXPECT_TRUE(pump([&answers] { return answers == 1; }));
    client.reset();
    turns();
    stream.reset();
    context.reset();
    kit.server.reset();
    turns();
    EXPECT_EQ(first, 1);
    EXPECT_EQ(second, 0);
    EXPECT_EQ(third, 0);
}

template <typename Kit>
class DrainClosureEnd : public ::testing::Test {};
TYPED_TEST_SUITE_P(DrainClosureEnd);

TYPED_TEST_P(DrainClosureEnd, ControlItsEndDoesNothing) {
    drained<TypeParam>(Told::as_the_peer_reads, ToTheStreams::nothing, Kept::in_place);
}
TYPED_TEST_P(DrainClosureEnd, AsThePeerReadsItsEndsAbortEveryStream) {
    drained<TypeParam>(Told::as_the_peer_reads, ToTheStreams::aborts_every_one, Kept::in_place);
}
TYPED_TEST_P(DrainClosureEnd, AsThePeerReadsItsEndsAbortTheNextStream) {
    drained<TypeParam>(Told::as_the_peer_reads, ToTheStreams::aborts_the_next_one, Kept::in_place);
}
TYPED_TEST_P(DrainClosureEnd, AsThePeerReadsItsEndsEndEveryStream) {
    drained<TypeParam>(Told::as_the_peer_reads, ToTheStreams::ends_every_one, Kept::in_place);
}
TYPED_TEST_P(DrainClosureEnd, AsThePeerReadsTheEndOfAClosureKeptApartAbortsEveryStream) {
    drained<TypeParam>(Told::as_the_peer_reads, ToTheStreams::aborts_every_one, Kept::apart);
}
TYPED_TEST_P(DrainClosureEnd, AtALostConnectionItsEndsAbortEveryStream) {
    drained<TypeParam>(Told::by_a_lost_connection, ToTheStreams::aborts_every_one, Kept::in_place);
}
TYPED_TEST_P(DrainClosureEnd, AtALostConnectionItsEndsAbortTheNextStream) {
    drained<TypeParam>(Told::by_a_lost_connection, ToTheStreams::aborts_the_next_one, Kept::in_place);
}
TYPED_TEST_P(DrainClosureEnd, TheEndOfARefusedWaitCannotDisplaceTheFirst) {
    drain_callback_refused<TypeParam>();
}

REGISTER_TYPED_TEST_SUITE_P(DrainClosureEnd, ControlItsEndDoesNothing, AsThePeerReadsItsEndsAbortEveryStream,
                            AsThePeerReadsItsEndsAbortTheNextStream, AsThePeerReadsItsEndsEndEveryStream,
                            AsThePeerReadsTheEndOfAClosureKeptApartAbortsEveryStream, AtALostConnectionItsEndsAbortEveryStream,
                            AtALostConnectionItsEndsAbortTheNextStream, TheEndOfARefusedWaitCannotDisplaceTheFirst);

// ---- a callable given by name
/// A callable of any of the module's signatures: how many times this very object was called, and it and its copies together.
class Heard {
    int *_together;

public:
    int here = 0;

    explicit Heard(int &together) noexcept
        : _together(&together) {}

    template <typename... Args>
    void
    operator()(Args &&...) {
        ++here;
        ++*_together;
    }
};

/// A client and its server keep a copy of a callable given by name, and call the caller's own through std::ref.
template <typename Kit>
void
given_by_name() {
    ASSERT_TRUE(Kit::ready());
    qb::io::async::init();
    using session_type                                               = typename Kit::session_type;
    int                                                     together = 0;
    Heard                                                   callable(together);
    std::shared_ptr<qb::http::ResponseStream<session_type>> stream;
    std::shared_ptr<qb::http::Context<session_type>>        context;
    Kit                                                     kit;
    kit.server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
    kit.server->router().get("/stream", [&](auto ctx) {
        stream  = ctx->begin_stream();
        context = std::move(ctx);
    });
    kit.server->router().compile();
    ASSERT_TRUE(kit.listen());
    auto client = kit.client();
    client->set_request_timeout(30s);

    const auto called = [&](int const all, char const *const how) {
        EXPECT_TRUE(pump([&] { return together >= all; })) << how << ": never called";
        EXPECT_EQ(together, all) << how;
    };
    const auto each_way = [&](char const *const door, auto const &gives) {
        SCOPED_TRACE(door);
        const int before = callable.here, all = together;
        ASSERT_TRUE(gives(callable));
        called(all + 1, "by name");
        EXPECT_EQ(callable.here, before) << "the caller's own object was called";
        ASSERT_TRUE(gives(std::ref(callable)));
        called(all + 2, "through std::ref");
        EXPECT_EQ(callable.here, before + 1) << "a copy was called";
    };
    each_way("connect", [&client](auto &&given) { return client->connect(std::forward<decltype(given)>(given)); });
    each_way("push_request", [&client](auto &&given) { return client->push_request(get("/ok"), std::forward<decltype(given)>(given)); });
    each_way("push_requests",
             [&client](auto &&given) { return client->push_requests({get("/ok"), get("/ok")}, std::forward<decltype(given)>(given)); });

    int answers = 0;
    ASSERT_TRUE(client->push_request(get("/stream"), [&answers](qb::http::Response) { ++answers; }));
    ASSERT_TRUE(pump([&stream] { return stream != nullptr; }));
    each_way("on_drain", [&stream](auto &&given) {
        const auto wrote = stream->write(std::string(3 * 1024 * 1024, 'x')); // past what a connection holds unread
        EXPECT_TRUE(stream->on_drain(std::forward<decltype(given)>(given)));
        return wrote == qb::http::ResponseStream<session_type>::write_result::taken;
    });
    static_cast<void>(stream->end());
    EXPECT_TRUE(pump([&answers] { return answers == 1; }));

    const int before = callable.here, all = together;
    EXPECT_TRUE(kit.server->drain(30s, std::ref(callable))); // begun once a server: this way alone
    client->set_auto_reconnect(false);
    client->disconnect();
    called(all + 1, "drain, through std::ref");
    EXPECT_EQ(callable.here, before + 1);
    client.reset();
    stream.reset();
    context.reset();
    turns();
    kit.server.reset();
    turns();
}

template <typename Kit>
class GivenByName : public ::testing::Test {};
TYPED_TEST_SUITE_P(GivenByName);

TYPED_TEST_P(GivenByName, ACallableIsCopiedAndStdRefSharesTheCallersOwn) {
    given_by_name<TypeParam>();
}

REGISTER_TYPED_TEST_SUITE_P(GivenByName, ACallableIsCopiedAndStdRefSharesTheCallersOwn);

} // namespace closure_end_test
