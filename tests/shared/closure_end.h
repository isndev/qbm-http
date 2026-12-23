/**
 * @file closure_end.h (qbm-http tests)
 * @brief What the closure of a request's callback does as it ends, the same cases for the three HTTP clients (Huly
 *        QB-1284).
 *
 * A client keeps the callback of a request until it has called it, then destroys it -- and what the callback's closure
 * holds is destroyed there. A destructor is the program's code: here it calls the client the callback was given to
 * (`disconnect()`, `connect()`, a push) or lets go of the program's last reference to it, each of which a callback
 * may do. Each case gives one answer -- a response, a connection lost, a timeout, the program's own close, a request
 * the client refuses where it sends it -- to a callback whose closure does one of these as it ends, and reads what the
 * program hears: every callback once. AddressSanitizer names a client that was not whole where the closure ended.
 *
 * A suite gives a kit -- its server, its client, how its server ends a connection with a request in flight, the status
 * its client tells of a response that carries `Connection: close` -- and instantiates `ClosureEnd` with it.
 *
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 */
#pragma once

#include <array>
#include <chrono>
#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include <qb/io/async.h>

#include <qbm/http/http.h>

namespace closure_end_test {

using namespace std::chrono_literals;

/// Runs the thread's loop -- the server's and the client's -- until @p done holds, @p budget at most.
template <typename Done>
[[nodiscard]] bool
pump(Done &&done, std::chrono::milliseconds const budget = 5s) {
    const auto deadline = std::chrono::steady_clock::now() + budget;
    while (!done()) {
        if (std::chrono::steady_clock::now() >= deadline)
            return false;
        if (!qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT))
            std::this_thread::sleep_for(1ms);
    }
    return true;
}

/// @p count turns of the thread's loop, each one ended by a task deferred into it: what a callback left for the end of
/// its turn, or for the next one, has run by then. No time is waited for.
inline void
turns(int const count = 3) {
    for (int turn = 0; turn < count; ++turn) {
        bool ended = false;
        qb::io::async::defer([&ended] { ended = true; });
        ASSERT_TRUE(pump([&ended] { return ended; })) << "the loop never ran a deferred task";
    }
}

/// What a case reads. Declared before the server and the client: every callback refers to it.
struct Seen {
    int answered = 0; ///< the calls of the watched request's callback
    int status   = 0; ///< the status it was told
    int ends     = 0; ///< the ends of its closure
    int first    = 0; ///< the calls of the callback of the request before it, where a case has one
    int second   = 0; ///< the calls of the callback of a request its closure's end pushed
    int connects = 0; ///< the calls of the callback of a connect() its closure's end asked
};

/// What the closure of the watched callback holds. Its end is the program's code.
struct Held {
    Seen                 &seen;
    std::function<void()> then;

    explicit Held(Seen &seen_by_the_case) noexcept
        : seen(seen_by_the_case) {}
    Held(Held const &)            = delete;
    Held &operator=(Held const &) = delete;
    ~Held() {
        ++seen.ends;
        if (then)
            then();
    }
};

/// What the closure's end does.
enum class Does { nothing, disconnects, connects, pushes, drops_the_last_reference, disconnects_then_pushes };
/// Where the client keeps the closure: in the callback object itself -- one pointer wide, which a standard library may
/// copy where the client moves the callback --, or apart from it.
enum class Kept { in_place, apart };
/// What the answer says of its connection: nothing, or `Connection: close` -- the end of an HTTP/1.1 connection, and a field
/// a response of HTTP/2 or HTTP/3 may not carry, which their clients answer themselves, under the read (the kit's
/// `told_of_an_answer_that_closes`).
enum class Answer { keeps_its_connection, closes_its_connection };
/// What fails the watched request, in flight: its connection is lost, its timeout passes, the program disconnects.
enum class Ended { by_a_lost_connection, by_its_timeout, by_the_programs_disconnect };

/// The watched callback: it counts its call, and holds @p held and nothing else where it is kept in place.
[[nodiscard]] inline std::function<void(qb::http::Response)>
watched(std::shared_ptr<Held> held, Kept const kept) {
    if (kept == Kept::in_place) {
        return [held = std::move(held)](qb::http::Response response) {
            ++held->seen.answered;
            held->seen.status = static_cast<int>(response.status());
        };
    }
    return [held = std::move(held), apart = std::array<char, 96>{}](qb::http::Response response) {
        ++held->seen.answered;
        held->seen.status = static_cast<int>(response.status()) + apart[0];
    };
}

/// What @p does does to @p client -- the program's reference -- from the end of a closure.
template <typename Client>
[[nodiscard]] std::function<void()>
deed(Does const does, std::shared_ptr<Client> &client, Seen &seen, qb::http::Request const &again) {
    auto *const raw = client.get();
    return [does, raw, &client, &seen, &again] {
        switch (does) {
            case Does::nothing:
                break;
            case Does::disconnects:
                raw->disconnect();
                break;
            case Does::connects:
                static_cast<void>(raw->connect([&seen](bool, std::string const &) { ++seen.connects; }));
                break;
            case Does::pushes:
                static_cast<void>(raw->push_request(again, [&seen](qb::http::Response) { ++seen.second; }));
                break;
            case Does::drops_the_last_reference:
                client.reset();
                break;
            case Does::disconnects_then_pushes:
                raw->disconnect();
                static_cast<void>(raw->push_request(again, [&seen](qb::http::Response) { ++seen.second; }));
                break;
        }
    };
}

/// A request answered by its server: the closure of its callback ends once the callback has returned.
template <typename Kit>
void
answered(Does const does, Kept const kept = Kept::in_place, Answer const answer = Answer::keeps_its_connection) {
    ASSERT_TRUE(Kit::ready());
    qb::io::async::init();
    Seen              seen;
    qb::http::Request request;
    request.method() = qb::http::Method::GET;
    request.uri()    = qb::io::uri("/ok");
    Kit kit;
    kit.server->router().get("/ok", [answer](auto ctx) {
        if (answer == Answer::closes_its_connection)
            ctx->response().set_header("Connection", "close");
        ctx->text("ok");
    });
    kit.server->router().compile();
    ASSERT_TRUE(kit.listen());
    auto client = kit.client();
    client->set_request_timeout(30s); // past every bound below: a client that waits is the failure, not its timeout

    auto held  = std::make_shared<Held>(seen);
    held->then = deed(does, client, seen, request);
    ASSERT_TRUE(client->push_request(request, watched(std::move(held), kept)));
    ASSERT_TRUE(pump([&seen] { return seen.answered == 1 && seen.ends == 1; }))
        << "answered " << seen.answered << ", closure ends " << seen.ends;
    EXPECT_EQ(seen.status, answer == Answer::closes_its_connection ? Kit::told_of_an_answer_that_closes : 200);
    if (does == Does::pushes || does == Does::disconnects_then_pushes) {
        EXPECT_TRUE(pump([&seen] { return seen.second == 1; })) << "the request pushed from the closure's end was never answered";
    }
    if (does == Does::connects) {
        EXPECT_TRUE(pump([&seen] { return seen.connects == 1; })) << "the connect() asked from the closure's end was never answered";
    }
    if (does == Does::drops_the_last_reference) {
        EXPECT_EQ(client, nullptr);
    }
    turns();
    client.reset();
    turns();
    kit.server.reset();
    turns();
    EXPECT_EQ(seen.answered, 1);
    EXPECT_EQ(seen.ends, 1);
    EXPECT_EQ(seen.second, does == Does::pushes || does == Does::disconnects_then_pushes ? 1 : 0);
    EXPECT_EQ(seen.connects, does == Does::connects ? 1 : 0);
}

/// A request in flight that fails: the closure of its callback ends once the callback has heard the failure.
template <typename Kit>
void
failed(Ended const ended, Does const does) {
    ASSERT_TRUE(Kit::ready());
    qb::io::async::init();
    Seen                                                                        seen;
    std::vector<std::shared_ptr<qb::http::Context<typename Kit::session_type>>> in_flight;
    qb::http::Request                                                           request;
    request.method() = qb::http::Method::GET;
    request.uri()    = qb::io::uri("/hold");
    Kit kit;
    kit.server->router().get("/hold", [&in_flight](auto ctx) { in_flight.push_back(std::move(ctx)); });
    kit.server->router().compile();
    ASSERT_TRUE(kit.listen());
    auto        client = kit.client();
    auto *const raw    = client.get();
    client->set_request_timeout(ended == Ended::by_its_timeout ? qb::duration(300ms) : qb::duration(30s));

    auto held  = std::make_shared<Held>(seen);
    held->then = deed(does, client, seen, request);
    ASSERT_TRUE(client->push_request(request, watched(std::move(held), Kept::in_place)));
    ASSERT_TRUE(pump([&in_flight] { return in_flight.size() == 1; })) << "the request never reached the server";
    ASSERT_EQ(seen.answered, 0);
    switch (ended) {
        case Ended::by_a_lost_connection:
            kit.end(*in_flight.front());
            break;
        case Ended::by_its_timeout:
            break;
        case Ended::by_the_programs_disconnect:
            raw->disconnect(); // from the case's own turn: no callback of the client under it
            break;
    }
    ASSERT_TRUE(pump([&seen] { return seen.answered == 1 && seen.ends == 1; })) << "told " << seen.answered << ", closure ends " << seen.ends;
    EXPECT_NE(seen.status, 200);
    if (does == Does::drops_the_last_reference) {
        EXPECT_EQ(client, nullptr);
    }
    turns();
    client.reset();
    turns();
    in_flight.clear();
    kit.server.reset();
    turns();
    EXPECT_EQ(seen.answered, 1);
    EXPECT_EQ(seen.ends, 1);
}

/// A request the client refuses where it sends it -- a field it cannot write --, queued behind another: on a
/// connection that carries one request at a time it is sent, and refused, under the answer of the one before it.
template <typename Kit>
void
refused_behind_another(Does const does) {
    ASSERT_TRUE(Kit::ready());
    qb::io::async::init();
    Seen              seen;
    qb::http::Request request;
    request.method()             = qb::http::Method::GET;
    request.uri()                = qb::io::uri("/ok");
    qb::http::Request unwritable = request;
    unwritable.set_header("X-Broken", "a\r\nb: c");
    Kit kit;
    kit.server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
    kit.server->router().compile();
    ASSERT_TRUE(kit.listen());
    auto client = kit.client();
    client->set_request_timeout(30s);

    auto held  = std::make_shared<Held>(seen);
    held->then = deed(does, client, seen, request);
    ASSERT_TRUE(client->push_request(request, [&seen](qb::http::Response) { ++seen.first; }));
    static_cast<void>(client->push_request(unwritable, watched(std::move(held), Kept::in_place)));
    ASSERT_TRUE(pump([&seen] { return seen.first == 1 && seen.answered == 1 && seen.ends == 1; }))
        << "the first answered " << seen.first << ", the refused one told " << seen.answered << ", closure ends " << seen.ends;
    EXPECT_NE(seen.status, 200);
    turns();
    client.reset();
    turns();
    kit.server.reset();
    turns();
    EXPECT_EQ(seen.first, 1);
    EXPECT_EQ(seen.answered, 1);
    EXPECT_EQ(seen.ends, 1);
}

template <typename Kit>
class ClosureEnd : public ::testing::Test {};
TYPED_TEST_SUITE_P(ClosureEnd);

TYPED_TEST_P(ClosureEnd, ControlTheClosuresEndDoesNothing) {
    answered<TypeParam>(Does::nothing);
}
TYPED_TEST_P(ClosureEnd, TheClosuresEndDisconnects) {
    answered<TypeParam>(Does::disconnects);
}
TYPED_TEST_P(ClosureEnd, TheEndOfAClosureKeptApartDisconnects) {
    answered<TypeParam>(Does::disconnects, Kept::apart);
}
TYPED_TEST_P(ClosureEnd, TheClosuresEndConnects) {
    answered<TypeParam>(Does::connects);
}
TYPED_TEST_P(ClosureEnd, TheClosuresEndPushes) {
    answered<TypeParam>(Does::pushes);
}
TYPED_TEST_P(ClosureEnd, TheClosuresEndDropsTheLastReference) {
    answered<TypeParam>(Does::drops_the_last_reference);
}
TYPED_TEST_P(ClosureEnd, TheClosuresEndDisconnectsThenPushes) {
    answered<TypeParam>(Does::disconnects_then_pushes);
}
TYPED_TEST_P(ClosureEnd, TheClosuresEndDisconnectsAfterAnAnswerThatClosesItsConnection) {
    answered<TypeParam>(Does::disconnects, Kept::in_place, Answer::closes_its_connection);
}
TYPED_TEST_P(ClosureEnd, ControlAtALostConnectionTheClosuresEndDoesNothing) {
    failed<TypeParam>(Ended::by_a_lost_connection, Does::nothing);
}
TYPED_TEST_P(ClosureEnd, AtALostConnectionTheClosuresEndDisconnects) {
    failed<TypeParam>(Ended::by_a_lost_connection, Does::disconnects);
}
TYPED_TEST_P(ClosureEnd, AtALostConnectionTheClosuresEndDropsTheLastReference) {
    failed<TypeParam>(Ended::by_a_lost_connection, Does::drops_the_last_reference);
}
TYPED_TEST_P(ClosureEnd, ControlAtATimeoutTheClosuresEndDoesNothing) {
    failed<TypeParam>(Ended::by_its_timeout, Does::nothing);
}
TYPED_TEST_P(ClosureEnd, AtATimeoutTheClosuresEndDisconnects) {
    failed<TypeParam>(Ended::by_its_timeout, Does::disconnects);
}
TYPED_TEST_P(ClosureEnd, AtATimeoutTheClosuresEndDropsTheLastReference) {
    failed<TypeParam>(Ended::by_its_timeout, Does::drops_the_last_reference);
}
TYPED_TEST_P(ClosureEnd, AtTheProgramsDisconnectTheClosuresEndDisconnects) {
    failed<TypeParam>(Ended::by_the_programs_disconnect, Does::disconnects);
}
TYPED_TEST_P(ClosureEnd, AtTheProgramsDisconnectTheClosuresEndDropsTheLastReference) {
    failed<TypeParam>(Ended::by_the_programs_disconnect, Does::drops_the_last_reference);
}
TYPED_TEST_P(ClosureEnd, ControlAtARefusalBehindAnotherRequestTheClosuresEndDoesNothing) {
    refused_behind_another<TypeParam>(Does::nothing);
}
TYPED_TEST_P(ClosureEnd, AtARefusalBehindAnotherRequestTheClosuresEndDisconnects) {
    refused_behind_another<TypeParam>(Does::disconnects);
}
TYPED_TEST_P(ClosureEnd, AtARefusalBehindAnotherRequestTheClosuresEndDropsTheLastReference) {
    refused_behind_another<TypeParam>(Does::drops_the_last_reference);
}

REGISTER_TYPED_TEST_SUITE_P(ClosureEnd, ControlTheClosuresEndDoesNothing, TheClosuresEndDisconnects, TheEndOfAClosureKeptApartDisconnects,
                            TheClosuresEndConnects, TheClosuresEndPushes, TheClosuresEndDropsTheLastReference,
                            TheClosuresEndDisconnectsThenPushes, TheClosuresEndDisconnectsAfterAnAnswerThatClosesItsConnection,
                            ControlAtALostConnectionTheClosuresEndDoesNothing, AtALostConnectionTheClosuresEndDisconnects,
                            AtALostConnectionTheClosuresEndDropsTheLastReference, ControlAtATimeoutTheClosuresEndDoesNothing,
                            AtATimeoutTheClosuresEndDisconnects, AtATimeoutTheClosuresEndDropsTheLastReference,
                            AtTheProgramsDisconnectTheClosuresEndDisconnects, AtTheProgramsDisconnectTheClosuresEndDropsTheLastReference,
                            ControlAtARefusalBehindAnotherRequestTheClosuresEndDoesNothing,
                            AtARefusalBehindAnotherRequestTheClosuresEndDisconnects,
                            AtARefusalBehindAnotherRequestTheClosuresEndDropsTheLastReference);

} // namespace closure_end_test
