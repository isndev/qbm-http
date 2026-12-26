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
 * A closure holds what does this through a share of one object (`Held`: one end, with the last copy of the closure) or by
 * value (`Acts`: one end a copy). A standard library may copy a closure it keeps in place where a callback is moved, so
 * that one callback has several ends, some before its call: each of them is the program's code as well.
 *
 * A suite gives a kit -- its server, its client, how its server ends a connection with a request in flight, the status
 * its client tells of a response that carries `Connection: close` -- and instantiates `ClosureEnd` with it.
 *
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 */
#pragma once

#include <algorithm>
#include <array>
#include <chrono>
#include <functional>
#include <iostream>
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

/// Runs the thread's loop -- the server's and the client's -- until @p done holds, @p budget of the loop's own time at
/// most: a turn counts for 5 ms at most, so a thread the host holds does not spend it.
template <typename Done>
[[nodiscard]] bool
pump(Done &&done, std::chrono::milliseconds const budget = 30s) {
    std::chrono::nanoseconds left = budget;
    for (auto last = std::chrono::steady_clock::now(); !done();) {
        const auto now = std::chrono::steady_clock::now();
        left -= std::min<std::chrono::nanoseconds>(now - last, 5ms);
        last = now;
        if (left <= 0ns)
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
    int kept     = 0; ///< the calls of the callback of an empty batch the first request's callback pushes: an answer kept for a turn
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

/// What every copy of an object held by value does as it ends, once the case has armed it.
struct Plan {
    Seen                 &seen;
    std::function<void()> then;
    bool                  armed  = false; ///< set by the case: what ends while it makes the callback does nothing
    int                   acted  = 0;     ///< the ends that ran `then`
    int                   before = 0;     ///< those of them that came before the callback was called
    int                   copies = 0;     ///< the copies made while armed, of a closure that acts at one (ActsAsItIsMoved)

    explicit Plan(Seen &seen_by_the_case) noexcept
        : seen(seen_by_the_case) {}
    Plan(Plan const &)            = delete;
    Plan &operator=(Plan const &) = delete;
};

/// What the closure of the watched callback holds BY VALUE, one pointer wide: every copy of the closure has its own, and
/// each one ends by itself. A standard library may copy a closure it keeps in place where the client moves the callback,
/// and end the one it copied from there or later: one callback, several ends, each of them the program's code.
class Acts {
    Plan *_plan;

public:
    explicit Acts(Plan &plan) noexcept
        : _plan(&plan) {}
    Acts(Acts const &) noexcept   = default;
    Acts &operator=(Acts const &) = delete;
    ~Acts() {
        ++_plan->seen.ends;
        if (!_plan->armed)
            return;
        ++_plan->acted;
        if (_plan->seen.answered == 0)
            ++_plan->before;
        _plan->then();
    }
    [[nodiscard]] Seen &
    seen() const noexcept {
        return _plan->seen;
    }
};

/// The same, that acts once, as the client moves the callback to its place: a library that keeps a closure in the function
/// object copies it for that (libc++, Microsoft's). The first copy is the case's, which hands the callback over.
class ActsAsItIsMoved {
    Plan *_plan;

public:
    explicit ActsAsItIsMoved(Plan &plan) noexcept
        : _plan(&plan) {}
    ActsAsItIsMoved(ActsAsItIsMoved const &other) noexcept
        : _plan(other._plan) {
        if (_plan->armed && ++_plan->copies == 2) {
            ++_plan->acted;
            _plan->then();
        }
    }
    ActsAsItIsMoved &operator=(ActsAsItIsMoved const &) = delete;
    ~ActsAsItIsMoved() {
        ++_plan->seen.ends;
    }
    [[nodiscard]] Seen &
    seen() const noexcept {
        return _plan->seen;
    }
};

/// What the closure's end does.
enum class Does { nothing, disconnects, connects, pushes, drops_the_last_reference, disconnects_then_pushes, connects_and_runs_the_loop };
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

/// The watched callback whose closure holds its object by value: kept in place it is one pointer wide, and the same
/// closure kept apart is the control -- no library copies it, it ends once.
[[nodiscard]] inline std::function<void(qb::http::Response)>
watched(Plan &plan, Kept const kept) {
    if (kept == Kept::in_place) {
        return [acts = Acts{plan}](qb::http::Response response) {
            ++acts.seen().answered;
            acts.seen().status = static_cast<int>(response.status());
        };
    }
    return [acts = Acts{plan}, apart = std::array<char, 96>{}](qb::http::Response response) {
        ++acts.seen().answered;
        acts.seen().status = static_cast<int>(response.status()) + apart[0];
    };
}

/// What a case with a closure held by value reads once its answer is heard: every push an end made is answered, and no
/// copy of the closure is left to end with the client -- each ended where the client called the callback, or kept it.
/// Its line tells how many ends the standard library gave the closure, and how many of them before the call.
template <typename Kit, typename Client>
void
settled(Does const does, Plan &plan, Seen &seen, std::shared_ptr<Client> &client, Kit &kit) {
    if (does == Does::pushes) {
        EXPECT_TRUE(pump([&] { return seen.second == plan.acted; })) << seen.second << " answers to " << plan.acted << " pushes";
    }
    if (does == Does::connects || does == Does::connects_and_runs_the_loop) {
        EXPECT_TRUE(pump([&] { return seen.connects == plan.acted; })) << seen.connects << " answers to " << plan.acted << " connect()s";
    }
    if (does == Does::drops_the_last_reference) {
        EXPECT_EQ(client == nullptr, plan.acted != 0) << "the client is gone when an end dropped it, and then only";
    }
    turns();
    std::cout << "[closure held by value] ends that acted " << plan.acted << ", before the call " << plan.before << ", kept answers heard "
              << seen.kept << std::endl;
    const int ended = seen.ends;
    const int acted = plan.acted;
    plan.armed      = false; // what ends from here ends with the client: counted, and it does nothing
    client.reset();
    turns();
    kit.server.reset();
    turns();
    EXPECT_EQ(seen.answered, 1);
    EXPECT_EQ(seen.ends, ended) << "a copy of the closure was left in the client after its answer";
    EXPECT_EQ(seen.second, does == Does::pushes ? acted : 0);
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
            case Does::connects_and_runs_the_loop:
                static_cast<void>(raw->connect([&seen](bool, std::string const &) { ++seen.connects; }));
                static_cast<void>(pump([raw] { return raw->is_connected(); }));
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

/// A request in flight that fails: the closure of its callback ends once the callback has heard the failure. The
/// timeout runs from the push: where the host was slower than it to bring the connection up, the request is timed out
/// while it waits, which ends the closure as well.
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
    client->set_request_timeout(30s);
    if (ended == Ended::by_its_timeout) {
        // Its connection first, so that the deadline bounds the request alone: a TLS handshake on a loaded machine may take longer.
        bool connected = false;
        ASSERT_TRUE(client->connect([&connected](bool ok, std::string const &) { connected = ok; }));
        ASSERT_TRUE(pump([&connected] { return connected; })) << "the client never had its connection";
        client->set_request_timeout(300ms);
    }

    auto held  = std::make_shared<Held>(seen);
    held->then = deed(does, client, seen, request);
    ASSERT_TRUE(client->push_request(request, watched(std::move(held), Kept::in_place)));
    ASSERT_TRUE(pump([&] { return in_flight.size() == 1 || (ended == Ended::by_its_timeout && seen.answered == 1); }))
        << "the request never reached the server";
    if (ended != Ended::by_its_timeout) {
        ASSERT_EQ(seen.answered, 0);
    }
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

/// A request answered by its server, to a callback whose closure holds its object by value: every end of every copy
/// does @p does.
template <typename Kit>
void
answered_by_value(Does const does, Kept const kept) {
    ASSERT_TRUE(Kit::ready());
    qb::io::async::init();
    Seen              seen;
    Plan              plan(seen);
    qb::http::Request request;
    request.method() = qb::http::Method::GET;
    request.uri()    = qb::io::uri("/ok");
    Kit kit;
    kit.server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
    kit.server->router().compile();
    ASSERT_TRUE(kit.listen());
    auto client = kit.client();
    client->set_request_timeout(30s);

    plan.then = deed(does, client, seen, request);
    ASSERT_TRUE(client->push_request(request, watched(plan, kept)));
    plan.armed = true;
    ASSERT_TRUE(pump([&] { return seen.answered == 1 && plan.acted >= 1; })) << "answered " << seen.answered << ", ends " << plan.acted;
    EXPECT_EQ(seen.status, 200);
    settled(does, plan, seen, client, kit);
}

/// A request in flight whose connection is lost, to a callback whose closure holds its object by value.
template <typename Kit>
void
lost_by_value(Does const does, Kept const kept) {
    ASSERT_TRUE(Kit::ready());
    qb::io::async::init();
    Seen                                                                        seen;
    Plan                                                                        plan(seen);
    std::vector<std::shared_ptr<qb::http::Context<typename Kit::session_type>>> in_flight;
    qb::http::Request                                                           request;
    request.method() = qb::http::Method::GET;
    request.uri()    = qb::io::uri("/hold");
    Kit kit;
    kit.server->router().get("/hold", [&in_flight](auto ctx) { in_flight.push_back(std::move(ctx)); });
    kit.server->router().compile();
    ASSERT_TRUE(kit.listen());
    auto client = kit.client();
    client->set_request_timeout(30s);

    plan.then = deed(does, client, seen, request);
    ASSERT_TRUE(client->push_request(request, watched(plan, kept)));
    plan.armed = true;
    ASSERT_TRUE(pump([&in_flight] { return in_flight.size() == 1; })) << "the request never reached the server";
    ASSERT_EQ(seen.answered, 0);
    kit.end(*in_flight.front());
    ASSERT_TRUE(pump([&] { return seen.answered == 1 && plan.acted >= 1; })) << "told " << seen.answered << ", ends " << plan.acted;
    EXPECT_NE(seen.status, 200);
    in_flight.clear();
    settled(does, plan, seen, client, kit);
}

/// Two requests whose answers come together where the connection carries several: the callback of the first pushes an
/// empty batch -- an answer the client keeps for its turn --, and the answer of the second, read behind it, is kept for
/// that turn too. On a connection that carries one request at a time the second is sent once the first is answered. The
/// closure of the second's callback holds its object by value.
template <typename Kit>
void
answered_behind_a_kept_answer(Does const does, Kept const kept) {
    ASSERT_TRUE(Kit::ready());
    qb::io::async::init();
    Seen                                                           seen;
    Plan                                                           plan(seen);
    std::shared_ptr<qb::http::Context<typename Kit::session_type>> first_in_flight;
    qb::http::Request                                              request;
    request.method()         = qb::http::Method::GET;
    request.uri()            = qb::io::uri("/first");
    qb::http::Request second = request;
    second.uri()             = qb::io::uri("/second");
    qb::http::Request again  = request; // what an end pushes
    again.uri()              = qb::io::uri("/ok");
    Kit kit;
    kit.server->router().get("/first", [&first_in_flight](auto ctx) {
        if (Kit::carries_one_request_at_a_time)
            ctx->text("first");
        else
            first_in_flight = std::move(ctx);
    });
    kit.server->router().get("/second", [&first_in_flight](auto ctx) {
        if (auto first = std::exchange(first_in_flight, nullptr))
            first->text("first");
        ctx->text("second");
    });
    kit.server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
    kit.server->router().compile();
    ASSERT_TRUE(kit.listen());
    auto        client = kit.client();
    auto *const raw    = client.get();
    client->set_request_timeout(30s);

    plan.then = deed(does, client, seen, again);
    ASSERT_TRUE(client->push_request(request, [&seen, raw](qb::http::Response) {
        ++seen.first;
        static_cast<void>(raw->push_requests({}, [&seen](std::vector<qb::http::Response>) { ++seen.kept; }));
    }));
    ASSERT_TRUE(client->push_request(second, watched(plan, kept)));
    plan.armed = true;
    ASSERT_TRUE(pump([&] { return seen.first == 1 && seen.kept == 1 && seen.answered == 1 && plan.acted >= 1; }))
        << "the first answered " << seen.first << ", its batch " << seen.kept << ", the second " << seen.answered << ", ends " << plan.acted;
    EXPECT_EQ(seen.status, 200);
    settled(does, plan, seen, client, kit);
}

/// A request the client refuses inside its push -- another origin than its own --, on a connected client: its answer is
/// given inside that push, and the ends that push makes of the closure's copies are the client's, and armed. The case
/// hands the push a copy of its callback -- nothing of the closure ends at the case's own call, whatever a move does in
/// the standard library -- and ends its own unarmed.
template <typename Kit>
void
refused_inside_its_push(Does const does, Kept const kept) {
    ASSERT_TRUE(Kit::ready());
    qb::io::async::init();
    Seen              seen;
    Plan              plan(seen);
    qb::http::Request request;
    request.method()            = qb::http::Method::GET;
    request.uri()               = qb::io::uri("/ok");
    qb::http::Request elsewhere = request;
    elsewhere.uri()             = qb::io::uri("http://127.0.0.1:1/ok");
    Kit kit;
    kit.server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
    kit.server->router().compile();
    ASSERT_TRUE(kit.listen());
    auto client = kit.client();
    client->set_request_timeout(30s);
    ASSERT_TRUE(client->push_request(request, [&seen](qb::http::Response) { ++seen.first; }));
    ASSERT_TRUE(pump([&seen] { return seen.first == 1; })) << "the client never had its connection";

    plan.then  = deed(does, client, seen, request);
    auto made  = std::make_unique<std::function<void(qb::http::Response)>>(watched(plan, kept));
    plan.armed = true;
    static_cast<void>(client->push_request(elsewhere, *made));
    plan.armed = false;
    made.reset();
    plan.armed = true;
    ASSERT_TRUE(pump([&] { return seen.answered == 1 && plan.acted >= 1; })) << "told " << seen.answered << ", ends " << plan.acted;
    EXPECT_EQ(seen.status, 400);
    settled(does, plan, seen, client, kit);
}

/// A request the client accepts, on a connected client, whose push is armed: what that push itself ends of the closure's
/// copies, as it keeps the callback in its request, acts -- inside the push or as it returns. The case hands a copy and
/// ends its own unarmed, as above. Not a case of the typed suite: a client's file names it.
template <typename Kit>
void
accepted_with_its_push_armed(Does const does) {
    ASSERT_TRUE(Kit::ready());
    qb::io::async::init();
    Seen              seen;
    Plan              plan(seen);
    qb::http::Request request;
    request.method() = qb::http::Method::GET;
    request.uri()    = qb::io::uri("/ok");
    Kit kit;
    kit.server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
    kit.server->router().compile();
    ASSERT_TRUE(kit.listen());
    auto client = kit.client();
    client->set_request_timeout(30s);
    ASSERT_TRUE(client->push_request(request, [&seen](qb::http::Response) { ++seen.first; }));
    ASSERT_TRUE(pump([&seen] { return seen.first == 1; })) << "the client never had its connection";

    plan.then  = deed(does, client, seen, request);
    auto made  = std::make_unique<std::function<void(qb::http::Response)>>(watched(plan, Kept::in_place));
    plan.armed = true;
    static_cast<void>(client->push_request(request, *made));
    std::cout << "[closure held by value] ends that acted inside the push or as it returned " << plan.acted << std::endl;
    plan.armed = false;
    made.reset();
    plan.armed = true;
    ASSERT_TRUE(pump([&] { return seen.answered == 1 && plan.acted >= 1; })) << "told " << seen.answered << ", ends " << plan.acted;
    settled(does, plan, seen, client, kit);
}

/// Whether a move of a std::function ends, there and then, the closure the one moved from kept in itself. Microsoft's library
/// does. libstdc++ keeps in place only a closure whose end does nothing, and libc++ leaves the copy where it was, to end
/// with the function moved from: a move ends nothing. Any other library is taken for one that does.
#if defined(__GLIBCXX__) || defined(_LIBCPP_VERSION)
inline constexpr bool a_move_ends_a_closure = false;
#else
inline constexpr bool a_move_ends_a_closure = true;
#endif
/// Whether it copies that closure, which is the program's code as well: libstdc++ alone copies its octets.
#if defined(__GLIBCXX__)
inline constexpr bool a_move_copies_a_closure = false;
#else
inline constexpr bool a_move_copies_a_closure = true;
#endif

/// Where a client takes a callback of the program, and moves it into what it keeps: a push, a batch, a connect() that
/// starts an attempt, one that waits for the attempt under way.
enum class Taken { by_a_push, by_a_batch, by_a_connect, by_a_connect_that_waits };

/// When the closure of the callback acts, inside the call that takes it: at the end of the copy moved from, or at the copy.
enum class Acting { as_it_ends, as_it_is_moved };

/// A callback of any signature whose closure holds its object by value and is kept in place, as watched() makes one.
template <typename... Args>
[[nodiscard]] std::function<void(Args...)>
heard(Plan &plan, Acting const when) {
    if (when == Acting::as_it_is_moved) {
        return [acts = ActsAsItIsMoved{plan}](Args...) {
            ++acts.seen().answered;
        };
    }
    return [acts = Acts{plan}](Args...) {
        ++acts.seen().answered;
    };
}

/// A callback the client takes, what the call that takes it copies or ends of its closure armed. A library that copies a
/// closure to move it, or ends it where it is moved from, runs the program's code half way through that call, and it does
/// what a callback may do. The program hears the callback once, and every callback of what that code asked for. The case
/// hands a copy, as above. What is pushed there to @p another_origin is refused inside its push: under that call, its answer
/// waits for the client's turn.
template <typename Kit>
void
taken(Taken const where, Does const does, Acting const when, bool const another_origin = false) {
    ASSERT_TRUE(Kit::ready());
    qb::io::async::init();
    Seen              seen;
    Plan              plan(seen);
    qb::http::Request request;
    request.method() = qb::http::Method::GET;
    request.uri()    = qb::io::uri("/ok");
    Kit kit;
    kit.server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
    kit.server->router().compile();
    ASSERT_TRUE(kit.listen());
    auto client = kit.client();
    client->set_request_timeout(30s);
    qb::http::Request elsewhere = request;
    elsewhere.uri()             = qb::io::uri("http://127.0.0.1:1/ok");
    const bool waits            = where == Taken::by_a_connect_that_waits;
    if (waits) {
        ASSERT_TRUE(client->connect([&seen](bool, std::string const &) { ++seen.first; }));
    } else if (where != Taken::by_a_connect) {
        ASSERT_TRUE(client->push_request(request, [&seen](qb::http::Response) { ++seen.first; }));
        ASSERT_TRUE(pump([&seen] { return seen.first == 1; })) << "the client never had its connection";
    }

    plan.then        = deed(does, client, seen, another_origin ? elsewhere : request);
    const auto armed = [&plan](auto made, auto const &take) {
        plan.armed = true;
        take(made);
        plan.armed = false; // the case's own copy ends with this
    };
    if (where == Taken::by_a_push) {
        armed(heard<qb::http::Response>(plan, when), [&](auto const &made) { static_cast<void>(client->push_request(request, made)); });
    } else if (where == Taken::by_a_batch) {
        armed(heard<std::vector<qb::http::Response>>(plan, when),
              [&](auto const &made) { static_cast<void>(client->push_requests({request, request}, made)); });
    } else {
        armed(heard<bool, std::string const &>(plan, when), [&](auto const &made) { static_cast<void>(client->connect(made)); });
    }
    std::cout << "[closure held by value] acted inside the call or as it returned " << plan.acted << std::endl;
    const bool inside = when == Acting::as_it_is_moved ? a_move_copies_a_closure : a_move_ends_a_closure;
    if (inside) {
        EXPECT_GE(plan.acted, 1) << "the case proves nothing: nothing of the closure ran inside the call";
    }
    if (inside && another_origin) {
        EXPECT_EQ(seen.second, 0) << "a refusal was heard inside the call that takes a callback";
    }
    if (inside && does == Does::connects_and_runs_the_loop) {
        EXPECT_TRUE(client->is_connected()) << "the case proves nothing: nothing of the closure ran inside the call";
        EXPECT_FALSE(client->is_connecting()) << "connected under the call that takes a callback, the client dialled again";
    }
    plan.armed = true;
    EXPECT_TRUE(pump([&] { return seen.answered == 1 && seen.first == (where == Taken::by_a_connect ? 0 : 1); }))
        << "the callback told " << seen.answered << ", the one before it " << seen.first << ", ends " << plan.acted;
    if (when == Acting::as_it_ends) {
        EXPECT_GE(plan.acted, 1) << "the case proves nothing: the closure told its answer never ended";
    }
    settled(does, plan, seen, client, kit);
}

/// What that code may do, each in its turn.
template <typename Kit>
void
taken(Taken const where) {
    for (const auto when : {Acting::as_it_ends, Acting::as_it_is_moved}) {
        SCOPED_TRACE(when == Acting::as_it_ends ? "the closure acts as it ends" : "the closure acts as it is moved");
        for (const auto does :
             {Does::nothing, Does::disconnects, Does::connects, Does::connects_and_runs_the_loop, Does::pushes,
              Does::drops_the_last_reference}) {
            SCOPED_TRACE(static_cast<int>(does));
            taken<Kit>(where, does, when);
        }
        SCOPED_TRACE("pushes to another origin");
        taken<Kit>(where, Does::pushes, when, true);
    }
}

/// On a connection that carries one request at a time: a request the client refuses where it sends it -- a field it
/// cannot write --, behind a request whose callback pushes an empty batch, an answer the client keeps for its turn. The
/// refused one is sent under the answer of the first, once that callback has returned: its refusal comes behind the kept
/// answer, and is kept for the client's turn too. Its callback's closure holds its object by value.
template <typename Kit>
void
refused_behind_a_kept_answer(Does const does, Kept const kept) {
    ASSERT_TRUE(Kit::ready());
    qb::io::async::init();
    Seen              seen;
    Plan              plan(seen);
    qb::http::Request request;
    request.method()             = qb::http::Method::GET;
    request.uri()                = qb::io::uri("/ok");
    qb::http::Request unwritable = request;
    unwritable.set_header("X-Broken", "a\r\nb: c");
    Kit kit;
    kit.server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
    kit.server->router().compile();
    ASSERT_TRUE(kit.listen());
    auto        client = kit.client();
    auto *const raw    = client.get();
    client->set_request_timeout(30s);

    plan.then = deed(does, client, seen, request);
    ASSERT_TRUE(client->push_request(request, [&seen, raw](qb::http::Response) {
        ++seen.first;
        static_cast<void>(raw->push_requests({}, [&seen](std::vector<qb::http::Response>) { ++seen.kept; }));
    }));
    static_cast<void>(client->push_request(unwritable, watched(plan, kept)));
    plan.armed = true;
    ASSERT_TRUE(pump([&] { return seen.first == 1 && seen.kept == 1 && seen.answered == 1 && plan.acted >= 1; }))
        << "the first answered " << seen.first << ", its batch " << seen.kept << ", the refused one told " << seen.answered << ", ends "
        << plan.acted;
    EXPECT_NE(seen.status, 200);
    settled(does, plan, seen, client, kit);
}

/// A callback whose closure pushes a request as the client moves it to its place, where the client holds all the requests
/// but one that it may. That request takes the last place: the one whose callback it was is refused, its bound read again.
/// It was read before the move alone, and the client held one request more than its bound. A library that moves a closure
/// without copying it runs nothing there: the one request is served.
template <typename Kit>
void
pushed_past_the_bound_as_it_is_taken() {
    ASSERT_TRUE(Kit::ready());
    qb::io::async::init();
    Seen              seen;
    Plan              plan(seen);
    int               served = 0;
    qb::http::Request request;
    request.method() = qb::http::Method::GET;
    request.uri()    = qb::io::uri("/ok");
    Kit kit;
    kit.server->router().get("/ok", [&served](auto ctx) {
        ++served;
        ctx->text("ok");
    });
    kit.server->router().compile();
    ASSERT_TRUE(kit.listen());
    auto client = kit.client();
    client->set_request_timeout(30s);
    client->set_max_pending_requests(1);
    bool nested = false;
    plan.then   = [&] {
        nested = client->push_request(request, [&seen](qb::http::Response) { ++seen.second; });
    };
    const auto callback = heard<qb::http::Response>(plan, Acting::as_it_is_moved);
    plan.armed          = true;
    const bool pushed   = client->push_request(request, callback);
    EXPECT_EQ(nested, plan.acted != 0);
    EXPECT_EQ(pushed, plan.acted == 0) << "the client holds a request past its bound";
    ASSERT_TRUE(pump([&] { return seen.answered == 1 && seen.second == plan.acted; }))
        << "told " << seen.answered << ", the request pushed as it was taken " << seen.second;
    EXPECT_EQ(served, 1);
    client->disconnect();
    turns();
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
TYPED_TEST_P(ClosureEnd, TheEndsOfAClosureHeldByValueDisconnect) {
    answered_by_value<TypeParam>(Does::disconnects, Kept::in_place);
}
TYPED_TEST_P(ClosureEnd, TheEndOfAClosureHeldByValueAndKeptApartDisconnects) {
    answered_by_value<TypeParam>(Does::disconnects, Kept::apart);
}
TYPED_TEST_P(ClosureEnd, TheEndsOfAClosureHeldByValuePush) {
    answered_by_value<TypeParam>(Does::pushes, Kept::in_place);
}
TYPED_TEST_P(ClosureEnd, TheEndsOfAClosureHeldByValueDropTheLastReference) {
    answered_by_value<TypeParam>(Does::drops_the_last_reference, Kept::in_place);
}
TYPED_TEST_P(ClosureEnd, AtALostConnectionTheEndsOfAClosureHeldByValueDisconnect) {
    lost_by_value<TypeParam>(Does::disconnects, Kept::in_place);
}
TYPED_TEST_P(ClosureEnd, AtALostConnectionTheEndsOfAClosureHeldByValueDropTheLastReference) {
    lost_by_value<TypeParam>(Does::drops_the_last_reference, Kept::in_place);
}
TYPED_TEST_P(ClosureEnd, AnsweredBehindAKeptAnswerTheEndsOfAClosureHeldByValueDisconnect) {
    answered_behind_a_kept_answer<TypeParam>(Does::disconnects, Kept::in_place);
}
TYPED_TEST_P(ClosureEnd, AnsweredBehindAKeptAnswerTheEndOfAClosureHeldByValueAndKeptApartDisconnects) {
    answered_behind_a_kept_answer<TypeParam>(Does::disconnects, Kept::apart);
}
TYPED_TEST_P(ClosureEnd, AnsweredBehindAKeptAnswerTheEndsOfAClosureHeldByValuePush) {
    answered_behind_a_kept_answer<TypeParam>(Does::pushes, Kept::in_place);
}
TYPED_TEST_P(ClosureEnd, AnsweredBehindAKeptAnswerTheEndsOfAClosureHeldByValueDropTheLastReference) {
    answered_behind_a_kept_answer<TypeParam>(Does::drops_the_last_reference, Kept::in_place);
}
TYPED_TEST_P(ClosureEnd, RefusedInsideItsPushTheEndsOfAClosureHeldByValueDisconnect) {
    refused_inside_its_push<TypeParam>(Does::disconnects, Kept::in_place);
}
TYPED_TEST_P(ClosureEnd, RefusedInsideItsPushTheEndOfAClosureHeldByValueAndKeptApartDisconnects) {
    refused_inside_its_push<TypeParam>(Does::disconnects, Kept::apart);
}
TYPED_TEST_P(ClosureEnd, RefusedInsideItsPushTheEndsOfAClosureHeldByValuePush) {
    refused_inside_its_push<TypeParam>(Does::pushes, Kept::in_place);
}
TYPED_TEST_P(ClosureEnd, RefusedInsideItsPushTheEndsOfAClosureHeldByValueDropTheLastReference) {
    refused_inside_its_push<TypeParam>(Does::drops_the_last_reference, Kept::in_place);
}

REGISTER_TYPED_TEST_SUITE_P(
    ClosureEnd, ControlTheClosuresEndDoesNothing, TheClosuresEndDisconnects, TheEndOfAClosureKeptApartDisconnects, TheClosuresEndConnects,
    TheClosuresEndPushes, TheClosuresEndDropsTheLastReference, TheClosuresEndDisconnectsThenPushes,
    TheClosuresEndDisconnectsAfterAnAnswerThatClosesItsConnection, ControlAtALostConnectionTheClosuresEndDoesNothing,
    AtALostConnectionTheClosuresEndDisconnects, AtALostConnectionTheClosuresEndDropsTheLastReference,
    ControlAtATimeoutTheClosuresEndDoesNothing, AtATimeoutTheClosuresEndDisconnects, AtATimeoutTheClosuresEndDropsTheLastReference,
    AtTheProgramsDisconnectTheClosuresEndDisconnects, AtTheProgramsDisconnectTheClosuresEndDropsTheLastReference,
    ControlAtARefusalBehindAnotherRequestTheClosuresEndDoesNothing, AtARefusalBehindAnotherRequestTheClosuresEndDisconnects,
    AtARefusalBehindAnotherRequestTheClosuresEndDropsTheLastReference, TheEndsOfAClosureHeldByValueDisconnect,
    TheEndOfAClosureHeldByValueAndKeptApartDisconnects, TheEndsOfAClosureHeldByValuePush, TheEndsOfAClosureHeldByValueDropTheLastReference,
    AtALostConnectionTheEndsOfAClosureHeldByValueDisconnect, AtALostConnectionTheEndsOfAClosureHeldByValueDropTheLastReference,
    AnsweredBehindAKeptAnswerTheEndsOfAClosureHeldByValueDisconnect,
    AnsweredBehindAKeptAnswerTheEndOfAClosureHeldByValueAndKeptApartDisconnects, AnsweredBehindAKeptAnswerTheEndsOfAClosureHeldByValuePush,
    AnsweredBehindAKeptAnswerTheEndsOfAClosureHeldByValueDropTheLastReference, RefusedInsideItsPushTheEndsOfAClosureHeldByValueDisconnect,
    RefusedInsideItsPushTheEndOfAClosureHeldByValueAndKeptApartDisconnects, RefusedInsideItsPushTheEndsOfAClosureHeldByValuePush,
    RefusedInsideItsPushTheEndsOfAClosureHeldByValueDropTheLastReference);

} // namespace closure_end_test
