/**
 * @file qbm/http/tests/unit/routing/routing-lifetime.cpp
 * @brief What the program's code may let go of while the routing calls it (Huly QB-1284).
 *
 * A lifecycle hook may let go of the last owner of the context it is called with, whichever call of the program entered
 * the dispatch -- `execute_hook()`, `complete()`, `cancel()`, `begin_stream()`: every hook the dispatch began with is
 * heard, the request is answered, and the context ends as that call returns, `REQUEST_COMPLETE` heard once.
 *
 * What `Router::route()` runs of the program may let go of the router: the request is routed by it all the same, and the
 * context returned does not keep it.
 *
 * Every trace is kept outside the objects that end. Run under AddressSanitizer, the cases also hold that nothing of
 * them is read afterwards.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <gtest/gtest.h>

#include <algorithm>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "../../shared/mock_session.h"
#include <qbm/http/http.h>

namespace routing_lifetime_test {

using qb::http::HookPoint;
using qb::http::test::create_request;
using qb::http::test::MockSession;

/// What was heard, in order, outside every object that ends.
using Trace = std::vector<std::string>;

[[nodiscard]] inline char const *
at(HookPoint const point) noexcept {
    switch (point) {
        case HookPoint::PRE_ROUTING:
            return "routing";
        case HookPoint::PRE_HANDLER_EXECUTION:
            return "handler";
        case HookPoint::POST_HANDLER_EXECUTION:
            return "handled";
        case HookPoint::PRE_RESPONSE_SEND:
            return "send";
        case HookPoint::POST_RESPONSE_SEND:
            return "sent";
        case HookPoint::REQUEST_COMPLETE:
            return "complete";
    }
    return "?";
}

/// A session that answers every member a streamed response asks of it, and keeps what it was sent.
struct StreamingSession {
    Trace      *trace   = nullptr;
    bool        refuses = false; ///< its head throws
    std::string body;

    StreamingSession &
    operator<<(qb::http::Response const &) {
        trace->push_back("whole answer");
        return *this;
    }
    [[nodiscard]] int
    id() const noexcept {
        return 0;
    }
    using Ctx    = qb::http::Context<StreamingSession>;
    using Stream = qb::http::ResponseStream<StreamingSession>;
    [[nodiscard]] bool
    stream_can_answer(Ctx &) const noexcept {
        return true;
    }
    [[nodiscard]] bool
    stream_request_is_head(Ctx &) const noexcept {
        return false;
    }
    [[nodiscard]] bool
    stream_delimits_messages() const noexcept {
        return true;
    }
    [[nodiscard]] bool
    stream_head(Ctx &ctx, std::shared_ptr<Stream>) const {
        if (refuses)
            throw 1;
        trace->push_back("head " + std::to_string(static_cast<int>(ctx.response().status().code())));
        return true;
    }
    void
    stream_write(Stream const &, std::string_view const bytes) {
        body += bytes;
    }
    void
    stream_write(Stream const &, qb::http::Chunk const &) {}
    [[nodiscard]] std::size_t
    stream_pending(Stream const &) const noexcept {
        return 0;
    }
    [[nodiscard]] std::size_t
    stream_high_watermark() const noexcept {
        return 1024;
    }
    [[nodiscard]] std::size_t
    stream_write_cap() const noexcept {
        return 4096;
    }
    void
    stream_end(Stream const &, bool) const {
        trace->push_back("end");
    }
    void
    stream_abort(Stream const &) const {
        trace->push_back("abort");
    }
};
static_assert(qb::http::streaming_session<StreamingSession>);

/// Leaves in @p ctx an object that ends with it; @return what tells that end. A weak reference to the context itself would
/// keep its storage, where AddressSanitizer then reports no read of the context that ended.
template <typename Ctx>
[[nodiscard]] std::weak_ptr<int>
watched(Ctx &ctx) {
    auto inside = std::make_shared<int>(0);
    ctx.set("watched", inside);
    return inside;
}

/// A context the program owns alone, by `owner`, with hooks that write in `trace` what they hear.
template <typename Session>
struct Owned {
    using Ctx = qb::http::Context<Session>;

    Trace                    trace;
    std::shared_ptr<Session> session = std::make_shared<Session>();
    std::shared_ptr<Ctx>     owner;
    std::weak_ptr<int>       watch;

    Owned()
        : owner(std::make_shared<Ctx>(
              qb::http::Request{}, qb::http::Response{}, session,
              [this](Ctx &ctx) { trace.push_back("answer " + std::to_string(static_cast<int>(ctx.response().status().code()))); },
              std::weak_ptr<qb::http::RouterCore<Session>>{}))
        , watch(watched(*owner)) {
        if constexpr (requires { session->trace; })
            session->trace = &trace;
    }

    /// Adds a hook named @p name; at @p when it runs @p act, given the context, once it has written that it was called.
    void
    hook(std::string name, HookPoint const when = HookPoint::PRE_ROUTING, std::function<void(Ctx &)> act = {}) {
        owner->add_lifecycle_hook([this, name = std::move(name), when, act = std::move(act)](Ctx &ctx, HookPoint const point) {
            trace.push_back(name + ' ' + at(point));
            if (point == when && act) {
                auto      &told    = trace; // on the stack: nothing of this closure is read once the act has run
                const auto returns = name + " returns";
                act(ctx);
                told.push_back(returns);
            }
        });
    }
    /// Lets go of the context, which nothing else of the program owns.
    [[nodiscard]] std::function<void(Ctx &)>
    lets_go() {
        return [this](Ctx &) {
            owner.reset();
        };
    }
};
using Plain = Owned<MockSession>;

} // namespace routing_lifetime_test

using namespace routing_lifetime_test;

// ---- a hook lets go of its context, under execute_hook()

TEST(HookLetsGoOfItsContext, TheOneBehindItIsHeardAndTheContextEndsAfterTheDispatch) {
    Plain of;
    of.hook("a", HookPoint::PRE_ROUTING, of.lets_go());
    of.hook("b", HookPoint::PRE_ROUTING, [&of](Plain::Ctx &ctx) {
        EXPECT_FALSE(of.watch.expired());
        EXPECT_FALSE(ctx.is_completed()); // the same live context
    });
    of.owner->execute_hook(HookPoint::PRE_ROUTING);
    EXPECT_TRUE(of.watch.expired());
    EXPECT_EQ(of.trace,
              (Trace{"a routing", "a returns", "b routing", "b returns", "a handled", "b handled", "answer 200", "a complete", "b complete"}));
}

TEST(HookLetsGoOfItsContext, AloneInItsList) {
    Plain of;
    of.hook("a", HookPoint::PRE_ROUTING, of.lets_go());
    of.owner->execute_hook(HookPoint::PRE_ROUTING);
    EXPECT_TRUE(of.watch.expired());
    EXPECT_EQ(of.trace, (Trace{"a routing", "a returns", "a handled", "answer 200", "a complete"}));
}

TEST(HookLetsGoOfItsContext, LastOfItsList) {
    Plain of;
    of.hook("a");
    of.hook("b");
    of.hook("c", HookPoint::PRE_ROUTING, of.lets_go());
    of.owner->execute_hook(HookPoint::PRE_ROUTING);
    EXPECT_TRUE(of.watch.expired());
    EXPECT_EQ(of.trace, (Trace{
                            "a routing", "b routing", "c routing", "c returns", "a handled", "b handled", "c handled", "answer 200",
                            "a complete", "b complete", "c complete"
                        }));
}

TEST(HookLetsGoOfItsContext, UnderADispatchNestedInAnother) {
    Plain of;
    of.hook("a", HookPoint::PRE_ROUTING, [](Plain::Ctx &ctx) { ctx.execute_hook(HookPoint::PRE_HANDLER_EXECUTION); });
    of.hook("b", HookPoint::PRE_HANDLER_EXECUTION, of.lets_go());
    of.hook("c");
    of.owner->execute_hook(HookPoint::PRE_ROUTING);
    EXPECT_TRUE(of.watch.expired());
    EXPECT_EQ(of.trace, (Trace{
                            "a routing", "a handler", "b handler", "b returns", "c handler", "a returns", "b routing", "c routing", "a handled",
                            "b handled", "c handled", "answer 200", "a complete", "b complete", "c complete"
                        }));
}

TEST(HookLetsGoOfItsContext, OneRegisteredDuringTheDispatchIsHeardFromTheNextPoint) {
    Plain of;
    of.hook("a", HookPoint::PRE_ROUTING, [&of](Plain::Ctx &) {
        of.hook("late");
        of.owner.reset();
    });
    of.hook("b");
    of.owner->execute_hook(HookPoint::PRE_ROUTING);
    EXPECT_TRUE(of.watch.expired());
    EXPECT_EQ(of.trace, (Trace{
                            "a routing", "a returns", "b routing", "a handled", "b handled", "late handled", "answer 200", "a complete",
                            "b complete", "late complete"
                        }));
}

// The closure of a hook is its context's: it is whole until the hook has returned.
TEST(HookLetsGoOfItsContext, AndReadsItsOwnClosureAfterwards) {
    Plain       of;
    std::string read;
    of.owner->add_lifecycle_hook([&of, &read, kept = std::string(200, 'x')](Plain::Ctx &ctx, HookPoint) {
        of.owner.reset();
        read = kept;
        static_cast<void>(ctx.request());
    });
    of.owner->execute_hook(HookPoint::PRE_ROUTING);
    EXPECT_TRUE(of.watch.expired());
    EXPECT_EQ(read, std::string(200, 'x'));
}

TEST(HookLetsGoOfItsContext, AndThrows) {
    Plain of;
    of.hook("a", HookPoint::PRE_ROUTING, [&of](Plain::Ctx &) {
        of.owner.reset();
        throw 1;
    });
    of.hook("b");
    of.owner->execute_hook(HookPoint::PRE_ROUTING);
    EXPECT_TRUE(of.watch.expired());
    EXPECT_EQ(of.trace, (Trace{"a routing", "b routing", "a handled", "b handled", "answer 200", "a complete", "b complete"}));
}

// ---- the same, under the other calls that run hooks

TEST(HookLetsGoOfItsContext, UnderItsCompletionTheRequestIsStillAnswered) {
    Plain of;
    of.hook("a", HookPoint::POST_HANDLER_EXECUTION, of.lets_go());
    of.hook("b");
    of.owner->response().status() = qb::http::status::CREATED;
    of.owner->complete();
    EXPECT_TRUE(of.watch.expired());
    EXPECT_EQ(of.trace, (Trace{"a handled", "a returns", "b handled", "answer 201", "a complete", "b complete"}));
}

TEST(HookLetsGoOfItsContext, UnderItsCancellationTheRequestIsStillAnswered) {
    Plain of;
    of.hook("a", HookPoint::POST_HANDLER_EXECUTION, of.lets_go());
    of.owner->cancel();
    EXPECT_TRUE(of.watch.expired());
    EXPECT_EQ(of.trace, (Trace{"a handled", "a returns", "answer 503", "a complete"}));
}

TEST(HookLetsGoOfItsContext, WhereAHeldBackFinalizationResumes) {
    Plain of;
    of.hook("a", HookPoint::POST_HANDLER_EXECUTION, of.lets_go());
    {
        const auto held_back = of.owner->defer_finalization_scope();
        of.owner->complete();
        EXPECT_TRUE(of.trace.empty());
    }
    EXPECT_TRUE(of.watch.expired());
    EXPECT_EQ(of.trace, (Trace{"a handled", "a returns", "answer 200", "a complete"}));
}

// The routed request the program answers later: every point its completion runs, one at a time.
TEST(HookLetsGoOfItsContext, AtEachPointOfARoutedRequestsCompletion) {
    using Ctx = Plain::Ctx;
    for (const auto when : {HookPoint::POST_HANDLER_EXECUTION, HookPoint::PRE_RESPONSE_SEND}) {
        for (const bool observed : {false, true}) {
            SCOPED_TRACE(std::string(at(when)) + (observed ? ", observed" : ""));
            struct Observer : qb::http::IRequestObserver<MockSession> {
                Trace *trace = nullptr;
                void
                on_response(Ctx const &ctx, qb::http::RequestEnd const &) noexcept override {
                    trace->push_back("observed " + std::to_string(static_cast<int>(ctx.response().status().code())));
                }
            };
            Trace                         trace;
            std::shared_ptr<Ctx>          owner;
            auto                          session = std::make_shared<MockSession>();
            qb::http::Router<MockSession> router;
            router.get("/later", [&owner](std::shared_ptr<Ctx> ctx) { owner = std::move(ctx); });
            router.add_lifecycle_hook([&trace, &owner, when](Ctx &, HookPoint const point) {
                trace.push_back(std::string("a ") + at(point));
                if (point == when)
                    owner.reset();
            });
            router.add_lifecycle_hook([&trace](Ctx &, HookPoint const point) { trace.push_back(std::string("b ") + at(point)); });
            if (observed) {
                const auto observer = std::make_shared<Observer>();
                observer->trace     = &trace;
                router.add_observer(observer);
            }
            static_cast<void>(router.route(session, create_request(qb::http::method::GET, "/later")));
            ASSERT_NE(owner, nullptr);
            const auto watch = watched(*owner);
            trace.clear();
            owner->response().body() = "answered";
            owner->complete();
            EXPECT_TRUE(watch.expired());
            EXPECT_EQ(session->_response.body().as<std::string>(), "answered");
            EXPECT_EQ(session->response_write_count(), 1u);
            Trace expected{"a handled", "b handled", "a send", "b send"};
            if (observed)
                expected.push_back("observed 200");
            expected.insert(expected.end(), {"a complete", "b complete"});
            EXPECT_EQ(trace, expected);
        }
    }
}

// ---- an observer does

TEST(ObserverLetsGoOfTheContext, TheOneBehindItIsToldWithTheSameContext) {
    using Ctx = Plain::Ctx;
    struct Observer : qb::http::IRequestObserver<MockSession> {
        std::function<void(Ctx const &)> told;
        void
        on_response(Ctx const &ctx, qb::http::RequestEnd const &) noexcept override {
            told(ctx);
        }
    };
    for (const auto end : {"complete", "cancel", "held back"}) {
        for (const bool hooked : {false, true}) {
            SCOPED_TRACE(std::string(end) + (hooked ? ", hooked" : ""));
            Trace                         trace;
            std::shared_ptr<Ctx>          owner;
            auto                          session = std::make_shared<MockSession>();
            qb::http::Router<MockSession> router;
            router.get("/later", [&owner](std::shared_ptr<Ctx> ctx) { owner = std::move(ctx); });
            const auto first = std::make_shared<Observer>(), second = std::make_shared<Observer>();
            first->told = [&trace, &owner](Ctx const &) {
                trace.push_back("first");
                owner.reset();
            };
            second->told = [&trace](Ctx const &ctx) {
                trace.push_back("second " + std::string(ctx.request().uri().path()));
            };
            router.add_observer(first).add_observer(second);
            if (hooked)
                router.add_lifecycle_hook([&trace](Ctx &, HookPoint const point) { trace.push_back(at(point)); });
            static_cast<void>(router.route(session, create_request(qb::http::method::GET, "/later")));
            ASSERT_NE(owner, nullptr);
            const auto watch = watched(*owner);
            trace.clear();
            if (end == std::string_view("complete")) {
                owner->complete();
            } else if (end == std::string_view("cancel")) {
                owner->cancel();
            } else {
                const auto held_back = owner->defer_finalization_scope();
                owner->complete();
            }
            EXPECT_TRUE(watch.expired());
            EXPECT_EQ(session->response_write_count(), 1u);
            EXPECT_EQ(trace, hooked ? (Trace{"handled", "send", "first", "second /later", "complete"}) : (Trace{"first", "second /later"}));
        }
    }
}

// How the request ended is what it was as its answer left: a session let go of meanwhile was answered.
TEST(ObserverLetsGoOfTheContext, AnAnswerItsSessionTookIsRespondedThoughTheSessionIsGone) {
    using Ctx = qb::http::Context<StreamingSession>;
    struct Observer : qb::http::IRequestObserver<StreamingSession> {
        std::vector<qb::http::RequestOutcome> outcomes;
        void
        on_response(Ctx const &, qb::http::RequestEnd const &end) noexcept override {
            outcomes.push_back(end.outcome);
        }
    };
    Trace trace;
    auto  session                               = std::make_shared<StreamingSession>();
    session->trace                              = &trace;
    const auto                         observer = std::make_shared<Observer>();
    qb::http::Router<StreamingSession> router;
    std::shared_ptr<Ctx>               owner;
    router.add_observer(observer);
    router.get("/later", [&owner](std::shared_ptr<Ctx> ctx) { owner = std::move(ctx); });
    router.add_lifecycle_hook([&session](Ctx &, HookPoint const point) {
        if (point == HookPoint::PRE_RESPONSE_SEND)
            session.reset();
    });
    static_cast<void>(router.route(session, create_request(qb::http::method::GET, "/later")));
    ASSERT_NE(owner, nullptr);
    owner->complete();
    EXPECT_EQ(trace, (Trace{"whole answer"}));
    EXPECT_EQ(observer->outcomes, (std::vector{qb::http::RequestOutcome::RESPONDED}));
}

// ---- the task a cancellation reaches does

TEST(CancelledTaskLetsGoOfItsContext, TheRequestIsStillAnswered) {
    using Ctx = Plain::Ctx;
    struct Later : qb::http::ICustomRoute<MockSession> {
        std::shared_ptr<Ctx> &owner;
        explicit Later(std::shared_ptr<Ctx> &where)
            : owner(where) {}
        void
        process(std::shared_ptr<Ctx> ctx) override {
            owner = std::move(ctx);
        }
        std::string
        name() const override {
            return "later";
        }
        void
        cancel() override {
            owner.reset(); // nothing left to answer, for this route
        }
    };
    std::shared_ptr<Ctx>          owner;
    auto                          session = std::make_shared<MockSession>();
    qb::http::Router<MockSession> router;
    router.get("/later", std::make_shared<Later>(owner));
    static_cast<void>(router.route(session, create_request(qb::http::method::GET, "/later")));
    ASSERT_NE(owner, nullptr);
    const auto watch = watched(*owner);
    owner->cancel("no longer wanted");
    EXPECT_TRUE(watch.expired());
    EXPECT_EQ(session->_response.status(), qb::http::status::SERVICE_UNAVAILABLE);
    EXPECT_EQ(session->response_write_count(), 1u);
}

// ---- the same, under the head of a streamed response

// The head of a streamed response leaves under begin_stream(), its hooks' last chance at it.
TEST(HookLetsGoOfItsContext, UnderItsBeginStream) {
    using Of = Owned<StreamingSession>;
    Of of;
    of.owner->response().set_header("Transfer-Encoding", "chunked");
    of.hook("a", HookPoint::PRE_RESPONSE_SEND, of.lets_go());
    of.hook("b");
    const auto stream = of.owner->begin_stream();
    ASSERT_NE(stream, nullptr);
    EXPECT_TRUE(of.watch.expired()); // as that call returned: nothing owned it
    EXPECT_EQ(of.trace[0], "a send");
    EXPECT_EQ(of.trace[1], "a returns");
    EXPECT_EQ(of.trace[2], "b send");
    EXPECT_EQ(of.trace[3], "head 200");
    EXPECT_EQ(std::count(of.trace.begin(), of.trace.end(), "a complete"), 1);
    EXPECT_EQ(std::count(of.trace.begin(), of.trace.end(), "b complete"), 1);
}

TEST(HookLetsGoOfItsContext, UnderABeginStreamWhoseHeadThrows) {
    using Of = Owned<StreamingSession>;
    Of of;
    of.session->refuses = true;
    of.owner->response().set_header("Transfer-Encoding", "chunked");
    of.hook("a", HookPoint::PRE_RESPONSE_SEND, of.lets_go());
    EXPECT_THROW(static_cast<void>(of.owner->begin_stream()), int);
    EXPECT_TRUE(of.watch.expired());
    EXPECT_EQ(of.trace[1], "a returns");
    EXPECT_EQ(std::count(of.trace.begin(), of.trace.end(), "a complete"), 1);
}

// No hook here: the observer alone lets go, told of the cancellation begin_stream() makes of a head that threw.
TEST(ObserverLetsGoOfTheContext, UnderABeginStreamWhoseHeadThrows) {
    using Ctx = qb::http::Context<StreamingSession>;
    struct Observer : qb::http::IRequestObserver<StreamingSession> {
        std::shared_ptr<Ctx> owner;
        int                  told = 0;
        void
        on_response(Ctx const &, qb::http::RequestEnd const &) noexcept override {
            ++told;
            owner.reset();
        }
    };
    Trace trace;
    auto  session                               = std::make_shared<StreamingSession>();
    session->trace                              = &trace;
    session->refuses                            = true;
    const auto                         observer = std::make_shared<Observer>();
    std::weak_ptr<int>                 watch;
    qb::http::Router<StreamingSession> router;
    router.add_observer(observer);
    router.get("/later", [&](std::shared_ptr<Ctx> ctx) {
        watch           = watched(*ctx);
        observer->owner = std::move(ctx);
    });
    static_cast<void>(router.route(session, create_request(qb::http::method::GET, "/later")));
    ASSERT_NE(observer->owner, nullptr);
    observer->owner->response().set_header("Transfer-Encoding", "chunked");
    EXPECT_THROW(static_cast<void>(observer->owner->begin_stream()), int);
    EXPECT_TRUE(watch.expired());
    EXPECT_EQ(observer->told, 1);
}

// The stream already begun is the one a second call returns, while it lives; none after it.
TEST(ContextBeginStream, ASecondCallReturnsTheSameStream) {
    Owned<StreamingSession> of;
    of.owner->response().set_header("Transfer-Encoding", "chunked");
    auto first = of.owner->begin_stream();
    ASSERT_NE(first, nullptr);
    EXPECT_EQ(of.owner->begin_stream(), first);
    first->end();
    first.reset();
    EXPECT_EQ(of.owner->begin_stream(), nullptr);
}

// ---- the destructor's own dispatch

// No owner is left to let go of: the context stays until its destructor returns, so a nested dispatch is heard, and what
// is registered there is heard at the points that follow, or ends unheard with the context.
TEST(HookLetsGoOfItsContext, TheDispatchOfItsDestructorHasNoOwnerToLetGoOf) {
    Plain of;
    int   unowned = 0;
    auto  counted = std::make_shared<int>(0);
    of.hook("a", HookPoint::POST_HANDLER_EXECUTION, [&](Plain::Ctx &ctx) {
        unowned += ctx.weak_from_this().lock() == nullptr;
        ctx.execute_hook(HookPoint::PRE_ROUTING);
        ctx.add_lifecycle_hook([&of, counted](Plain::Ctx &, HookPoint const point) { of.trace.push_back(std::string("late ") + at(point)); });
    });
    of.hook("b", HookPoint::REQUEST_COMPLETE, [&](Plain::Ctx &ctx) {
        unowned += ctx.weak_from_this().lock() == nullptr;
        ctx.add_lifecycle_hook([&of, counted](Plain::Ctx &, HookPoint) { of.trace.push_back("never"); });
        EXPECT_EQ(counted.use_count(), 3);
    });
    of.owner.reset();
    EXPECT_EQ(unowned, 2);
    EXPECT_EQ(counted.use_count(), 1); // both have ended
    EXPECT_EQ(of.trace, (Trace{
                            "a handled", "a routing", "b routing", "a returns", "b handled", "answer 200", "a complete", "b complete",
                            "b returns", "late complete"
                        }));
}

// ---- the program lets go of its router, under route()

namespace routing_lifetime_test {

/// A router the program owns alone; `core` tells when it has ended.
struct LetGo {
    using Session = MockSession;
    using Router  = qb::http::Router<Session>;
    using Ctx     = qb::http::Context<Session>;

    Trace                                        trace;
    std::unique_ptr<Router>                      router  = std::make_unique<Router>();
    std::shared_ptr<Session>                     session = std::make_shared<Session>();
    std::weak_ptr<qb::http::RouterCore<Session>> core    = router->get_router_core_weak_ptr();

    LetGo() {
        router->get("/ping", [this](std::shared_ptr<Ctx> ctx) {
            trace.push_back("ping");
            ctx->complete();
        });
        router->get("/user/:id", [this](std::shared_ptr<Ctx> ctx) {
            trace.push_back("user " + std::string(ctx->path_param("id")));
            ctx->complete();
        });
        router->set_not_found_handler([this](std::shared_ptr<Ctx> ctx) {
            trace.push_back("not found");
            ctx->response().status() = qb::http::status::NOT_FOUND;
            ctx->complete();
        });
    }
    std::shared_ptr<Ctx>
    route(qb::http::method const method, std::string const &path) {
        return router->route(session, create_request(method, path));
    }
};

struct Way {
    char const      *name;
    qb::http::method method;
    std::string      path;
    int              status;
    Trace            handled;
};
[[nodiscard]] inline std::vector<Way>
every_way() {
    return {
        {"a match", qb::http::method::GET, "/ping", 200, {"ping"}},
        {"a match with a parameter", qb::http::method::GET, "/user/42", 200, {"user 42"}},
        {"no match", qb::http::method::GET, "/nowhere", 404, {"not found"}},
        {"another method", qb::http::method::PUT, "/ping", 405, {}},
        {"a path too long", qb::http::method::GET, "/" + std::string(5000, 'x'), 400, {}}
    };
}

/// What a closure holds by value, whose copies and ends act once: `at_copy` when one is made, `at_end` when one ends.
struct Acts {
    std::function<void()> *at_copy = nullptr;
    std::function<void()> *at_end  = nullptr;

    Acts(std::function<void()> *copied, std::function<void()> *ended)
        : at_copy(copied)
        , at_end(ended) {}
    Acts(Acts const &other)
        : at_copy(other.at_copy)
        , at_end(other.at_end) {
        run(at_copy);
    }
    ~Acts() {
        run(at_end);
    }
    static void
    run(std::function<void()> *const act) {
        if (act && *act)
            std::exchange(*act, nullptr)();
    }
};

} // namespace routing_lifetime_test

TEST(RouterLetGoOfUnderRoute, ByAHookItRoutesTheRequestAllTheSame) {
    for (auto const &way : every_way()) {
        for (const int hooks : {1, 2}) {
            SCOPED_TRACE(std::string(way.name) + ", hooks " + std::to_string(hooks));
            LetGo of;
            for (int i = 0; i < hooks; ++i)
                of.router->add_lifecycle_hook([&of, i](LetGo::Ctx &, HookPoint const point) {
                    if (point == HookPoint::PRE_ROUTING) {
                        of.trace.push_back("hook " + std::to_string(i));
                        of.router.reset();
                    }
                });
            const auto ctx = of.route(way.method, way.path);
            ASSERT_NE(ctx, nullptr);
            EXPECT_TRUE(ctx->is_completed());
            EXPECT_TRUE(of.core.expired()); // the context returned does not keep it
            EXPECT_EQ(static_cast<int>(of.session->_response.status().code()), way.status);
            Trace expected{"hook 0"};
            if (hooks == 2)
                expected.push_back("hook 1");
            expected.insert(expected.end(), way.handled.begin(), way.handled.end());
            EXPECT_EQ(of.trace, expected);
        }
    }
}

TEST(RouterLetGoOfUnderRoute, ByAnObserverItRoutesTheRequestAllTheSame) {
    struct Observer : qb::http::IRequestObserver<MockSession> {
        LetGo *of = nullptr;
        void
        on_request(LetGo::Ctx const &) noexcept override {
            of->trace.push_back("observed");
            of->router.reset();
        }
        void
        on_response(LetGo::Ctx const &, qb::http::RequestEnd const &) noexcept override {
            of->trace.push_back("told");
        }
    };
    for (auto const &way : every_way()) {
        SCOPED_TRACE(way.name);
        LetGo      of;
        const auto first = std::make_shared<Observer>(), second = std::make_shared<Observer>();
        first->of = second->of = &of;
        of.router->add_observer(first).add_observer(second);
        ASSERT_NE(of.route(way.method, way.path), nullptr);
        EXPECT_TRUE(of.core.expired());
        EXPECT_EQ(static_cast<int>(of.session->_response.status().code()), way.status);
        Trace expected{"observed", "observed"};
        expected.insert(expected.end(), way.handled.begin(), way.handled.end());
        expected.insert(expected.end(), {"told", "told"});
        EXPECT_EQ(of.trace, expected);
    }
}

// The closure of a hook is copied into each request's context: the copy is the program's code, and so is an end of one.
TEST(RouterLetGoOfUnderRoute, ByTheCopyOfAHookOrTheEndOfACopy) {
    for (const bool at_copy : {true, false}) {
        for (auto const &way : every_way()) {
            SCOPED_TRACE(std::string(way.name) + (at_copy ? ", a copy" : ", an end"));
            std::function<void()> act;
            LetGo                 of;
            of.router->add_lifecycle_hook([acts = Acts(at_copy ? &act : nullptr, at_copy ? nullptr : &act)](LetGo::Ctx &, HookPoint) {});
            of.router->add_lifecycle_hook([&of](LetGo::Ctx &, HookPoint const point) { of.trace.push_back(at(point)); });
            of.router->compile();
            act = [&of] {
                of.router.reset();
            };
            const auto ctx = of.route(way.method, way.path);
            act            = nullptr;
            ASSERT_NE(ctx, nullptr);
            EXPECT_EQ(static_cast<int>(of.session->_response.status().code()), way.status);
            ASSERT_FALSE(of.trace.empty());
            EXPECT_EQ(of.trace.front(), "routing"); // the hook behind it
        }
    }
}

// Cleared instead of let go of, its hooks end there: the request has every one of them all the same, and no route.
TEST(RouterLetGoOfUnderRoute, ByTheCopyOfAHookThatClearsIt) {
    std::function<void()> act;
    LetGo                 of;
    of.router->add_lifecycle_hook([acts = Acts(&act, nullptr)](LetGo::Ctx &, HookPoint) {});
    of.router->add_lifecycle_hook([&of](LetGo::Ctx &, HookPoint const point) { of.trace.push_back(at(point)); });
    of.router->compile();
    act = [&of] {
        of.router->clear();
    };
    const auto ctx = of.route(qb::http::method::GET, "/ping");
    act            = nullptr;
    ASSERT_NE(ctx, nullptr);
    EXPECT_EQ(static_cast<int>(of.session->_response.status().code()), 404);
    ASSERT_FALSE(of.trace.empty());
    EXPECT_EQ(of.trace.front(), "routing");
}

// A session route() is given alone ends once it is no longer read, and its end is the program's code.
TEST(RouterLetGoOfUnderRoute, ByTheEndOfTheSession) {
    struct Session : StreamingSession {
        std::function<void()> ends;
        ~Session() {
            if (ends)
                ends();
        }
    };
    using Ctx   = qb::http::Context<Session>;
    auto router = std::make_unique<qb::http::Router<Session>>();
    int  heard  = 0;
    router->get("/ping", [&heard](std::shared_ptr<Ctx> ctx) {
        ++heard;
        EXPECT_EQ(ctx->session(), nullptr);
        ctx->complete();
    });
    auto session  = std::make_shared<Session>();
    session->ends = [&router] {
        router.reset();
    };
    ASSERT_NE(router->route(std::move(session), create_request(qb::http::method::GET, "/ping")), nullptr);
    EXPECT_EQ(router, nullptr);
    EXPECT_EQ(heard, 1);
}

// Into each request, straight to where it stays: one copy of the closure, none that ends behind it.
TEST(RouterLetGoOfUnderRoute, AHookIsCopiedOnceIntoARequest) {
    struct Counted {
        int *copies;
        explicit Counted(int *counted)
            : copies(counted) {}
        Counted(Counted const &other) noexcept
            : copies(other.copies) {
            ++*copies;
        }
    };
    int   copies = 0;
    LetGo of;
    of.router->add_lifecycle_hook([held = Counted(&copies)](LetGo::Ctx &, HookPoint) {});
    of.router->compile();
    copies = 0;
    ASSERT_NE(of.route(qb::http::method::GET, "/ping"), nullptr);
    EXPECT_EQ(copies, 1);
}

// route() compiles a router that changed: what it replaces ends there, the routes compiled before among it. As the
// program's own compile() does.
TEST(RouterLetGoOfUnderRoute, ByTheEndOfWhatCompilingReplaces) {
    for (const bool routed : {true, false}) {
        SCOPED_TRACE(routed ? "under route()" : "under compile()");
        std::function<void()> act;
        LetGo                 of;
        of.router->get("/acts", [acts = Acts(nullptr, &act)](std::shared_ptr<LetGo::Ctx> ctx) { ctx->complete(); });
        of.router->compile();
        of.router->get("/later", [&of](std::shared_ptr<LetGo::Ctx> ctx) {
            of.trace.push_back("later");
            ctx->complete();
        });
        act = [&of] {
            of.router.reset();
        };
        if (routed) {
            ASSERT_NE(of.route(qb::http::method::GET, "/later"), nullptr);
        } else {
            of.router->compile();
        }
        EXPECT_EQ(of.router, nullptr);
        EXPECT_TRUE(of.core.expired());
        EXPECT_EQ(of.trace, routed ? Trace{"later"} : Trace{});
    }
}

// Compiling throws, and what it ended let go of the router: the exception leaves, nothing of the router read. Kept, it
// compiles at the next call.
TEST(RouterLetGoOfUnderRoute, ByTheEndOfWhatACompilationThatThrowsReplaces) {
    for (const auto &[lets_go, routed] : {std::pair{true, true}, {true, false}, {false, true}, {false, false}}) {
        SCOPED_TRACE(std::string(lets_go ? "let go of" : "kept") + (routed ? ", under route()" : ", under compile()"));
        std::function<void()> ended, copied;
        LetGo                 of;
        of.router->get("/acts", [acts = Acts(&copied, &ended)](std::shared_ptr<LetGo::Ctx> ctx) { ctx->complete(); });
        of.router->compile();
        of.router->get("/later", [&of](std::shared_ptr<LetGo::Ctx> ctx) {
            of.trace.push_back("later");
            ctx->complete();
        });
        of.core.reset(); // a weak reference would keep its storage, and hide a write behind its end
        copied = [] {
            throw 1;
        };
        if (lets_go)
            ended = [&of] {
                of.router.reset();
            };
        if (routed) {
            EXPECT_THROW(static_cast<void>(of.route(qb::http::method::GET, "/later")), int);
        } else {
            EXPECT_THROW(of.router->compile(), int);
        }
        if (lets_go) {
            EXPECT_EQ(of.router, nullptr);
            continue;
        }
        int compiled = 0;
        copied       = [&compiled] {
            ++compiled;
        };
        ASSERT_NE(of.route(qb::http::method::GET, "/later"), nullptr);
        EXPECT_GT(compiled, 0);
        compiled = 0;
        copied   = [&compiled] {
            ++compiled;
        };
        ASSERT_NE(of.route(qb::http::method::GET, "/later"), nullptr);
        EXPECT_EQ(compiled, 0); // once
        EXPECT_EQ(of.trace, (Trace{"later", "later"}));
        copied = nullptr;
    }
}

// The end of what a compilation replaces adds a route: the router is not compiled, and the next request finds it.
TEST(RouterLetGoOfUnderRoute, ARouteAddedAsACompilationEndsIsCompiled) {
    std::function<void()> ended;
    LetGo                 of;
    of.router->get("/acts", [acts = Acts(nullptr, &ended)](std::shared_ptr<LetGo::Ctx> ctx) { ctx->complete(); });
    of.router->compile();
    ended = [&of] {
        of.router->get("/added", [&of](std::shared_ptr<LetGo::Ctx> ctx) {
            of.trace.push_back("added");
            ctx->complete();
        });
    };
    of.router->compile();
    ASSERT_NE(of.route(qb::http::method::GET, "/added"), nullptr);
    EXPECT_EQ(of.trace, (Trace{"added"}));
}

TEST(RouterLetGoOfUnderRoute, ByAHandlerOrAnErrorHandler) {
    for (const bool fails : {false, true}) {
        SCOPED_TRACE(fails ? "an error handler" : "a handler");
        LetGo of;
        of.router->get("/acts", [&of, fails](std::shared_ptr<LetGo::Ctx> ctx) {
            if (!fails)
                of.router.reset();
            ctx->complete(fails ? qb::http::AsyncTaskResult::ERROR : qb::http::AsyncTaskResult::COMPLETE);
        });
        of.router->set_error_task_chain({std::make_shared<qb::http::RouteLambdaTask<MockSession>>(
            [&of](std::shared_ptr<LetGo::Ctx> ctx) {
                of.trace.push_back("error");
                of.router.reset();
                ctx->response().status() = qb::http::status::BAD_GATEWAY;
                ctx->complete();
            },
            "error")});
        ASSERT_NE(of.route(qb::http::method::GET, "/acts"), nullptr);
        EXPECT_TRUE(of.core.expired());
        EXPECT_EQ(of.trace, fails ? Trace{"error"} : Trace{});
        EXPECT_EQ(static_cast<int>(of.session->_response.status().code()), fails ? 502 : 200);
    }
}

// Once route() has returned, a context keeps no router: one that ends with an error is answered 500, without the chain.
TEST(RouterLetGoOfUnderRoute, ARequestInFlightDoesNotKeepItsRouter) {
    for (const bool kept : {true, false}) {
        SCOPED_TRACE(kept ? "kept" : "let go of");
        LetGo                       of;
        std::shared_ptr<LetGo::Ctx> later;
        of.router->get("/later", [&later](std::shared_ptr<LetGo::Ctx> ctx) { later = std::move(ctx); });
        of.router->set_error_task_chain({std::make_shared<qb::http::RouteLambdaTask<MockSession>>(
            [&of](std::shared_ptr<LetGo::Ctx> ctx) {
                of.trace.push_back("error");
                ctx->complete();
            },
            "error")});
        static_cast<void>(of.route(qb::http::method::GET, "/later"));
        ASSERT_NE(later, nullptr);
        EXPECT_EQ(of.core.use_count(), 1); // the router's own
        if (!kept) {
            of.router.reset();
            EXPECT_TRUE(of.core.expired());
        }
        later->complete(qb::http::AsyncTaskResult::ERROR);
        EXPECT_TRUE(later->is_completed());
        EXPECT_EQ(of.trace, kept ? Trace{"error"} : Trace{});
        EXPECT_EQ(static_cast<int>(of.session->_response.status().code()), kept ? 200 : 500);
    }
}
