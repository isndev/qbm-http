/**
 * @file qbm/http/tests/unit/routing/routing-compile.cpp
 * @brief Route-pattern ambiguity validation at compile() time and recoverability.
 *
 * One of the four focused unit files carved out of the legacy `test-router.cpp`
 * monolith. Route patterns are validated when @ref qb::http::Router::compile() walks
 * the registered routes into the radix tree (see `routing/radix_tree.h`): a malformed
 * or ambiguous pattern throws `std::invalid_argument`. This file pins those throws and
 * — critically — that the router *recovers*: after a failed compile, a fresh router
 * (the documented reset idiom) compiles and serves valid routes normally.
 *
 * The last section pins where a closure handed to the router ends (Huly QB-1284): its end may call the router, which is
 * reading none of its tables there, and what it adds is kept -- and whose object the router calls when it is given a name.
 *
 * Adopts shared @ref qb::http::test::MockSession / create_request.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <gtest/gtest.h>

#include <functional>
#include <memory>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

#include "../../shared/mock_session.h"
#include <qbm/http/http.h>
#include <qbm/http/middleware/timing.h>

using qb::http::test::create_request;
using qb::http::test::MockSession;

// Whose object the router calls: a callable given by name is copied, std::ref shares the caller's (Huly QB-1284). Named: the
// module spawns a coroutine that holds one of these.
namespace routing_compile_test {
using Ctx = qb::http::Context<MockSession>;

/// Answers with how many requests this very object answered.
struct Answers {
    int here = 0;
    void
    operator()(std::shared_ptr<Ctx> ctx) {
        ctx->response().body() = std::to_string(++here);
        ctx->complete();
    }
};
/// The same, from a coroutine.
struct AnswersLater {
    int here = 0;
    qb::io::async::task<void>
    operator()(std::shared_ptr<Ctx> ctx) {
        ctx->response().body() = std::to_string(++here);
        co_return;
    }
};
/// Middleware, a hook, a callback of a middleware: counts and goes on.
struct Counts {
    int here = 0;
    void
    operator()(std::shared_ptr<Ctx> const &, std::function<void()> const &next) {
        ++here;
        next();
    }
    void
    operator()(Ctx &, qb::http::HookPoint const point) {
        here += point == qb::http::HookPoint::REQUEST_COMPLETE;
    }
    void
    operator()(qb::http::TimingMiddleware<MockSession>::Duration const &) {
        ++here;
    }
};
struct CountsLater {
    int here = 0;
    qb::io::async::task<void>
    operator()(std::shared_ptr<Ctx>) {
        ++here;
        co_return;
    }
};
class Controller : public qb::http::Controller<MockSession> {
    Answers &_handler;

public:
    explicit Controller(Answers &handler)
        : _handler(handler) {}
    void
    initialize_routes() override {
        get("/name", _handler);
        get("/ref", std::ref(_handler));
    }
};
} // namespace routing_compile_test

namespace {

class RoutingCompileTest : public ::testing::Test {
protected:
    std::shared_ptr<MockSession>  session = std::make_shared<MockSession>();
    qb::http::Router<MockSession> router;

    static void
    noop_handler(std::shared_ptr<qb::http::Context<MockSession>> ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->complete();
    }
};

// --------------------------------------------------------------------------
// Ambiguity validation
// --------------------------------------------------------------------------

TEST_F(RoutingCompileTest, DuplicateParameterNameThrows) {
    // Two segments capturing the same name (:id/:id) is ambiguous.
    router.get("/test/:id/:id", &RoutingCompileTest::noop_handler);

    EXPECT_THROW(router.compile(), std::invalid_argument);
}

TEST_F(RoutingCompileTest, ConflictingParameterAndWildcardNameThrows) {
    // A parameter and a wildcard sharing one capture name (:name/*name) is ambiguous.
    router.get("/other/:name/*name", &RoutingCompileTest::noop_handler);

    EXPECT_THROW(router.compile(), std::invalid_argument);
}

TEST_F(RoutingCompileTest, UnnamedWildcardThrows) {
    // A wildcard must be named (e.g. *rest); a bare '*' is rejected.
    router.get("/files/*", &RoutingCompileTest::noop_handler);

    EXPECT_THROW(router.compile(), std::invalid_argument);
}

TEST_F(RoutingCompileTest, UnnamedParameterThrows) {
    // A parameter must be named (e.g. :id); a bare ':' is rejected.
    router.get("/users/:/profile", &RoutingCompileTest::noop_handler);

    EXPECT_THROW(router.compile(), std::invalid_argument);
}

TEST_F(RoutingCompileTest, WildcardNotLastSegmentThrows) {
    // A wildcard must be the terminal segment; anything after it is illegal.
    router.get("/files/*rest/more", &RoutingCompileTest::noop_handler);

    EXPECT_THROW(router.compile(), std::invalid_argument);
}

TEST_F(RoutingCompileTest, ConflictingWildcardNamesAtSameLevelThrows) {
    // Two routes whose wildcard captures share a level but use different names
    // (*a vs *b) collide when the second is woven into the tree.
    router.get("/dl/*a", &RoutingCompileTest::noop_handler);
    router.post("/dl/*b", &RoutingCompileTest::noop_handler);

    EXPECT_THROW(router.compile(), std::invalid_argument);
}

TEST_F(RoutingCompileTest, ConflictingParameterNamesAtSameLevelThrows) {
    // Two routes that put a parameter at the same level but name it differently
    // (:x vs :y) are ambiguous — the radix node can hold only one param name.
    router.get("/api/:x/edit", &RoutingCompileTest::noop_handler);
    router.post("/api/:y/view", &RoutingCompileTest::noop_handler);

    EXPECT_THROW(router.compile(), std::invalid_argument);
}

// --------------------------------------------------------------------------
// Duplicate-route registration: last definition wins (not an error)
// --------------------------------------------------------------------------

TEST_F(RoutingCompileTest, DuplicateRouteSamePathMethodCompilesAndLastWins) {
    router.get("/dup", [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = "first";
        ctx->complete();
    });
    router.get("/dup", [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = "second";
        ctx->complete();
    });

    ASSERT_NO_THROW(router.compile());

    router.route(session, create_request(qb::http::method::GET, "/dup"));
    EXPECT_EQ(session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(session->_response.body().template as<std::string>(), "second");
    EXPECT_EQ(session->response_write_count(), 1u);
}

// --------------------------------------------------------------------------
// Recoverability: a fresh router serves valid routes after a failed compile
// --------------------------------------------------------------------------

TEST_F(RoutingCompileTest, RouterRecoversAfterAmbiguousCompile) {
    router.get("/test/:id/:id", &RoutingCompileTest::noop_handler);
    ASSERT_THROW(router.compile(), std::invalid_argument);

    // Documented reset idiom: re-initialize the router after a throwing compile.
    router = qb::http::Router<MockSession>();
    router.get("/good/route", [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = "good";
        ctx->complete();
    });

    ASSERT_NO_THROW(router.compile());

    router.route(session, create_request(qb::http::method::GET, "/good/route"));
    EXPECT_EQ(session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(session->_response.body().template as<std::string>(), "good");
    EXPECT_EQ(session->response_write_count(), 1u);
}

// --------------------------------------------------------------------------
// Valid complex patterns compile without error
// --------------------------------------------------------------------------

TEST_F(RoutingCompileTest, ValidMixedPatternsCompileCleanly) {
    auto ok = [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->complete();
    };
    router.get("/", ok);
    router.get("/users/:id", ok);
    router.get("/users/:id/items/:itemId", ok);
    router.get("/static/specific", ok);
    router.get("/static/*rest", ok);

    EXPECT_NO_THROW(router.compile());
}

// --------------------------------------------------------------------------
// Adapter task unit-tests: RouteLambdaTask / CustomRouteAdapterTask / Route
//
// These drive the route.h IAsyncTask adapters DIRECTLY (no router), pinning the
// null-argument guards, the catch(...) / no-context exception-logging arms, the
// custom-route cancel() delegation, and Route::get_node_name(). The catch(...)
// arms (a non-std throw escaping a handler) and the `ctx == nullptr` log arms are
// only reachable by constructing the adapter by hand, so they live here.
// --------------------------------------------------------------------------

namespace {

// A bare context factory mirroring context-slots.cpp: never driven through the
// router, so no finalised-state invariant is tripped by manual completion.
std::shared_ptr<qb::http::Context<MockSession>>
make_bare_ctx(std::shared_ptr<MockSession> sess) {
    return std::make_shared<qb::http::Context<MockSession>>(
        qb::http::Request{}, qb::http::Response{}, sess, [](qb::http::Context<MockSession> &) {},
        std::weak_ptr<qb::http::RouterCore<MockSession>>{});
}

// Minimal ICustomRoute whose process()/cancel() behaviour is configurable.
class ConfigurableCustomRoute : public qb::http::ICustomRoute<MockSession> {
public:
    enum class Mode { CompleteOk, ThrowStd, ThrowNonStd };

    explicit ConfigurableCustomRoute(Mode mode, std::string name = "ConfigurableCustomRoute")
        : _mode(mode)
        , _name(std::move(name)) {}

    void
    process(std::shared_ptr<qb::http::Context<MockSession>> ctx) override {
        switch (_mode) {
            case Mode::CompleteOk:
                ctx->response().status() = qb::http::status::OK;
                ctx->complete();
                break;
            case Mode::ThrowStd:
                throw std::runtime_error("custom-route std throw");
            case Mode::ThrowNonStd:
                throw 7777; // non-std → drives catch(...) arm
        }
    }

    void
    cancel() override {
        ++cancel_calls;
        if (_cancel_throws) {
            throw std::runtime_error("custom-route cancel throw");
        }
    }

    [[nodiscard]] std::string
    name() const override {
        return _name;
    }

    void
    set_cancel_throws(bool v) {
        _cancel_throws = v;
    }

    int cancel_calls = 0;

private:
    Mode        _mode;
    std::string _name;
    bool        _cancel_throws = false;
};

} // namespace

// --- Null-argument constructor guards --------------------------------------

// What a program builds it with is what 3.3.0 gave: the router's own constructor takes a key only the router names.
static_assert(std::is_constructible_v<qb::http::RouteLambdaTask<MockSession>, qb::http::RouteHandlerFn<MockSession>>);
static_assert(std::is_constructible_v<qb::http::RouteLambdaTask<MockSession>, qb::http::RouteHandlerFn<MockSession>, std::string>);
static_assert(!std::is_constructible_v<qb::http::RouteLambdaTask<MockSession>, qb::http::detail::copied_where_it_stays,
                                       qb::http::RouteHandlerFn<MockSession> const &, std::string>);

TEST(RouteAdapters, RouteLambdaTaskNullHandlerThrows) {
    qb::http::RouteHandlerFn<MockSession> null_fn;
    EXPECT_THROW((qb::http::RouteLambdaTask<MockSession>(null_fn)), std::invalid_argument);
}

TEST(RouteAdapters, CustomRouteAdapterTaskNullPointerThrows) {
    std::shared_ptr<qb::http::ICustomRoute<MockSession>> null_ptr;
    EXPECT_THROW((qb::http::CustomRouteAdapterTask<MockSession>(null_ptr)), std::invalid_argument);
}

TEST(RouteAdapters, RouteCtorRejectsNullLambda) {
    qb::http::RouteHandlerFn<MockSession> null_fn;
    EXPECT_THROW((qb::http::Route<MockSession>("/p", qb::http::method::GET, null_fn)), std::invalid_argument);
}

TEST(RouteAdapters, RouteCtorRejectsNullCustomRoute) {
    std::shared_ptr<qb::http::ICustomRoute<MockSession>> null_ptr;
    EXPECT_THROW((qb::http::Route<MockSession>("/p", qb::http::method::GET, null_ptr)), std::invalid_argument);
}

// --- get_node_name() formats method + handler name -------------------------

TEST(RouteAdapters, RouteNodeNameForLambda) {
    qb::http::Route<MockSession> route("seg", qb::http::method::GET, [](auto ctx) { ctx->complete(); });
    const std::string            name = route.get_node_name();
    EXPECT_NE(name.find("Route:"), std::string::npos);
    EXPECT_NE(name.find("Lambda@seg"), std::string::npos);
    EXPECT_EQ(route.get_http_method(), qb::http::method::GET);
}

TEST(RouteAdapters, RouteNodeNameForCustomRoute) {
    auto                         custom = std::make_shared<ConfigurableCustomRoute>(ConfigurableCustomRoute::Mode::CompleteOk, "MyCustom");
    qb::http::Route<MockSession> route("seg", qb::http::method::POST, custom);
    EXPECT_NE(route.get_node_name().find("MyCustom"), std::string::npos);
}

// --- RouteLambdaTask::execute exception handling ---------------------------

TEST(RouteAdapters, RouteLambdaTaskCatchesStdExceptionAndSets500) {
    auto                                   sess = std::make_shared<MockSession>();
    auto                                   ctx  = make_bare_ctx(sess);
    qb::http::RouteLambdaTask<MockSession> task([](auto /*c*/) { throw std::runtime_error("boom"); }, "ThrowingLambda");
    EXPECT_EQ(task.name(), "ThrowingLambda");
    task.execute(ctx);
    EXPECT_EQ(ctx->response().status(), qb::http::status::INTERNAL_SERVER_ERROR);
    EXPECT_TRUE(ctx->is_completed());
}

TEST(RouteAdapters, RouteLambdaTaskCatchesNonStdExceptionAndSets500) {
    auto                                   sess = std::make_shared<MockSession>();
    auto                                   ctx  = make_bare_ctx(sess);
    qb::http::RouteLambdaTask<MockSession> task([](auto /*c*/) { throw 99; }, "NonStdLambda");
    task.execute(ctx);
    EXPECT_EQ(ctx->response().status(), qb::http::status::INTERNAL_SERVER_ERROR);
    EXPECT_EQ(ctx->response().body().as<std::string>(), "Unknown internal server error in route handler.");
    EXPECT_TRUE(ctx->is_completed());
}

TEST(RouteAdapters, RouteLambdaTaskNullCtxStdExceptionDoesNotCrash) {
    // The `ctx == nullptr` logging arm: execute with a null context. The handler
    // throws, and the adapter must log-without-ctx and NOT dereference the null.
    qb::http::RouteLambdaTask<MockSession> task([](auto /*c*/) { throw std::runtime_error("no-ctx"); }, "NullCtxLambda");
    EXPECT_NO_THROW(task.execute(nullptr));
}

TEST(RouteAdapters, RouteLambdaTaskNullCtxNonStdExceptionDoesNotCrash) {
    qb::http::RouteLambdaTask<MockSession> task([](auto /*c*/) { throw 1; }, "NullCtxNonStdLambda");
    EXPECT_NO_THROW(task.execute(nullptr));
}

TEST(RouteAdapters, RouteLambdaTaskCancelIsNoop) {
    qb::http::RouteLambdaTask<MockSession> task([](auto c) { c->complete(); });
    EXPECT_NO_THROW(task.cancel());
}

// --- CustomRouteAdapterTask::execute exception handling --------------------

TEST(RouteAdapters, CustomRouteAdapterCatchesStdExceptionAndSets500) {
    auto sess   = std::make_shared<MockSession>();
    auto ctx    = make_bare_ctx(sess);
    auto custom = std::make_shared<ConfigurableCustomRoute>(ConfigurableCustomRoute::Mode::ThrowStd, "StdThrower");
    qb::http::CustomRouteAdapterTask<MockSession> task(custom);
    EXPECT_EQ(task.name(), "StdThrower");
    task.execute(ctx);
    EXPECT_EQ(ctx->response().status(), qb::http::status::INTERNAL_SERVER_ERROR);
    EXPECT_TRUE(ctx->is_completed());
}

TEST(RouteAdapters, CustomRouteAdapterCatchesNonStdExceptionAndSets500) {
    auto sess   = std::make_shared<MockSession>();
    auto ctx    = make_bare_ctx(sess);
    auto custom = std::make_shared<ConfigurableCustomRoute>(ConfigurableCustomRoute::Mode::ThrowNonStd, "NonStdThrower");
    qb::http::CustomRouteAdapterTask<MockSession> task(custom);
    task.execute(ctx);
    EXPECT_EQ(ctx->response().status(), qb::http::status::INTERNAL_SERVER_ERROR);
    EXPECT_EQ(ctx->response().body().as<std::string>(), "Unknown internal server error in custom route handler.");
    EXPECT_TRUE(ctx->is_completed());
}

TEST(RouteAdapters, CustomRouteAdapterNullCtxStdExceptionDoesNotCrash) {
    auto                                          custom = std::make_shared<ConfigurableCustomRoute>(ConfigurableCustomRoute::Mode::ThrowStd);
    qb::http::CustomRouteAdapterTask<MockSession> task(custom);
    EXPECT_NO_THROW(task.execute(nullptr));
}

TEST(RouteAdapters, CustomRouteAdapterNullCtxNonStdExceptionDoesNotCrash) {
    auto custom = std::make_shared<ConfigurableCustomRoute>(ConfigurableCustomRoute::Mode::ThrowNonStd);
    qb::http::CustomRouteAdapterTask<MockSession> task(custom);
    EXPECT_NO_THROW(task.execute(nullptr));
}

// --- CustomRouteAdapterTask::cancel delegation -----------------------------

TEST(RouteAdapters, CustomRouteAdapterCancelDelegatesToCustomRoute) {
    auto                                          custom = std::make_shared<ConfigurableCustomRoute>(ConfigurableCustomRoute::Mode::CompleteOk);
    qb::http::CustomRouteAdapterTask<MockSession> task(custom);
    task.cancel();
    EXPECT_EQ(custom->cancel_calls, 1);
}

TEST(RouteAdapters, CustomRouteAdapterCancelSwallowsCustomRouteException) {
    auto custom = std::make_shared<ConfigurableCustomRoute>(ConfigurableCustomRoute::Mode::CompleteOk);
    custom->set_cancel_throws(true);
    qb::http::CustomRouteAdapterTask<MockSession> task(custom);
    EXPECT_NO_THROW(task.cancel());
    EXPECT_EQ(custom->cancel_calls, 1);
}

// --- the end of a closure handed to the router -----------------------------

/// What every copy of a closure does as it ends, once the case has armed it: a standard library may copy a closure it keeps
/// in place where the function object is moved, and each copy ends by itself.
struct EndPlan {
    std::function<void()> then;
    bool                  armed = false;
    int                   acted = 0;
};

/// Held by value in a closure, one pointer wide: its end is the program's code.
class EndsWith {
    EndPlan *_plan;

public:
    explicit EndsWith(EndPlan &plan) noexcept
        : _plan(&plan) {}
    EndsWith(EndsWith const &) noexcept   = default;
    EndsWith &operator=(EndsWith const &) = delete;
    ~EndsWith() {
        if (_plan->armed) {
            ++_plan->acted;
            _plan->then();
        }
    }
};

class RouterClosureEndTest : public ::testing::Test {
protected:
    using Ctx = qb::http::Context<MockSession>;

    EndPlan                       plan; ///< first: what the router still holds ends after the case
    std::shared_ptr<MockSession>  session = std::make_shared<MockSession>();
    qb::http::Router<MockSession> router;

    void
    TearDown() override {
        plan.armed = false;
    }

    /// Answers with @p body.
    [[nodiscard]] static qb::http::RouteHandlerFn<MockSession>
    says(std::string body) {
        return [body = std::move(body)](std::shared_ptr<Ctx> ctx) {
            ctx->response().body() = body;
            ctx->complete();
        };
    }
    /// The body the router answers @p path with.
    [[nodiscard]] std::string
    asks(std::string const &path) {
        session->reset();
        router.route(session, create_request(qb::http::method::GET, path));
        return session->_response.body().as<std::string>();
    }
};

TEST_F(RouterClosureEndTest, OfAHandlerReplacedAsItCompilesAddsARoute) {
    // A path registered twice is served by the last of the two: the first one's chain ends as the second is compiled, under
    // the walk of the group that holds the routes. Those ends add ten routes to that group.
    int added = 0;
    plan.then = [&] {
        if (added < 10)
            router.get("/added/" + std::to_string(added++), says("added"));
    };
    for (int i = 0; i < 64; ++i)
        router.get("/route/" + std::to_string(i), [ends = EndsWith{plan}](std::shared_ptr<Ctx> ctx) {
            static_cast<void>(ends);
            ctx->complete();
        });
    for (int i = 0; i < 64; ++i)
        router.get("/route/" + std::to_string(i), says("the last"));
    plan.armed = true;
    router.compile();
    plan.armed = false;
    EXPECT_GT(plan.acted, 0);
    EXPECT_EQ(added, 10); // the router knows that it is to be compiled again, and is at its next request
    for (int i = 0; i < 64; ++i)
        EXPECT_EQ(asks("/route/" + std::to_string(i)), "the last");
    for (int i = 0; i < added; ++i)
        EXPECT_EQ(asks("/added/" + std::to_string(i)), "added") << i;
}

TEST_F(RouterClosureEndTest, OfAHandlerReplacedAsItCompilesClearsTheRouter) {
    bool once = false;
    plan.then = [&] {
        if (!std::exchange(once, true)) {
            router.clear();
            router.get("/after", says("after"));
        }
    };
    for (int i = 0; i < 8; ++i)
        router.get("/before", [ends = EndsWith{plan}](std::shared_ptr<Ctx> ctx) {
            static_cast<void>(ends);
            ctx->complete();
        });
    plan.armed = true;
    router.compile();
    plan.armed = false;
    EXPECT_TRUE(once);
    EXPECT_EQ(asks("/after"), "after");
    static_cast<void>(asks("/before"));
    EXPECT_EQ(session->_response.status(), qb::http::status::NOT_FOUND);
}

TEST_F(RouterClosureEndTest, OfAReplacedNotFoundHandlerSetsAnother) {
    bool once = false;
    plan.then = [&] {
        if (!std::exchange(once, true))
            router.set_not_found_handler(says("the last one set"));
    };
    router.set_not_found_handler([ends = EndsWith{plan}](std::shared_ptr<Ctx> ctx) {
        static_cast<void>(ends);
        ctx->complete();
    });
    router.compile();
    plan.armed = true;
    router.set_not_found_handler(says("the second"));
    plan.armed = false;
    EXPECT_TRUE(once);
    EXPECT_EQ(asks("/nowhere"), "the last one set");
}

/// A 404 handler whose copy is the program's code: it runs what the plan says, then reads the handler it copies.
struct CopiedNotFound {
    std::function<void()> const *as_it_is_copied;
    std::string                  said = std::string(64, 's');
    explicit CopiedNotFound(std::function<void()> const &plan)
        : as_it_is_copied(&plan) {}
    CopiedNotFound(CopiedNotFound &&) noexcept = default;
    CopiedNotFound(CopiedNotFound const &other)
        : as_it_is_copied(other.as_it_is_copied) {
        if (*as_it_is_copied)
            (*as_it_is_copied)();
        said = other.said;
    }
    void
    operator()(std::shared_ptr<qb::http::Context<MockSession>> ctx) const {
        ctx->response().body() = said;
        ctx->complete();
    }
};

// A set_not_found_handler() that throws -- the copy of the handler does, here -- changes nothing: neither the answer to the
// next request nor the one after the next compilation, which took the handler of the call that had failed (Huly QB-1284).
TEST_F(RouterClosureEndTest, OfNoHandlerWhenTheSetterOfTheNotFoundOneThrows) {
    std::function<void()> as_it_is_copied;
    router.set_not_found_handler(says("the first"));
    router.compile();
    qb::http::RouteHandlerFn<MockSession> next = CopiedNotFound{as_it_is_copied};
    as_it_is_copied                            = [] {
        throw std::runtime_error("the copy of the handler");
    };
    EXPECT_THROW(router.set_not_found_handler(std::move(next)), std::runtime_error);
    as_it_is_copied = nullptr;
    EXPECT_EQ(asks("/nowhere"), "the first");
    router.compile();
    EXPECT_EQ(asks("/nowhere"), "the first") << "the handler of the call that threw";
    router.set_not_found_handler(says("the second"));
    EXPECT_EQ(asks("/nowhere"), "the second");
}

// The compilation copies the handler the router has: a copy that sets another leaves the one it is made from alive to its end.
TEST_F(RouterClosureEndTest, OfANotFoundHandlerReplacedUnderItsOwnCopyComesAfterIt) {
    std::function<void()> as_it_is_copied;
    router.set_not_found_handler(CopiedNotFound{as_it_is_copied});
    int copies      = 0;
    as_it_is_copied = [&] {
        if (++copies == 1)
            router.set_not_found_handler(says("the last one set"));
    };
    router.compile();
    EXPECT_GT(copies, 0);
    as_it_is_copied = nullptr;
    router.compile();
    EXPECT_EQ(asks("/nowhere"), "the last one set");
}

TEST_F(RouterClosureEndTest, OfAReplacedErrorChainSetsAnother) {
    using Task = qb::http::RouteLambdaTask<MockSession>;
    bool once  = false;
    plan.then  = [&] {
        if (!std::exchange(once, true))
            router.set_error_task_chain({std::make_shared<Task>(says("the last one set"))});
    };
    router.get("/fails", [](std::shared_ptr<Ctx> ctx) { ctx->complete(qb::http::AsyncTaskResult::ERROR); });
    router.set_error_task_chain(
        {std::make_shared<Task>([ends = std::make_shared<EndsWith>(plan)](std::shared_ptr<Ctx> ctx) { ctx->complete(); })});
    router.compile();
    plan.armed = true;
    router.set_error_task_chain({std::make_shared<Task>(says("the second"))});
    EXPECT_EQ(plan.acted, 1);
    plan.armed = false;
    EXPECT_EQ(asks("/fails"), "the last one set");
}

TEST_F(RouterClosureEndTest, OfAHandlerClearedAddsARoute) {
    bool once = false;
    plan.then = [&] {
        if (!std::exchange(once, true)) {
            router.get("/after", says("after"));
            router.compile();
        }
    };
    for (int i = 0; i < 8; ++i)
        router.get("/before/" + std::to_string(i), [ends = EndsWith{plan}](std::shared_ptr<Ctx> ctx) {
            static_cast<void>(ends);
            ctx->complete();
        });
    router.compile();
    plan.armed = true;
    router.clear();
    plan.armed = false;
    EXPECT_GE(plan.acted, 8);
    EXPECT_EQ(asks("/after"), "after");
    static_cast<void>(asks("/before/0"));
    EXPECT_EQ(session->_response.status(), qb::http::status::NOT_FOUND);
}

TEST_F(RouterClosureEndTest, OfARoutersHookAddsAHook) {
    // A context takes a copy of every hook of its router; the ends of what that leaves add hooks to the router.
    int added = 0, heard = 0;
    plan.then = [&] {
        if (added < 6) {
            ++added;
            router.add_lifecycle_hook([&heard](Ctx &, qb::http::HookPoint const point) {
                if (point == qb::http::HookPoint::REQUEST_COMPLETE)
                    ++heard;
            });
        }
    };
    router.get("/x", says("x"));
    for (int i = 0; i < 4; ++i)
        router.add_lifecycle_hook([ends = EndsWith{plan}, &heard](Ctx &, qb::http::HookPoint const point) {
            static_cast<void>(ends);
            if (point == qb::http::HookPoint::REQUEST_COMPLETE)
                ++heard;
        });
    router.compile();
    plan.armed = true;
    EXPECT_EQ(asks("/x"), "x");
    EXPECT_GE(heard, 4);
    plan.armed = false;
    EXPECT_GE(added, 4) << "no copy of a hook ended with its request"; // one a hook at least, six at most
    heard = 0;
    EXPECT_EQ(asks("/x"), "x");
    EXPECT_EQ(heard, 4 + added) << "a hook added from the end of another was lost";
}

TEST_F(RouterClosureEndTest, OfARoutersHookClearsTheRouter) {
    int  heard = 0;
    bool once  = false;
    plan.then  = [&] {
        if (!std::exchange(once, true)) {
            router.clear();
            router.get("/after", says("after"));
        }
    };
    router.get("/x", says("x"));
    for (int i = 0; i < 4; ++i)
        router.add_lifecycle_hook([ends = EndsWith{plan}, &heard](Ctx &, qb::http::HookPoint const point) {
            static_cast<void>(ends);
            if (point == qb::http::HookPoint::REQUEST_COMPLETE)
                ++heard;
        });
    router.compile();
    plan.armed = true;
    static_cast<void>(asks("/x")); // its context takes the copies whose ends clear the router
    plan.armed = false;
    EXPECT_TRUE(once) << "no copy of a hook ended with its request";
    EXPECT_EQ(heard, 4) << "the context lost hooks of the router it was made by";
    EXPECT_EQ(asks("/after"), "after");
    EXPECT_EQ(heard, 4) << "a hook of the router cleared was heard again";
}

TEST_F(RouterClosureEndTest, OfAContextsHookAddsAHook) {
    // Hooks added one after the other to a context, before its dispatch and from inside one, whose ends add more.
    int                  added = 0, heard = 0;
    std::shared_ptr<Ctx> held;
    const auto           hears = [&heard](qb::http::HookPoint const point) {
        if (point == qb::http::HookPoint::REQUEST_COMPLETE)
            ++heard;
    };
    plan.then = [&] {
        if (added < 6) {
            ++added;
            held->add_lifecycle_hook([&hears](Ctx &, qb::http::HookPoint const point) { hears(point); });
        }
    };
    router.get("/x", [&held](std::shared_ptr<Ctx> ctx) { held = std::move(ctx); });
    router.compile();
    router.route(session, create_request(qb::http::method::GET, "/x"));
    ASSERT_NE(held, nullptr);
    int asked = 0;
    held->add_lifecycle_hook([&](Ctx &ctx, qb::http::HookPoint const point) {
        hears(point);
        if (point != qb::http::HookPoint::PRE_RESPONSE_SEND)
            return;
        for (int i = 0; i < 4; ++i, ++asked) // kept apart until this dispatch is over
            ctx.add_lifecycle_hook([ends = EndsWith{plan}, &hears](Ctx &, qb::http::HookPoint const at) {
                static_cast<void>(ends);
                hears(at);
            });
    });
    plan.armed = true;
    for (int i = 0; i < 4; ++i, ++asked)
        held->add_lifecycle_hook([ends = EndsWith{plan}, &hears](Ctx &, qb::http::HookPoint const point) {
            static_cast<void>(ends);
            hears(point);
        });
    held->complete();
    plan.armed = false;
    held.reset(); // the last hooks run as the context goes
    EXPECT_EQ(added, 6);
    EXPECT_EQ(asked, 8);
    EXPECT_EQ(heard, 1 + asked + added) << "a hook added from the end of another was lost";
}

// --- a callable given by name ----------------------------------------------

TEST(RouterCallableTest, GivenByNameIsCopiedAndStdRefSharesTheCallersOwn) {
    using namespace routing_compile_test;
    qb::io::async::init();
    auto                          session = std::make_shared<MockSession>();
    qb::http::Router<MockSession> router;
    Answers                       on_router, on_group, on_controller, not_found;
    AnswersLater                  later;
    Counts                        before, hook, timed;
    CountsLater                   before_later;
    router.use(before);
    router.use(std::ref(before));
    router.use(before_later);
    router.use(std::ref(before_later));
    router.use(std::make_shared<qb::http::TimingMiddleware<MockSession>>(std::ref(timed)));
    router.add_lifecycle_hook(hook);
    router.add_lifecycle_hook(std::ref(hook));
    router.get("/name", on_router);
    router.get("/ref", std::ref(on_router));
    router.get("/later/name", later);
    router.get("/later/ref", std::ref(later));
    auto group = router.group("/group");
    group->get("/name", on_group);
    group->get("/ref", std::ref(on_group));
    static_cast<void>(router.controller<routing_compile_test::Controller>("/controller", std::ref(on_controller)));
    router.set_not_found_handler(std::ref(not_found));
    router.compile();

    const auto asks = [&](std::string const &path) {
        session->reset();
        router.route(session, create_request(qb::http::method::GET, path));
        for (int turn = 0; turn < 100 && session->_response_write_count == 0; ++turn) // the coroutines of the middleware, the handler
            qb::io::async::run(EVRUN_NOWAIT);
        EXPECT_EQ(session->_response_write_count, 1u) << path << " was not answered";
        return session->_response.body().as<std::string>();
    };
    int asked = 0;
    for (auto const &[prefix, own] :
         {std::pair<char const *, int const *>{"", &on_router.here},
          {"/later", &later.here},
          {"/group", &on_group.here},
          {"/controller", &on_controller.here}}) {
        SCOPED_TRACE(prefix);
        EXPECT_EQ(asks(std::string(prefix) + "/name"), "1");
        EXPECT_EQ(*own, 0) << "the caller's own object was called";
        EXPECT_EQ(asks(std::string(prefix) + "/ref"), "1");
        EXPECT_EQ(asks(std::string(prefix) + "/ref"), "2");
        EXPECT_EQ(*own, 2) << "a copy was called";
        asked += 3;
    }
    EXPECT_EQ(before.here, asked);
    EXPECT_EQ(before_later.here, asked);
    EXPECT_EQ(timed.here, asked);
    EXPECT_EQ(hook.here, asked);
    EXPECT_EQ(asks("/nowhere"), "1");
    EXPECT_EQ(not_found.here, 1);
}

} // namespace
