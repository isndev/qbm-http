/**
 * @file qbm/http/tests/system/client/callable-moves.cpp
 * @brief The program's code inside the move of its own callable lets go of the object that keeps it (Huly QB-1284).
 *
 * A standard library may move a `std::function` by copying a small closure (libc++) and may end the one it moved from
 * inside that same move (Microsoft's): what the closure holds by value is copied and ended there, which is the program's
 * code. Each door of the module that takes a callable is called here once for every such event, the program letting go of
 * the last owner of the object at that one: nothing of the object may be read behind it. AddressSanitizer is the judge.
 *
 * Which events there are is the standard library's affair: the count is found by the run, door by door. libstdc++ copies
 * no such closure when it moves a function: there the doors that take the closure itself are the ones that have some.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <gtest/gtest.h>

#include <chrono>
#include <functional>
#include <memory>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

#include <qb/io/async/coroutine.h>
#include <qbm/http/1.1/client.h>
#include <qbm/http/2/client.h>
#include <qbm/http/detail/drain.h>
#include <qbm/http/http.h>
#include <qbm/http/ws/ws.h>
#if defined(QBM_HTTP_HAS_HTTP3)
#include <qbm/http/3/client.h>
#endif

namespace callable_moves_test {

using namespace std::chrono_literals;

/// What the closures of one call do: every copy and every end is counted, and the program acts at one of them.
struct Events {
    int                   seen  = 0;
    int                   at    = 0;
    int                   heard = 0;
    std::function<void()> act;

    void
    one() {
        if (++seen == at)
            std::exchange(act, nullptr)();
    }
};

/// Held by value by a closure: small, and copied without throwing, as a standard library asks of one it keeps in place.
struct Held {
    Events *events;

    explicit Held(Events *of) noexcept
        : events(of) {}
    Held(Held const &other) noexcept
        : events(other.events) {
        events->one();
    }
    Held &operator=(Held const &) = delete;
    ~Held() {
        events->one();
    }
};

/// The events of making the argument of a door, which come before the door is entered.
template <typename Param>
[[nodiscard]] int
before_the_door(Events const &events, Param const) {
    return events.seen;
}

/// Calls @p door on what @p make makes, once for each event of the call from the door on, the program letting go of its
/// last owner there. @p argument makes the door's from a closure, in the place of the parameter itself. @p after is told
/// what the closure heard, the object gone. @return how many events there were.
template <typename Make, typename Argument, typename Door, typename After>
int
at_every_event(Make const &make, Argument const &argument, Door const &door, After const &after) {
    const auto over = [](Events &events) {
        return [held = Held(&events)](auto &&...) {
            ++held.events->heard;
        };
    };
    Events     made;
    const auto one  = over(made);
    made.seen       = 0;
    const int first = before_the_door(made, argument(one));
    for (int at = first + 1; at < 200; ++at) {
        SCOPED_TRACE("event " + std::to_string(at) + ", " + std::to_string(first) + " before the door");
        Events events;
        auto   owner = make();
        bool   acted = false;
        {
            const auto closure = over(events);
            events.seen        = 0;
            events.at          = at;
            events.act         = [&owner, &acted] {
                acted = true;
                owner.reset();
            };
            door(*owner, [&] { return argument(closure); });
            events.at = 0;
        }
        owner.reset();
        for (int turn = 0; turn < 20; ++turn)
            qb::io::async::run(EVRUN_NOWAIT);
        after(events.heard);
        if (!acted)
            return at - first - 1;
    }
    ADD_FAILURE() << "no end to the events of one call";
    return 0;
}

inline constexpr auto never_heard = [](int const heard) {
    EXPECT_EQ(heard, 0);
};

template <typename Fn>
[[nodiscard]] auto
as() {
    return [](auto const &closure) {
        return Fn(closure);
    };
}
/// For a door that takes the closure itself.
inline constexpr auto itself = [](auto const &closure) {
    return closure;
};

// ---- the three clients: each on a storage of its own, which no weak reference keeps

struct Http1 {
    using Client                        = qb::http1::Client;
    static constexpr char const *origin = "http://127.0.0.1:9";
};
struct Http2 {
    using Client                        = qb::http2::Client;
    static constexpr char const *origin = "https://127.0.0.1:9";
};
#if defined(QBM_HTTP_HAS_HTTP3)
struct Http3 {
    using Client                        = qb::http3::Client;
    static constexpr char const *origin = "https://127.0.0.1:9";
};
using Protocols = ::testing::Types<Http1, Http2, Http3>;
#else
using Protocols = ::testing::Types<Http1, Http2>;
#endif
struct Names {
    template <typename Protocol>
    static std::string
    GetName(int) {
        return std::is_same_v<Protocol, Http1> ? "Http1" : std::is_same_v<Protocol, Http2> ? "Http2" : "Http3";
    }
};

template <typename Protocol>
class ClientCallableMoves : public ::testing::Test {
protected:
    using Client = typename Protocol::Client;

    void
    SetUp() override {
        qb::io::async::init();
    }
    [[nodiscard]] static std::shared_ptr<Client>
    fresh() {
        return std::shared_ptr<Client>(new Client(std::string(Protocol::origin)));
    }
    static std::shared_ptr<Client>
    connecting() {
        auto client = fresh();
        static_cast<void>(client->connect([](bool, std::string const &) {}));
        return client;
    }
    static qb::http::Request
    request() {
        return qb::http::Request{qb::http::method::GET, qb::io::uri(std::string(Protocol::origin) + "/a")};
    }
};
TYPED_TEST_SUITE(ClientCallableMoves, Protocols, Names);

/// A session that streams, its peer having taken nothing of @ref waiting bytes.
struct Session {
    using Ctx           = qb::http::Context<Session>;
    using Stream        = qb::http::ResponseStream<Session>;
    std::size_t waiting = 0;

    Session &
    operator<<(qb::http::Response const &) {
        return *this;
    }
    [[nodiscard]] int
    id() const noexcept {
        return 0;
    }
    [[nodiscard]] bool
    stream_can_answer(Ctx const &) const noexcept {
        return true;
    }
    [[nodiscard]] bool
    stream_request_is_head(Ctx const &) const noexcept {
        return false;
    }
    [[nodiscard]] bool
    stream_delimits_messages() const noexcept {
        return true;
    }
    [[nodiscard]] bool
    stream_head(Ctx &, std::shared_ptr<Stream> const &) const noexcept {
        return true;
    }
    void
    stream_write(Stream const &, std::string_view) noexcept {}
    void
    stream_write(Stream const &, qb::http::Chunk const &) noexcept {}
    [[nodiscard]] std::size_t
    stream_pending(Stream const &) const noexcept {
        return waiting;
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
    stream_end(Stream const &, bool) noexcept {}
    void
    stream_abort(Stream const &) noexcept {}
};
using Ctx    = qb::http::Context<Session>;
using CtxPtr = std::shared_ptr<Ctx>;
using qb::http::HookPoint;

[[nodiscard]] inline CtxPtr
fresh_context(std::shared_ptr<Session> const &session) {
    return CtxPtr(new Ctx(qb::http::Request{qb::http::method::GET, qb::io::uri("/a")}, qb::http::Response{}, session, nullptr, {}));
}

/// For a door that takes a coroutine.
inline constexpr auto coroutine = [](auto const &closure) {
    return [closure = closure](CtxPtr) -> qb::io::async::task<void> {
        co_return;
    };
};

struct RouterDoors : ::testing::Test {
    using Router = qb::http::Router<Session>;
    using Group  = qb::http::RouteGroup<Session>;
    struct Controller : qb::http::Controller<Session> {
        using qb::http::Controller<Session>::add_controller_route;
        void
        initialize_routes() override {}
    };

    void
    SetUp() override {
        qb::io::async::init();
    }
    /// The doors a router, a group and a controller share.
    template <typename Make>
    static void
    every_door(Make const &make) {
        const auto route = [](auto &at, auto const &given) {
            at.get("/a", given());
        };
        const auto use = [](auto &at, auto const &given) {
            at.use(given(), "m");
        };
        at_every_event(make, itself, route, never_heard);
        at_every_event(make, coroutine, route, never_heard);
        at_every_event(make, as<qb::http::MiddlewareHandlerFn<Session>>(), use, never_heard);
        at_every_event(make, coroutine, use, never_heard);
    }
};

/// A context and its stream, let go of together: one keeps a weak reference to the other.
struct Streaming {
    std::shared_ptr<Session>                           session = std::make_shared<Session>();
    CtxPtr                                             ctx;
    std::shared_ptr<qb::http::ResponseStream<Session>> stream;

    explicit Streaming(std::size_t const waiting) {
        session->waiting = waiting;
        ctx              = fresh_context(session);
        stream           = ctx->begin_stream();
    }
    qb::http::ResponseStream<Session> &
    operator*() const {
        return *stream;
    }
    void
    reset() {
        ctx.reset();
        stream.reset();
    }
};

// One of the setters a WebSocket client keeps a callback by. A function: cl does not parse `Client::*`, of a local alias,
// in the parameters of a lambda that is a template.
template <typename Client, typename Fn>
void
door(Client &(Client::*set)(Fn)) {
    for (const bool replaces : {false, true}) {
        SCOPED_TRACE(replaces ? "replacing one" : "the first");
        at_every_event(
            [&] {
                auto client = std::make_unique<Client>();
                if (replaces)
                    ((*client).*set)([](auto &) {});
                return client;
            },
            as<Fn>(), [&](Client &client, auto const &given) { (client.*set)(given()); }, never_heard);
    }
}

} // namespace callable_moves_test

using namespace callable_moves_test;

TYPED_TEST(ClientCallableMoves, UnderAPushTheRequestIsAnsweredByTheEndOfTheClient) {
    for (const bool under_way : {false, true}) {
        SCOPED_TRACE(under_way ? "connecting" : "not connected");
        at_every_event([&] { return under_way ? this->connecting() : this->fresh(); }, as<qb::http1::ResponseCallback>(),
                       [&](auto &client, auto const &given) { EXPECT_TRUE(client.push_request(this->request(), given())); },
                       [](int const heard) { EXPECT_EQ(heard, 1); });
    }
}

TYPED_TEST(ClientCallableMoves, ABatchAwaitedAfterTheClientEndsAnswersEveryRequest) {
    auto                           client = this->fresh();
    std::vector<qb::http::Request> requests;
    requests.push_back(this->request());
    requests.push_back(this->request());
    auto pending = client->push_requests(std::move(requests));
    client.reset();
    bool                            done = false;
    std::vector<qb::http::Response> answers;
    auto                            scenario = [&]() -> qb::io::async::task<void> {
        answers = co_await std::move(pending);
        done    = true;
    };
    auto task = scenario();
    task.handle().resume();
    for (int i = 0; i < 10 && !done; ++i)
        qb::io::async::run(EVRUN_NOWAIT);
    ASSERT_TRUE(done);
    ASSERT_EQ(answers.size(), 2u);
    for (auto &answer : answers) {
        EXPECT_EQ(answer.status().code(), 503);
        EXPECT_EQ(answer.failure, qb::http::client_errc::unavailable);
    }
}

TYPED_TEST(ClientCallableMoves, UnderABatchItIsAnsweredByTheEndOfTheClient) {
    at_every_event([&] { return this->fresh(); }, as<qb::http1::BatchResponseCallback>(),
                   [&](auto &client, auto const &given) {
                       std::vector<qb::http::Request> requests;
                       requests.push_back(this->request());
                       requests.push_back(this->request());
                       EXPECT_TRUE(client.push_requests(std::move(requests), given()));
                   },
                   [](int const heard) { EXPECT_EQ(heard, 1); });
}

TYPED_TEST(ClientCallableMoves, UnderAConnectNothingOfTheClientIsRead) {
    for (const bool under_way : {false, true}) {
        SCOPED_TRACE(under_way ? "connecting" : "not connected");
        at_every_event([&] { return under_way ? this->connecting() : this->fresh(); }, as<qb::http1::ConnectionCallback>(),
                       [](auto &client, auto const &given) { static_cast<void>(client.connect(given())); },
                       [](int const heard) { EXPECT_LE(heard, 1); });
    }
}

TEST(Http2CallableMoves, UnderTheSettingOfARetryHookNothingOfTheClientIsRead) {
    qb::io::async::init();
    const auto policy = [](auto const &closure) {
        return qb::http::RetryPolicy{.on_retry = std::function<void(int, qb::duration)>(closure)};
    };
    for (const bool replaces : {false, true}) {
        SCOPED_TRACE(replaces ? "replacing one" : "the first");
        at_every_event(
            [&] {
                auto client = std::shared_ptr<qb::http2::Client>(new qb::http2::Client(std::string(Http2::origin)));
                if (replaces)
                    client->enable_auto_reconnect(policy([](int, qb::duration) {}));
                return client;
            },
            policy, [](auto &client, auto const &given) { client.enable_auto_reconnect(given()); }, never_heard);
    }
}

TEST_F(RouterDoors, UnderTheSettingUpOfARouterNothingOfItIsRead) {
    const auto make = [] {
        return std::make_unique<Router>();
    };
    every_door(make);
    at_every_event(
        make, as<qb::http::RouteHandlerFn<Session>>(),
        [](Router &router, auto const &given) { router.add_route("/a", qb::http::method::GET, given()); }, never_heard);
    for (const bool replaces : {false, true}) {
        SCOPED_TRACE(replaces ? "replacing one" : "the first");
        at_every_event(
            [&] {
                auto router = make();
                if (replaces)
                    router->set_not_found_handler([](CtxPtr) {});
                return router;
            },
            as<qb::http::RouteHandlerFn<Session>>(), [](Router &router, auto const &given) { router.set_not_found_handler(given()); },
            never_heard);
    }
    at_every_event(make, as<Ctx::LifecycleHook>(), [](Router &router, auto const &given) { router.add_lifecycle_hook(given()); }, never_heard);
}

// Cleared inside the move of a hook, the router holds the hooks added since, and is whole.
TEST_F(RouterDoors, UnderTheMoveOfAHookThatClearsTheRouter) {
    for (int at = 1; at < 20; ++at) {
        Events events; // it outlives the closure the router keeps
        Router router;
        router.add_lifecycle_hook([](Ctx &, HookPoint) {});
        bool acted = false;
        {
            const auto closure = [held = Held(&events)](Ctx &, HookPoint) {
            };
            events.seen = 0;
            events.at   = at;
            events.act  = [&router, &acted] {
                acted = true;
                router.clear();
            };
            router.add_lifecycle_hook(closure);
            events.at = 0;
        }
        router.add_lifecycle_hook([](Ctx &, HookPoint) {});
        EXPECT_NE(router.route(std::make_shared<Session>(), qb::http::Request{qb::http::method::GET, qb::io::uri("/a")}), nullptr);
        if (!acted)
            return;
    }
    ADD_FAILURE() << "no end to the events of one call";
}

// Cleared, or used, inside the move of a handler: the route is of the groups the router had as the call began, and a
// router that routed a request meanwhile, compiled for it, knows the route.
TEST_F(RouterDoors, UnderTheMoveOfAHandlerThatClearsTheRouterOrRoutes) {
    const auto routed = [](Router &router) {
        const auto ctx = router.route(std::make_shared<Session>(), qb::http::Request{qb::http::method::GET, qb::io::uri("/a")});
        return ctx->response().status() == qb::http::status::OK;
    };
    Events     made;
    const auto any = [held = Held(&made)](CtxPtr) {
    };
    qb::http::RouteHandlerFn<Session> moved = any;
    made.seen                               = 0;
    const int before = before_the_door(made, std::move(moved)); // the events of making the argument, which come before the call
    for (const bool clears : {true, false}) {
        SCOPED_TRACE(clears ? "clears" : "routes");
        for (int at = 1;; ++at) {
            ASSERT_LT(at, 50) << "no end to the events of one call";
            SCOPED_TRACE("event " + std::to_string(at));
            Events events; // it outlives the closure the router keeps
            Router router;
            bool   acted = false;
            {
                const auto closure = [held = Held(&events)](CtxPtr ctx) {
                    ctx->complete();
                };
                qb::http::RouteHandlerFn<Session> given = closure;
                events.seen                             = 0;
                events.at                               = at;
                events.act                              = [&] {
                    acted = true;
                    if (clears)
                        router.clear();
                    else
                        static_cast<void>(routed(router));
                };
                router.add_route("/a", qb::http::method::GET, std::move(given));
                events.at = 0;
            }
            EXPECT_EQ(routed(router), !clears || !acted || at <= before);
            if (!acted)
                break;
        }
    }
}

TEST_F(RouterDoors, UnderTheSettingUpOfAGroupOrAControllerNothingOfItIsRead) {
    every_door([] { return std::shared_ptr<Group>(new Group("/g")); });
    every_door([] { return std::shared_ptr<Controller>(new Controller); });
    at_every_event([] { return std::shared_ptr<Group>(new Group("/g")); }, as<qb::http::RouteHandlerFn<Session>>(),
                   [](Group &group, auto const &given) { group.add_route("/a", qb::http::method::GET, given()); }, never_heard);
    at_every_event([] { return std::shared_ptr<Controller>(new Controller); }, as<qb::http::RouteHandlerFn<Session>>(),
                   [](Controller &at, auto const &given) { at.add_controller_route("/a", qb::http::method::GET, given()); }, never_heard);
}

// The hook is the context's before it ends: it hears that end.
TEST_F(RouterDoors, UnderTheRegistrationOfAHookNothingOfTheContextIsRead) {
    at_every_event([] { return fresh_context(std::make_shared<Session>()); }, as<Ctx::LifecycleHook>(),
                   [](Ctx &ctx, auto const &given) { ctx.add_lifecycle_hook(given()); }, [](int const heard) { EXPECT_GE(heard, 1); });
}

TEST_F(RouterDoors, UnderTheWaitForADrainNothingOfTheStreamIsRead) {
    for (const std::size_t waiting : {0, 1024}) {
        SCOPED_TRACE(std::to_string(waiting) + " bytes wait");
        at_every_event([&] { return Streaming(waiting); }, as<std::function<void()>>(),
                       [](auto &stream, auto const &given) { EXPECT_TRUE(stream.on_drain(given())); },
                       [](int const heard) { EXPECT_LE(heard, 1); });
    }
}

// A drain is reported last: the callback, or its end, may destroy the server that keeps it.
TEST(DrainCallableMoves, UnderTheReportNothingOfTheDrainIsRead) {
    using Drain     = qb::http::detail::drain_state;
    using Callback  = std::function<void(qb::http::drain_outcome)>;
    int events_seen = 0;
    qb::io::async::init();
    for (int at = 1;; ++at) {
        ASSERT_LT(at, 50) << "no end to the events of one report";
        SCOPED_TRACE("event " + std::to_string(at));
        Events events; // it outlives the closure the drain keeps
        auto   drain = std::make_unique<Drain>();
        bool   acted = false;
        {
            const auto closure = [held = Held(&events)](qb::http::drain_outcome) {
                ++held.events->heard;
            };
            ASSERT_TRUE(drain->begin(Drain::prepare(Callback(closure), [] {}), qb::duration::zero()));
            EXPECT_FALSE(drain->begin(Drain::prepare(Callback(closure), [] {}), qb::duration::zero()));
            events.act = [&] {
                acted = true;
                drain.reset();
            };
            events.seen = 0;
            events.at   = at;
            drain->report(qb::http::drain_outcome::drained, "test");
            events.at = 0;
        }
        EXPECT_EQ(events.heard, 1);
        if (!acted)
            break;
        ++events_seen;
    }
    EXPECT_GT(events_seen, 0) << "the closure ends with the report";
}

TEST(WebSocketCallableMoves, UnderTheSettingOfACallbackNothingOfTheClientIsRead) {
    using Client = qb::http::ws::Client<>;
    qb::io::async::init();
    door(&Client::on_sending_http_request);
    door(&Client::on_connected);
    door(&Client::on_error);
    door(&Client::on_closed);
    door(&Client::on_ping);
    door(&Client::on_pong);
    door(&Client::on_message);
    door(&Client::on_disconnected);
}
