/**
 * @file qbm/http/tests/unit/routing/context-cancel-alloc-failure.cpp
 * @brief A cancellation ends its request when the memory it asks for is refused, and asks for none when it is given no reason.
 *
 * `Context::cancel()` is noexcept, and it copied its reason: an allocation refused there ended the process, in the one
 * call whose work is to end a request cleanly (Huly QB-1284). Its default reason was a literal past the small buffer of
 * every standard library, so each `cancel()` allocated one, in the caller.
 *
 * This binary replaces the global allocation functions -- every form, qb's qb_test_global_allocation.h -- with ones that
 * refuse the N-th allocation from now, or every one, and cancels a request whose route is at work: before it has begun an
 * answer, on a body it is gathering, and on a head that has left. The request ends the same way each time.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <chrono>
#include <cstddef>
#include <functional>
#include <gtest/gtest.h>
#include <memory>
#include <new>
#include <string>
#include <string_view>
#include <utility>

#include "qb_test_global_allocation.h" // qb's tests/shared: the twenty global allocation forms, replaced
#include <qbm/http/http.h>

namespace context_cancel_alloc_failure_test {

constexpr std::size_t kEvery = static_cast<std::size_t>(-1);

std::size_t g_refuse_in = 0;     ///< 0: none. n: the n-th allocation from now. kEvery: every one.
std::size_t g_asked     = 0;     ///< the allocations asked for since arm()
bool        g_refused   = false; ///< one was refused

void
arm(std::size_t const nth) noexcept {
    g_asked     = 0;
    g_refused   = false;
    g_refuse_in = nth;
}

/// Refuses no more, and tells whether an allocation was refused.
bool
disarm() noexcept {
    g_refuse_in = 0;
    return g_refused;
}

bool
admits() noexcept {
    ++g_asked;
    if (g_refuse_in == 0 || (g_refuse_in != kEvery && --g_refuse_in != 0))
        return true;
    g_refused = true;
    return false;
}

/// What the router asks of a session whose responses leave whole: a begun stream gathers its pieces in the body.
struct WholeSession {
    int         answers = 0;
    int         status  = 0;
    std::size_t body    = 0;
    std::size_t fields  = 0;
    int         aborted = 0;

    WholeSession &
    operator<<(qb::http::Response const &response) noexcept {
        ++answers;
        status = response.status().code();
        body   = response.body().size();
        fields = response.headers().size();
        return *this;
    }
};

/// And of one a head leaves at `begin_stream()`.
struct StreamingSession : WholeSession {
    using Ctx    = qb::http::Context<StreamingSession>;
    using Stream = qb::http::ResponseStream<StreamingSession>;

    using WholeSession::operator<<;

    bool
    stream_can_answer(Ctx const &) const noexcept {
        return true;
    }
    bool
    stream_request_is_head(Ctx const &) const noexcept {
        return false;
    }
    bool
    stream_delimits_messages() const noexcept {
        return false;
    }
    bool
    stream_head(Ctx &, std::shared_ptr<Stream> const &) noexcept {
        return true;
    }
    void
    stream_write(Stream const &, std::string_view) noexcept {}
    void
    stream_write(Stream const &, qb::http::Chunk const &) noexcept {}
    std::size_t
    stream_pending(Stream const &) const noexcept {
        return 0;
    }
    std::size_t
    stream_high_watermark() const noexcept {
        return 0;
    }
    std::size_t
    stream_write_cap() const noexcept {
        return static_cast<std::size_t>(-1);
    }
    void
    stream_end(Stream const &, bool) noexcept {}
    void
    stream_abort(Stream const &) noexcept {
        ++aborted;
    }
};
static_assert(!qb::http::streaming_session<WholeSession> && qb::http::streaming_session<StreamingSession>);

/// A route that is at work until it is told to stop: what cancel() finds in flight.
template <typename Session>
struct PendingRoute : qb::http::ICustomRoute<Session> {
    int                                                told = 0;
    std::shared_ptr<qb::http::ResponseStream<Session>> stream;
    bool                                               streams = false;

    void
    process(std::shared_ptr<qb::http::Context<Session>> ctx) override {
        if (!streams)
            return;
        ctx->response().status() = qb::http::status::OK;
        ctx->response().set_header("Content-Type", "text/plain");
        stream = ctx->begin_stream();
        static_cast<void>(stream->write("a piece"));
    }
    [[nodiscard]] std::string
    name() const override {
        return "pending";
    }
    void
    cancel() override {
        ++told;
    }
};

/// One request whose route is at work, cancelled by @p cancel with the @p nth allocation refused; returns whether one was.
template <typename Session>
bool
cancelled(bool const streams, std::size_t const nth, std::function<void(qb::http::Context<Session> &)> const &cancel,
          std::string_view const reason, std::size_t *const asked = nullptr) {
    qb::http::Router<Session> router;
    auto const                route = std::make_shared<PendingRoute<Session>>();
    route->streams                  = streams;
    router.get("/pending", route);
    router.compile();
    auto const        session = std::make_shared<Session>();
    qb::http::Request request;
    request.method()      = qb::http::method::GET;
    request.uri()         = qb::io::uri("/pending");
    request.major_version = 1;
    request.minor_version = 1;
    auto const ctx        = router.route(session, std::move(request));
    EXPECT_FALSE(ctx->is_completed());
    if (nth != 0) // and a hook of the program's, which takes memory too: refused there, it throws out of the hook alone
        ctx->add_lifecycle_hook([](auto &, qb::http::HookPoint) { EXPECT_EQ(std::string(64, 'h').size(), 64u); });
    EXPECT_EQ(streams, route->stream != nullptr);

    bool threw = false;
    arm(nth);
    try {
        cancel(*ctx);
    } catch (std::bad_alloc const &) {
        threw = true;
    }
    if (asked)
        *asked = g_asked;
    bool const refused = disarm();

    EXPECT_FALSE(threw) << "a string of the reason built in the caller";
    EXPECT_TRUE(ctx->is_cancelled());
    EXPECT_TRUE(ctx->is_completed());
    EXPECT_EQ(ctx->last_task_result(), qb::http::AsyncTaskResult::CANCELLED);
    EXPECT_EQ(route->told, 1) << "the route at work is told, once";
    if (route->stream) {
        EXPECT_TRUE(route->stream->cancelled()) << "its producer too";
    }
    EXPECT_EQ(session->answers, 1);
    if (ctx->is_streaming()) { // the peer has the head: its status stands, and the exchange is aborted
        EXPECT_EQ(ctx->response().status(), qb::http::status::OK);
        EXPECT_EQ(session->aborted, 1);
    } else {
        EXPECT_EQ(session->status, 503);
        EXPECT_EQ(session->body, 0u);
        EXPECT_EQ(session->fields, 0u);
    }
    auto const told = ctx->cancellation_reason();
    EXPECT_TRUE(told.has_value());
    if (told && !(refused && told->empty())) {
        EXPECT_EQ(*told, reason);
    }
    return refused;
}

constexpr char kLong[] = "a reason longer than what a string of any library holds in itself";
constexpr char kNone[] = "Cancelled by application";

template <typename Session>
void
sweep(bool const streams) {
    using Ctx = qb::http::Context<Session>;
    std::string const text(kLong);
    struct Row {
        std::function<void(Ctx &)> cancel;
        std::string_view           reason;
    };
    for (Row const &row :
         {Row{[](Ctx &ctx) { ctx.cancel(); }, kNone}, Row{[](Ctx &ctx) { ctx.cancel("short"); }, "short"},
          Row{[](Ctx &ctx) { ctx.cancel(kLong); }, kLong}, Row{[&](Ctx &ctx) { ctx.cancel(text); }, kLong},
          Row{[&](Ctx &ctx) { ctx.cancel(text.c_str()); }, kLong}}) {
        SCOPED_TRACE(row.reason);
        std::size_t nth = 1;
        while (cancelled<Session>(streams, nth, row.cancel, row.reason) && nth < 100)
            ++nth;
        EXPECT_LT(nth, 100u);
        cancelled<Session>(streams, kEvery, row.cancel, row.reason);
    }
}

/// MSVC's debug STL allocates a container proxy in noexcept constructions (http1-parse-alloc-failure.cpp says more).
#if defined(_ITERATOR_DEBUG_LEVEL) && _ITERATOR_DEBUG_LEVEL > 0
constexpr bool kOwnAllocationsAlone = false;
#else
constexpr bool kOwnAllocationsAlone = qb::test::global_allocation::replaced;
#endif

} // namespace context_cancel_alloc_failure_test

bool
qb::test::global_allocation::admit(std::size_t) noexcept {
    return context_cancel_alloc_failure_test::admits();
}

namespace context_cancel_alloc_failure_test {

TEST(ContextCancelAllocFailure, AHandlerCanWriteAndEndAfterTheStallWatchWasRefused) {
    if (!kOwnAllocationsAlone)
        GTEST_SKIP();
    qb::io::async::init();
    for (bool rate : {false, true}) {
        for (auto nth : {std::size_t{1}, kEvery}) {
            qb::http::Router<StreamingSession> router;
            router.get("/watch", [=](std::shared_ptr<StreamingSession::Ctx> ctx) {
                auto stream = ctx->begin_stream();
                ASSERT_TRUE(stream);
                if (rate)
                    stream->set_idle_deadline(std::chrono::seconds(1));
                arm(nth);
                if (rate)
                    stream->set_min_rate(100);
                else
                    stream->set_idle_deadline(std::chrono::seconds(1));
                const bool refused = disarm();
                EXPECT_TRUE(refused);
                EXPECT_TRUE(stream->aborted());
                EXPECT_EQ(stream->write("late"), StreamingSession::Stream::write_result::closed);
                stream->end();
            });
            router.compile();
            auto              session = std::make_shared<StreamingSession>();
            qb::http::Request request{qb::http::method::GET, qb::io::uri("/watch")};
            request.major_version = 1;
            request.minor_version = 1;
            auto ctx              = router.route(session, std::move(request));
            EXPECT_TRUE(ctx->is_cancelled());
            EXPECT_EQ(session->aborted, 1);
        }
    }
}

TEST(ContextCancelAllocFailure, ARequestIsCancelledWhateverMemoryIsRefused) {
    if (!kOwnAllocationsAlone)
        GTEST_SKIP() << "the replaced allocation functions do not see the code's allocations alone on this toolchain";
    sweep<WholeSession>(false);     // no answer begun
    sweep<WholeSession>(true);      // a body being gathered
    sweep<StreamingSession>(false); // no answer begun, on a session that streams
    sweep<StreamingSession>(true);  // a head that has left
}

TEST(ContextCancelAllocFailure, ACancellationWithoutAReasonAllocatesNothingAndOneWithAReasonItsCopy) {
    if (!kOwnAllocationsAlone)
        GTEST_SKIP() << "the replaced allocation functions do not see the code's allocations alone on this toolchain";
    std::string const text(kLong);
    auto const        asked = [](auto session, bool const streams, auto cancel, std::string_view const reason) {
        using Session    = decltype(session);
        std::size_t made = kEvery;
        cancelled<Session>(streams, 0, cancel, reason, &made);
        return made;
    };
    for (bool const streams : {false, true}) {
        EXPECT_EQ(asked(WholeSession{}, streams, [](auto &ctx) { ctx.cancel(); }, kNone), 0u);
        EXPECT_EQ(asked(StreamingSession{}, streams, [](auto &ctx) { ctx.cancel(); }, kNone), 0u);
        EXPECT_EQ(asked(WholeSession{}, streams, [&](auto &ctx) { ctx.cancel(text); }, kLong), 1u);
        EXPECT_EQ(asked(WholeSession{}, streams, [](auto &ctx) { ctx.cancel(kLong); }, kLong), 1u) << "no string of it in the caller";
        EXPECT_EQ(asked(WholeSession{}, streams, [](auto &ctx) { ctx.cancel("short"); }, "short"), 0u);
    }
}

// A reason is given as it was in 3.3.0: a literal, a string, a C string, a braced list, what converts to a string.
TEST(ContextCancelAllocFailure, AReasonIsGivenAsAStringWouldBeBuiltOfIt) {
    struct Named {
        operator std::string() const {
            return "named";
        }
    };
    std::string const text("a string");
    char              buffer[16] = "a buffer";
    auto const        told       = [](std::string_view const reason, auto cancel) {
        cancelled<WholeSession>(false, 0, cancel, reason);
    };
    told("a literal", [](auto &ctx) { ctx.cancel("a literal"); });
    told("a string", [&](auto &ctx) { ctx.cancel(text); });
    told("a string", [&](auto &ctx) { ctx.cancel(text.c_str()); });
    told("a string that ends", [&](auto &ctx) { ctx.cancel(text + " that ends"); });
    told("a buffer", [&](auto &ctx) { ctx.cancel(buffer); });
    told("named", [](auto &ctx) { ctx.cancel(Named{}); });
    told("lit", [](auto &ctx) { ctx.cancel({"literal", 3}); });
    told("", [](auto &ctx) { ctx.cancel({}); });
    told("", [](auto &ctx) { ctx.cancel(""); });
    told(std::string_view("a\0b", 3), [](auto &ctx) { ctx.cancel(std::string("a\0b", 3)); });
}

TEST(ContextCancelAllocFailure, ARequestNoCancelEndedHasNoReason) {
    qb::http::Router<WholeSession> router;
    router.get("/pending", std::make_shared<PendingRoute<WholeSession>>());
    router.compile();
    qb::http::Request request;
    request.method() = qb::http::method::GET;
    request.uri()    = qb::io::uri("/pending");
    auto const ctx   = router.route(std::make_shared<WholeSession>(), std::move(request));
    EXPECT_FALSE(ctx->cancellation_reason().has_value());
    ctx->complete(qb::http::AsyncTaskResult::CANCELLED);
    EXPECT_TRUE(ctx->is_cancelled());
    EXPECT_FALSE(ctx->cancellation_reason().has_value());
    ctx->cancel();
    ctx->cancel("late");
    EXPECT_FALSE(ctx->cancellation_reason().has_value()) << "a request that ended is not cancelled again";
}

// The reason, and a captured value, are read as copies: refused, the first is empty and the second is thrown, as the
// signatures say. A slot is found without the memory its key asks for. Each of them ended the process.
TEST(ContextCancelAllocFailure, ACopyTheProgramReadsMayBeRefused) {
    if (!kOwnAllocationsAlone)
        GTEST_SKIP() << "the replaced allocation functions do not see the code's allocations alone on this toolchain";
    qb::http::Router<WholeSession>                   router;
    std::shared_ptr<qb::http::Context<WholeSession>> held;
    router.get("/:name", [&](std::shared_ptr<qb::http::Context<WholeSession>> ctx) { held = std::move(ctx); });
    router.compile();
    constexpr qb::http::Slot<int> slot{"a.slot.whose.name.is.longer.than.a.string.holds.in.itself"};
    constexpr qb::http::Slot<int> other{"another.slot.whose.name.is.longer.than.a.string.holds.in.itself"};
    for (bool const given : {false, true}) {
        qb::http::Request request;
        request.method() = qb::http::method::GET;
        request.uri()    = qb::io::uri(std::string("/") + std::string(64, 'n'));
        static_cast<void>(router.route(std::make_shared<WholeSession>(), std::move(request)));
        ASSERT_NE(held, nullptr);

        arm(1);
        EXPECT_THROW(static_cast<void>(held->path_param<std::string>("name")), std::bad_alloc);
        EXPECT_TRUE(disarm());
        EXPECT_EQ(held->path_param<std::string>("name"), std::string(64, 'n'));

        held->set("a key", 1);
        held->set(slot, 7);
        arm(kEvery);
        int const *const found = held->get_if(slot);
        int const *const same  = std::as_const(*held).get_if(slot);
        bool const       has = held->contains(slot), has_other = held->contains(other), removed_other = held->remove(other);
        bool const       removed = held->remove(slot), again = held->contains(slot);
        EXPECT_TRUE(disarm());
        ASSERT_NE(found, nullptr);
        EXPECT_EQ(same, found);
        EXPECT_TRUE(has && removed);
        EXPECT_FALSE(has_other || removed_other || again);
        EXPECT_TRUE(held->has("a key"));

        given ? held->cancel(kLong) : held->cancel();
        arm(1);
        auto const refused = held->cancellation_reason();
        EXPECT_TRUE(disarm());
        ASSERT_TRUE(refused.has_value());
        EXPECT_EQ(*refused, "");
        EXPECT_EQ(held->cancellation_reason(), std::string(given ? kLong : kNone));
        held.reset();
    }
}

} // namespace context_cancel_alloc_failure_test
