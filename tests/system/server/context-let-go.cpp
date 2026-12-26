/**
 * @file qbm/http/tests/system/server/context-let-go.cpp
 * @brief A hook lets go of every owner of its context, on the module's own servers (Huly QB-1284).
 *
 * A route keeps its context and returns: the context has two owners, the program's `shared_ptr` and the server's session.
 * Later the program completes it -- or begins its stream -- through a reference that owns nothing, and a hook under that
 * call lets both go: the program's by its pointer, the session's by what each protocol offers a program for that. Every
 * hook behind the one that let go is heard, and the context ends before the call returns. A hook that drops the program's
 * owner alone, or that disconnects its session, changes nothing.
 *
 * The three servers run on the test's own loop, with the module's own clients. AddressSanitizer is the judge of what is read.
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
#include <utility>
#include <vector>

#include "../../shared/context_server.h"

namespace context_let_go_test {

using namespace qb::http::test::context_server;
using qb::http::HookPoint;

template <typename Protocol>
class ContextLetGo : public ::testing::Test {
protected:
    using Session = typename Protocol::Session;
    using Ctx     = qb::http::Context<Session>;

    enum class deed { drops_its_own, disconnects, lets_both_go, ends_the_server };

    std::vector<std::string>                           trace;
    std::unique_ptr<typename Protocol::Server>         server;
    std::shared_ptr<typename Protocol::Client>         client;
    std::shared_ptr<Ctx>                               kept;
    std::shared_ptr<qb::http::ResponseStream<Session>> stream;
    int                                                answers = 0;

    void
    SetUp() override {
        qb::io::async::init();
        ASSERT_TRUE(qb::http::test::certs_available());
    }

    /// One request whose route kept its context, both owners in place.
    void
    request(HookPoint const when, deed const what) {
        trace.clear();
        kept.reset();
        server = std::make_unique<typename Protocol::Server>();
        server->router().get("/hold", [this, when, what](std::shared_ptr<Ctx> ctx) {
            ctx->add_lifecycle_hook([this, when, what, done = false](Ctx &self, HookPoint const point) mutable {
                if (point == HookPoint::REQUEST_COMPLETE)
                    trace.emplace_back("ends");
                if (point != when || std::exchange(done, true))
                    return;
                trace.emplace_back("lets go");
                const auto session = self.session();
                const auto id      = self.request().stream_id;
                kept.reset();
                switch (what) {
                    case deed::drops_its_own:
                        break;
                    case deed::disconnects:
                        Protocol::disconnect(*server, *session);
                        break;
                    case deed::lets_both_go:
                        Protocol::let_go(*server, *session, id);
                        break;
                    case deed::ends_the_server:
                        server.reset();
                        break;
                }
            });
            ctx->add_lifecycle_hook([this, when](Ctx &, HookPoint const point) {
                if (point == when)
                    trace.emplace_back("the one behind");
            });
            kept = std::move(ctx);
        });
        server->router().compile();
        const auto origin = Protocol::listen(*server);
        client            = std::make_shared<typename Protocol::Client>(origin);
        if constexpr (requires { client->set_verify_peer(false); })
            client->set_verify_peer(false);
        qb::http::Request asked{qb::http::method::GET, qb::io::uri(origin + "/hold")};
        ASSERT_TRUE(client->push_request(std::move(asked), [this](qb::http::Response const &) { ++answers; }));
        ASSERT_TRUE(pump([this] { return kept != nullptr; }));
        for (int turn = 0; turn < 20; ++turn)
            qb::io::async::run(EVRUN_NOWAIT); // the route has returned: the session holds its context
        ASSERT_EQ(kept.use_count(), 2);
    }
    void
    TearDown() override {
        client.reset();
        server.reset();
        for (int turn = 0; turn < 20; ++turn)
            qb::io::async::run(EVRUN_NOWAIT);
    }
    [[nodiscard]] long
    ends() const {
        return std::count(trace.begin(), trace.end(), "ends");
    }
};

TYPED_TEST_SUITE(ContextLetGo, Protocols, Names);

} // namespace context_let_go_test

using namespace context_let_go_test;

// The reason of a request the library cancels is its event's, in the same words for the three protocols.
TYPED_TEST(ContextLetGo, TheReasonNamesTheEvent) {
    for (const bool extracted : {false, true}) {
        SCOPED_TRACE(extracted ? "extracted" : "disconnected");
        ASSERT_NO_FATAL_FAILURE(this->request(HookPoint::PRE_ROUTING, TestFixture::deed::drops_its_own));
        const auto session = this->kept->session();
        ASSERT_NE(session, nullptr);
        if (!extracted)
            TypeParam::disconnect(*this->server, *session);
        else if constexpr (requires { this->server->extractSession(session->id()); })
            static_cast<void>(this->server->extractSession(session->id()));
        else
            return; // a QUIC connection is not handed over
        ASSERT_TRUE(pump([this] { return this->kept->is_cancelled(); }));
        EXPECT_EQ(this->kept->cancellation_reason(), extracted ? "Session extracted" : "Session disconnected");
    }
}

// A connection its own side ends takes its request with it: at the inactivity timeout, and at a drain's deadline.
TYPED_TEST(ContextLetGo, ATimeoutAndADrainsDeadlineCancelIt) {
    for (const bool drained : {false, true}) {
        SCOPED_TRACE(drained ? "a drain's deadline" : "the inactivity timeout");
        ASSERT_NO_FATAL_FAILURE(this->request(HookPoint::PRE_ROUTING, TestFixture::deed::drops_its_own));
        if (drained)
            this->server->drain(50ms);
        else if constexpr (requires { this->kept->session()->setTimeout(50ms); })
            this->kept->session()->setTimeout(50ms);
        else
            continue; // QUIC keeps its own idle timer
        ASSERT_TRUE(pump([this] { return this->kept->is_cancelled(); }));
        EXPECT_EQ(this->kept->cancellation_reason(), "Session disconnected");
    }
}

TYPED_TEST(ContextLetGo, ByAHookOfItsCompletionThatLetsBothOwnersGo) {
    using deed = typename TestFixture::deed;
    for (const auto when : {HookPoint::POST_HANDLER_EXECUTION, HookPoint::PRE_RESPONSE_SEND}) {
        for (const auto what : {deed::lets_both_go, deed::ends_the_server}) {
            SCOPED_TRACE((when == HookPoint::PRE_RESPONSE_SEND ? "at the send" : "after the handler")
                         + std::string(what == deed::ends_the_server ? ", the server" : ", its session"));
            ASSERT_NO_FATAL_FAILURE(this->request(when, what));
            this->kept.get()->complete();                                                            // through a reference that owns nothing
            EXPECT_EQ(this->trace, (std::vector<std::string>{"lets go", "the one behind", "ends"})); // before it returned
            static_cast<void>(pump([] { return false; }, 50ms));
            EXPECT_EQ(this->ends(), 1);
            this->TearDown();
        }
    }
}

TYPED_TEST(ContextLetGo, ByAHookOfItsBeginStreamThatLetsBothOwnersGo) {
    using deed = typename TestFixture::deed;
    for (const auto what : {deed::lets_both_go, deed::ends_the_server}) {
        SCOPED_TRACE(what == deed::ends_the_server ? "the server" : "its session");
        ASSERT_NO_FATAL_FAILURE(this->request(HookPoint::PRE_RESPONSE_SEND, what));
        this->stream = this->kept.get()->begin_stream();
        ASSERT_GE(this->trace.size(), 2u);
        EXPECT_EQ(this->trace[0], "lets go");
        EXPECT_EQ(this->trace[1], "the one behind");
        if (this->stream) {
            static_cast<void>(this->stream->write("a piece"));
            this->stream->end();
            this->stream.reset();
        }
        static_cast<void>(pump([] { return false; }, 50ms));
        EXPECT_EQ(this->ends(), 1);
        this->TearDown();
    }
}

// The end of a stream takes the context from its session: the cancellation that ends it holds it to its own end. The
// program lets its stream go with the request: a stream it kept would keep the context's memory, and hide a late read.
TYPED_TEST(ContextLetGo, ByItsOwnCancellationThatEndsItsStream) {
    using deed    = typename TestFixture::deed;
    using verdict = typename qb::http::ResponseStream<typename TypeParam::Session>::write_result;
    for (const bool completed : {false, true}) {
        SCOPED_TRACE(completed ? "complete(CANCELLED)" : "cancel()");
        ASSERT_NO_FATAL_FAILURE(this->request(HookPoint::REQUEST_COMPLETE, deed::drops_its_own));
        this->stream = this->kept->begin_stream();
        ASSERT_NE(this->stream, nullptr);
        ASSERT_EQ(this->stream->write("a piece"), verdict::taken);
        this->kept->add_lifecycle_hook([this](auto &, HookPoint const point) {
            if (point == HookPoint::REQUEST_COMPLETE)
                this->stream.reset();
        });
        auto *const held_by_its_session = this->kept.get();
        this->kept.reset();
        if (completed) // through a reference that owns nothing
            held_by_its_session->complete(qb::http::AsyncTaskResult::CANCELLED);
        else
            held_by_its_session->cancel();
        EXPECT_TRUE(pump([this] { return this->ends() == 1; }));
        EXPECT_EQ(this->stream, nullptr);
        this->TearDown();
        EXPECT_EQ(this->ends(), 1);
    }
}

// One owner of two, and a session that disconnects: on HTTP/3 its connection's end takes the context there and then.
TYPED_TEST(ContextLetGo, ByAHookThatLetsOneGoOrDisconnects) {
    using deed = typename TestFixture::deed;
    for (const auto when : {HookPoint::POST_HANDLER_EXECUTION, HookPoint::PRE_RESPONSE_SEND}) {
        for (const auto what : {deed::drops_its_own, deed::disconnects}) {
            SCOPED_TRACE((when == HookPoint::PRE_RESPONSE_SEND ? "at the send" : "after the handler")
                         + std::string(what == deed::disconnects ? ", disconnects" : ", its own"));
            ASSERT_NO_FATAL_FAILURE(this->request(when, what));
            this->answers = 0;
            this->kept.get()->complete();
            ASSERT_GE(this->trace.size(), 2u);
            EXPECT_EQ(this->trace[1], "the one behind");
            EXPECT_TRUE(pump([this] { return this->ends() == 1 && this->answers == 1; }));
            this->TearDown();
            EXPECT_EQ(this->ends(), 1);
        }
    }
}

// A session the program holds past its server: the stream it had begun writes on nothing, and ends with the session.
TYPED_TEST(ContextLetGo, BesideASessionThatOutlivesItsServer) {
    using deed = typename TestFixture::deed;
    ASSERT_NO_FATAL_FAILURE(this->request(HookPoint::REQUEST_COMPLETE, deed::drops_its_own));
    this->stream = this->kept->begin_stream();
    ASSERT_NE(this->stream, nullptr);
    auto session = this->kept->session();
    this->server.reset();
    static_cast<void>(this->stream->write("a piece"));
    session.reset();
    static_cast<void>(pump([] { return false; }, 20ms));
    this->stream->end();
    this->stream.reset();
    this->kept.reset();
    EXPECT_EQ(this->ends(), 1);
}
