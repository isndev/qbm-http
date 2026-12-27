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
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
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

// A producer that waits on a session its program holds past its server is told, as one is whose session dies with the
// server: it waited for the end of that session, and its writes were taken meanwhile (Huly QB-1433).
TYPED_TEST(ContextLetGo, BesideASessionThatOutlivesItsServerWhoseProducerWaits) {
    using deed    = typename TestFixture::deed;
    using verdict = typename qb::http::ResponseStream<typename TypeParam::Session>::write_result;
    ASSERT_NO_FATAL_FAILURE(this->request(HookPoint::REQUEST_COMPLETE, deed::drops_its_own));
    this->stream = this->kept->begin_stream();
    ASSERT_NE(this->stream, nullptr);
    this->stream->set_watermarks(std::size_t{64} * 1024, std::size_t{32} * 1024);
    const std::string piece(std::size_t{64} * 1024, 'p');
    while (!this->stream->needs_drain())
        ASSERT_EQ(this->stream->write(piece), verdict::taken);
    int told = 0;
    ASSERT_TRUE(this->stream->on_drain([&told] { ++told; }));
    const auto session = this->kept->session();
    this->server.reset();
    EXPECT_TRUE(pump([&told] { return told != 0; })) << "the producer still waits on a server that is gone";
    EXPECT_EQ(told, 1);
    EXPECT_TRUE(this->stream->cancelled());
    EXPECT_EQ(this->stream->write("a piece"), verdict::closed);
    EXPECT_FALSE(this->kept->is_cancelled()) << "no hook of the program's runs from the end of its server";
    this->stream.reset();
    this->kept.reset();
    static_cast<void>(pump([] { return false; }, 20ms));
    EXPECT_EQ(told, 1);
}

// A session the program keeps past its connection holds no request: the context is let go of as the connection ends, by
// either side, and its last hook runs there, not when the program is done with the session (Huly QB-1432).
TYPED_TEST(ContextLetGo, ByAConnectionThatEndsUnderASessionItsProgramKeeps) {
    using deed = typename TestFixture::deed;
    for (const bool by_its_client : {false, true}) {
        SCOPED_TRACE(by_its_client ? "the client leaves" : "the server disconnects");
        ASSERT_NO_FATAL_FAILURE(this->request(HookPoint::REQUEST_COMPLETE, deed::drops_its_own));
        const auto                                     session = this->kept->session();
        const std::weak_ptr<typename TestFixture::Ctx> asked   = this->kept;
        this->kept.reset();
        if (by_its_client)
            this->client.reset();
        else
            TypeParam::disconnect(*this->server, *session);
        EXPECT_TRUE(pump([this] { return this->ends() == 1; }));
        EXPECT_TRUE(asked.expired());
        this->TearDown();
        EXPECT_EQ(this->ends(), 1);
    }
}

// A handler that hands the connection of its own request over, before it returns: the session has not kept the context yet,
// and nothing of the connection's end reaches the request later. It is cancelled as the handler returns, for the reason any
// extraction gives, and its context let go of there -- the program still holding the session (Huly QB-1402). One the handler
// answered or suppressed is not cancelled, and none of its answer leaves: the connection is its next owner's.
namespace context_let_go_test {

template <typename Protocol>
class HandedOverByItsHandler : public ::testing::Test {
protected:
    using Session = typename Protocol::Session;
    using Ctx     = qb::http::Context<Session>;

    enum class then { nothing, suppressed, answers, streams };

    std::shared_ptr<Session>                           session; // outlives the server
    std::unique_ptr<typename Protocol::Server>         server;
    std::optional<typename Session::transport_io_type> taken;
    std::weak_ptr<Ctx>                                 asked;
    int                                                ended = 0;
    std::optional<std::string>                         reason;
    std::optional<std::pair<int, std::string>>         answer;
    std::size_t                                        output_at_handover = 0;

    void
    SetUp() override {
        qb::io::async::init();
        ASSERT_TRUE(qb::http::test::certs_available());
    }
    void
    watch(std::shared_ptr<Ctx> const &ctx) {
        ctx->add_lifecycle_hook([this](Ctx &self, HookPoint const point) {
            if (point != HookPoint::REQUEST_COMPLETE)
                return;
            ++ended;
            if (self.is_cancelled())
                reason = self.cancellation_reason();
        });
        asked   = ctx;
        session = ctx->session();
    }
    void
    handle(std::shared_ptr<Ctx> const &ctx, then const what) {
        watch(ctx);
        if (what == then::suppressed)
            ctx->suppress_response();
        auto transfer = server->extractSession(session->id());
        ASSERT_TRUE(transfer.second);
        taken              = std::move(transfer.first);
        output_at_handover = session->out().size();
        EXPECT_FALSE(ctx->is_cancelled()) << "its handler is still running";
        if (what == then::answers)
            ctx->text("the handler's");
        if (what == then::streams) {
            const auto stream = ctx->begin_stream();
            ASSERT_NE(stream, nullptr);
            static_cast<void>(stream->write("the handler's"));
            stream->end();
        }
    }
    void
    run(then const what) {
        server = std::make_unique<typename Protocol::Server>();
        server->router().get("/over", [this, what](std::shared_ptr<Ctx> ctx) { handle(ctx, what); });
        server->router().compile();
        const auto origin = Protocol::listen(*server);
        auto       client = std::make_shared<typename Protocol::Client>(origin);
        client->set_verify_peer(false);
        ASSERT_TRUE(client->push_request(
            qb::http::Request{qb::http::method::GET, qb::io::uri(origin + "/over")},
            [this](qb::http::Response const &got) { answer.emplace(got.status().code(), got.body().template as<std::string>()); }));
        ASSERT_TRUE(pump([this] { return taken.has_value(); }));
        EXPECT_EQ(ended, 1) << "the session its program still holds keeps the context";
        EXPECT_TRUE(asked.expired());
        if (what == then::nothing)
            EXPECT_EQ(reason, "Session extracted");
        else
            EXPECT_EQ(reason, std::nullopt);
        EXPECT_FALSE(pump([this] { return answer.has_value(); }, 50ms)) << "the session answered on a connection it gave away";
        if constexpr (!std::is_same_v<Protocol, Http2>) { // the next owner's bytes are the only ones the client reads
            constexpr std::string_view bytes = "HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\nthe next owner's";
            ASSERT_EQ(taken->write(bytes.data(), bytes.size()), static_cast<int>(bytes.size()));
            ASSERT_TRUE(pump([this] { return answer.has_value(); }));
            EXPECT_EQ(*answer, (std::pair<int, std::string>{200, "the next owner's"}));
        }
        EXPECT_EQ(session->out().size(), output_at_handover) << "written on a session that has no connection left"; // Huly QB-1434
        taken->close();
        session.reset();
        EXPECT_EQ(ended, 1);
        client.reset();
        server.reset();
        static_cast<void>(pump([] { return false; }, 20ms));
    }
};

using HandedOver = ::testing::Types<Http1, Http2, Http1OnHttp2>; // a QUIC connection is not handed over
TYPED_TEST_SUITE(HandedOverByItsHandler, HandedOver, Names);

// The connection ended under the handler: by a loop the handler turns itself, as run_sync() does, where the request was not
// routed from the session's own read -- which would hold the end back until it returns -- but from the completion of the one
// before it, that the program had kept. The request is cancelled as the handler returns, for that reason and not for an
// extraction's.
using LostUnderItsHandler = HandedOverByItsHandler<Http1>;
TEST_F(LostUnderItsHandler, TheRequestIsCancelledAsDisconnected) {
    std::shared_ptr<Ctx> before;
    bool                 gone = false;
    server                    = std::make_unique<Http1::Server>();
    server->router().get("/before", [&before](std::shared_ptr<Ctx> ctx) { before = std::move(ctx); });
    server->router().get("/over", [this, &gone](std::shared_ptr<Ctx> ctx) {
        watch(ctx);
        session->disconnect();
        gone = pump([this] { return server->session(session->id()) == nullptr; });
        EXPECT_FALSE(ctx->is_cancelled()) << "its handler is still running";
    });
    server->router().compile();
    const auto                 origin = Http1::listen(*server);
    qb::io::tcp::socket        raw;
    constexpr std::string_view both = "GET /before HTTP/1.1\r\nHost: h\r\n\r\nGET /over HTTP/1.1\r\nHost: h\r\n\r\n";
    ASSERT_EQ(raw.connect(qb::io::uri(origin)), 0);
    ASSERT_EQ(raw.write(both.data(), both.size()), static_cast<int>(both.size()));
    // Both read before the first is answered: the second is routed from its completion, not from a read of its own.
    ASSERT_TRUE(pump([&before] { return before != nullptr && before->session()->messages_processed() == 2; }));
    before->text("the one before");
    ASSERT_TRUE(pump([this] { return ended != 0; }));
    EXPECT_TRUE(gone) << "the case proves nothing: the connection outlived the handler";
    EXPECT_EQ(ended, 1);
    EXPECT_EQ(reason, "Session disconnected");
    EXPECT_TRUE(asked.expired()) << "the session its program still holds keeps the context";
    before.reset();
    session.reset();
    server.reset();
    static_cast<void>(pump([] { return false; }, 20ms));
}

/// Two requests that one read brings, the first of which hands its connection over: the second is in the input the session
/// has read already, and stays there. Nothing says how the system cuts a stream into reads: an attempt whose first read
/// brought the first request alone shows nothing, and another is made.
template <typename Protocol>
class HandedOverWithOneBehind : public HandedOverByItsHandler<Protocol> {
protected:
    using typename HandedOverByItsHandler<Protocol>::Ctx;

    /// Whether the second request was behind the first, in one input. `second`: for HTTP/1.1, its octets.
    bool
    attempt(std::string const &second) {
        int behind   = 0;
        this->server = std::make_unique<typename Protocol::Server>();
        this->server->router().get("/over", [this](std::shared_ptr<Ctx> ctx) { this->handle(ctx, HandedOverWithOneBehind::then::suppressed); });
        const auto serve = [&behind](std::shared_ptr<Ctx> ctx) {
            ++behind;
            ctx->text("served");
        };
        this->server->router().get("/behind", serve);
        this->server->router().post("/behind", serve);
        this->server->router().compile();
        const auto                                 origin = Protocol::listen(*this->server);
        qb::io::tcp::socket                        raw;
        std::shared_ptr<typename Protocol::Client> client;
        if constexpr (std::is_base_of_v<Http1, Protocol>) {
            const std::string both = "GET /over HTTP/1.1\r\nHost: h\r\n\r\n" + second;
            EXPECT_EQ(raw.connect(qb::io::uri(origin)), 0);
            EXPECT_EQ(raw.write(both.data(), both.size()), static_cast<int>(both.size()));
        } else { // both wait for the connection, and leave together
            client = std::make_shared<typename Protocol::Client>(origin);
            client->set_verify_peer(false);
            for (const char *path : {"/over", "/behind"})
                EXPECT_TRUE(client->push_request(qb::http::Request{qb::http::method::GET, qb::io::uri(origin + path)},
                                                 [](qb::http::Response const &) {}));
        }
        EXPECT_TRUE(pump([this] { return this->taken.has_value(); }));
        static_cast<void>(pump([] { return false; }, 20ms));
        EXPECT_EQ(behind, 0) << "served for a connection that is its next owner's";
        if (!this->session || !this->taken)
            return true; // what failed above is the case's answer
        EXPECT_EQ(this->session->out().size(), this->output_at_handover) << "refused on a session that has no connection left";
        const bool shown = this->session->in().size() != 0;
        if constexpr (requires { this->session->told; }) {
            EXPECT_TRUE(this->session->told) << "the case proves nothing: the module's session heard of the hand-over";
        }
        if constexpr (std::is_base_of_v<Http1, Protocol>) {
            if (shown) {
                EXPECT_EQ(this->session->in().size(), second.size()) << "read on after its connection left";
            }
        }
        this->taken->close();
        this->taken.reset();
        this->session.reset();
        client.reset();
        this->server.reset();
        static_cast<void>(pump([] { return false; }, 20ms));
        return shown;
    }
    void
    run(std::string const &second = "GET /behind HTTP/1.1\r\nHost: h\r\n\r\n") {
        for (int tries = 0; tries < 50; ++tries)
            if (attempt(second) || this->HasFailure())
                return;
        ADD_FAILURE() << "no read brought both requests, or the session read the second one after its connection left";
    }
};

// The fallback serves one exchange a connection. A session class may answer its hand-over itself (Huly QB-1434).
using HandedOverOnOneRead = ::testing::Types<Http1, Http2, Http1OwnHandover, Http2OwnHandover>;
TYPED_TEST_SUITE(HandedOverWithOneBehind, HandedOverOnOneRead, Names);

} // namespace context_let_go_test

TYPED_TEST(HandedOverByItsHandler, ARequestLeftUnansweredIsCancelled) {
    this->run(TestFixture::then::nothing);
}

TYPED_TEST(HandedOverByItsHandler, ARequestWhoseResponseIsSuppressedIsLetGo) {
    this->run(TestFixture::then::suppressed);
}

TYPED_TEST(HandedOverByItsHandler, AnAnswerGivenAfterwardsDoesNotLeave) {
    this->run(TestFixture::then::answers);
}

TYPED_TEST(HandedOverByItsHandler, AStreamBegunAfterwardsDoesNotLeave) {
    this->run(TestFixture::then::streams);
}

// What came behind the request that hands its connection over is nobody's to serve: its handler ran, on a session without a
// connection, and its answer went nowhere (Huly QB-1434).
TYPED_TEST(HandedOverWithOneBehind, IsNotServed) {
    this->run();
}

// Nor to refuse: a 413 is an answer too, and it was written on the session that had no connection left.
using RefusedBehindOneHandedOver = context_let_go_test::HandedOverWithOneBehind<context_let_go_test::Http1>;
TEST_F(RefusedBehindOneHandedOver, IsNotRefused) {
    run("POST /behind HTTP/1.1\r\nHost: h\r\nContent-Length: " + std::to_string(qb::http::protocol_limits::MAX_BODY_SIZE + 1) + "\r\n\r\n");
}
