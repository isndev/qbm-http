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
#include <chrono>
#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#include "../../shared/loopback_server.h"
#include "../../shared/ssl_test_resource.h"

#include <qbm/http/1.1/client.h>
#include <qbm/http/2/client.h>
#include <qbm/http/2/http2.h>
#include <qbm/http/http.h>
#if defined(QB_HAS_QUIC)
#include <qbm/http/3/client.h>
#include <qbm/http/3/http3.h>
#endif

namespace context_let_go_test {

using namespace std::chrono_literals;
using qb::http::HookPoint;

template <typename Done>
[[nodiscard]] bool
pump(Done const &done, std::chrono::milliseconds const budget = 5s) {
    for (const auto end = std::chrono::steady_clock::now() + budget; !done();) {
        if (std::chrono::steady_clock::now() >= end)
            return false;
        if (!qb::io::async::run(EVRUN_NOWAIT))
            std::this_thread::sleep_for(1ms);
    }
    return true;
}

struct Http1 {
    struct Server;
    struct Session : qb::http::use<Session>::session<Server> {
        explicit Session(Server &server)
            : session(server) {}
    };
    struct Server : qb::http::use<Server>::server<Session> {};
    using Client = qb::http1::Client;

    static std::string
    listen(Server &server) {
        const auto origin = "http://127.0.0.1:" + std::to_string(qb::http::test::ephemeral_port());
        EXPECT_TRUE(server.listen(qb::io::uri(origin)));
        server.start();
        return origin;
    }
    /// What a program has to take a context from its session: the transport leaves for another owner.
    static void
    let_go(Server &server, Session &session, std::uint64_t) {
        static_cast<void>(server.extractSession(session.id()));
    }
    static void
    disconnect(Server &, Session &session) {
        session.disconnect();
    }
};

struct Http2 {
    struct Server;
    struct Session : qb::http2::use<Session>::session<Server> {
        explicit Session(Server &server)
            : session(server) {}
    };
    struct Server : qb::http2::use<Server>::server<Session> {};
    using Client = qb::http2::Client;

    static std::string
    listen(Server &server) {
        const auto origin = "https://127.0.0.1:" + std::to_string(qb::http::test::ephemeral_port());
        EXPECT_TRUE(server.listen(qb::io::uri(origin), qb::http::test::ssl_cert_path(), qb::http::test::ssl_key_path()));
        server.start();
        return origin;
    }
    static void
    let_go(Server &, Session &session, std::uint64_t const stream) {
        static_cast<void>(session.reset_stream(static_cast<std::uint32_t>(stream)));
    }
    static void
    disconnect(Server &, Session &session) {
        session.disconnect();
    }
};

#if defined(QB_HAS_QUIC)
struct Http3 {
    struct Server;
    struct Session : qb::http3::use<Session>::session<Server> {
        explicit Session(Server &server)
            : session(server) {}
    };
    struct Server : qb::http3::use<Server>::server<Session> {};
    using Client = qb::http3::Client;

    static std::string
    listen(Server &server) {
        const auto origin = "https://127.0.0.1:" + std::to_string(qb::http::test::ephemeral_udp_port());
        EXPECT_TRUE(server.listen(qb::io::uri(origin), qb::http::test::ssl_cert_path(), qb::http::test::ssl_key_path()));
        return origin;
    }
    static void
    let_go(Server &, Session &session, std::uint64_t) {
        session.cancel_context("the program's");
    }
    static void
    disconnect(Server &server, Session &session) {
        server.close_connection(session.connection_id());
    }
};
#endif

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

struct Names {
    template <typename Protocol>
    static std::string
    GetName(int) {
        return std::is_same_v<Protocol, Http1> ? "Http1" : std::is_same_v<Protocol, Http2> ? "Http2" : "Http3";
    }
};
#if defined(QB_HAS_QUIC)
using Protocols = ::testing::Types<Http1, Http2, Http3>;
#else
using Protocols = ::testing::Types<Http1, Http2>;
#endif
TYPED_TEST_SUITE(ContextLetGo, Protocols, Names);

} // namespace context_let_go_test

using namespace context_let_go_test;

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
