/**
 * @file qbm/http/tests/system/http3/http3-answers.cpp
 * @brief What an HTTP/3 answer that carries no content sends, and what a streamed head declares (Huly QB-1284).
 *
 * The answer to a HEAD, a 204 and a 304 end at their head, whatever body and trailers their response holds; no response
 * ends with an informational status. A client takes DATA there, or a length that is not the content's, for a malformed
 * message, and may close the connection for it: every case asks beside a request whose answer is still to come on the same
 * connection, and reads that one too. The length of a streamed answer is the one its producer declares: none is made of a
 * body a hook leaves in the response.
 *
 * The server and the client over loopback QUIC.
 *
 * Platforms: wherever QBM_HTTP_HAS_HTTP3 is; needs the TLS test certificates.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <gtest/gtest.h>

#include <qbm/http/http.h>

#if defined(QBM_HTTP_HAS_HTTP3)

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "../../shared/loopback_server.h"
#include "../../shared/ssl_test_resource.h"

using namespace std::chrono_literals;

namespace http3_answers_test {

using Session = qb::http3::DefaultSession;
using Context = qb::http::Context<Session>;

class Http3Answers : public ::testing::Test {
protected:
    std::uint16_t                        port   = qb::http::test::ephemeral_udp_port();
    std::unique_ptr<qb::http3::Server<>> server = qb::http3::make_server();
    std::shared_ptr<qb::http3::Client>   client = qb::http3::make_client(origin());
    std::function<void(Context &)>       answer;       ///< what "/answer" does
    std::shared_ptr<Context>             beside;       ///< the request answered last
    bool                                 cancelled{};  ///< the context of "/answer", once its handler was done with it
    std::size_t                          sent_hooks{}; ///< its POST_RESPONSE_SEND, times run

    void
    SetUp() override {
        ASSERT_TRUE(qb::http::test::certs_available()) << "the HTTP/3 system tests need the TLS test certificates";
        client->set_verify_peer(false);
        client->set_auto_reconnect(false); // a connection closed under a case is its failure, not a retry
        const auto handler = [this](std::shared_ptr<Context> ctx) {
            ctx->add_lifecycle_hook(
                [this](Context &, qb::http::HookPoint point) { sent_hooks += point == qb::http::HookPoint::POST_RESPONSE_SEND ? 1 : 0; });
            answer(*ctx);
            cancelled = ctx->is_cancelled();
        };
        server->router().get("/answer", handler);
        server->router().head("/answer", handler);
        server->router().get("/beside", [this](std::shared_ptr<Context> ctx) { beside = std::move(ctx); });
        server->router().compile();
        ASSERT_TRUE(server->listen(qb::io::uri(origin()), qb::http::test::ssl_cert_path(), qb::http::test::ssl_key_path()));
    }
    void
    TearDown() override {
        beside.reset();
        client->disconnect();
        server->close();
    }
    [[nodiscard]] std::string
    origin() const {
        return "https://127.0.0.1:" + std::to_string(port);
    }
    static bool
    pump(std::function<bool()> const &done) {
        const auto deadline = std::chrono::steady_clock::now() + 20s;
        while (!done()) {
            if (std::chrono::steady_clock::now() >= deadline)
                return false;
            if (!qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT))
                std::this_thread::sleep_for(1ms);
        }
        return true;
    }
    void
    ask(qb::http::Method method, std::string const &path, std::optional<qb::http::Response> &into) {
        ASSERT_TRUE(client->push_request(qb::http::Request{method, qb::io::uri(origin() + path)},
                                         [&into](qb::http::Response response) { into = std::move(response); }));
    }
    /// The response `how` makes to `method`, asked while another request of the same connection waits for its own, which
    /// must come after it.
    qb::http::Response
    answered(std::function<void(Context &)> how, qb::http::Method method = qb::http::method::GET) {
        answer     = std::move(how);
        sent_hooks = 0;
        std::optional<qb::http::Response> asked, other;
        ask(qb::http::method::GET, "/beside", other);
        EXPECT_TRUE(pump([&] { return beside != nullptr || other; }));
        ask(method, "/answer", asked);
        EXPECT_TRUE(pump([&] { return asked.has_value(); })) << "the client was never answered";
        if (beside)
            std::exchange(beside, nullptr)->text("served");
        EXPECT_TRUE(pump([&] { return other.has_value(); }));
        if (other) {
            EXPECT_EQ(other->status(), qb::http::status::OK) << "the answer cost the request beside it: " << other->body().as<std::string>();
        }
        return asked.value_or(qb::http::Response{});
    }
};

/// The two ways a handler makes the same response: whole, and through begin_stream(), which gathers it.
void
respond(Context &ctx, bool streamed, std::string const &body) {
    if (!streamed) {
        ctx.response().body() = body;
        ctx.complete();
        return;
    }
    const auto stream = ctx.begin_stream();
    ASSERT_NE(stream, nullptr);
    if (!body.empty())
        static_cast<void>(stream->write(body));
    stream->end();
}

TEST_F(Http3Answers, AStatusWithoutContentLeavesAsItsHeadAlone) {
    struct row {
        qb::http::Status status;
        std::string      body, declared;
        bool             trailers;
        std::string      length; ///< the content-length that leaves
    };
    const std::vector<row> rows = {
        {qb::http::status::NO_CONTENT, "", "", false, ""},
        {qb::http::status::NO_CONTENT, "a body", "", false, ""},
        {qb::http::status::NO_CONTENT, "a body", "6", false, ""},
        {qb::http::status::NO_CONTENT, "", "0", false, ""},
        {qb::http::status::NO_CONTENT, "a body", "", true, ""},
        {qb::http::status::NOT_MODIFIED, "", "", false, ""},
        {qb::http::status::NOT_MODIFIED, "a body", "", false, ""},
        {qb::http::status::NOT_MODIFIED, "", "1234", false, "1234"},
        {qb::http::status::NOT_MODIFIED, "a body", "1234", true, "1234"},
    };
    for (auto const &row : rows) {
        for (const bool streamed : {false, true}) {
            SCOPED_TRACE(std::to_string(row.status.code()) + ", body '" + row.body + "', declared '" + row.declared + "', trailers "
                         + std::to_string(row.trailers) + ", streamed " + std::to_string(streamed));
            const auto got = answered([&](Context &ctx) {
                ctx.response().status() = row.status;
                ctx.response().set_header("etag", "\"v1\"");
                if (!row.declared.empty())
                    ctx.response().set_header("content-length", row.declared);
                if (row.trailers)
                    ctx.response().trailers().set_header("x-sum", "1");
                respond(ctx, streamed, row.body);
            });
            EXPECT_EQ(got.status(), row.status) << got.body().as<std::string>();
            EXPECT_EQ(got.header("etag"), "\"v1\"");
            EXPECT_EQ(got.header("content-length"), row.length);
            EXPECT_TRUE(got.body().empty()) << got.body().as<std::string>();
            EXPECT_FALSE(got.trailers().has_header("x-sum"));
            EXPECT_FALSE(cancelled);
            EXPECT_EQ(sent_hooks, 1u);
        }
    }
}

TEST_F(Http3Answers, AnInformationalStatusEndsNoExchangeAndCostsItsOwnAlone) {
    for (const bool streamed : {false, true}) {
        SCOPED_TRACE(streamed);
        const auto got = answered([&](Context &ctx) {
            ctx.response().status() = qb::http::status::EARLY_HINTS;
            respond(ctx, streamed, "a body");
        });
        EXPECT_EQ(got.status(), qb::http::status::BAD_GATEWAY) << "the stream is reset, its request alone failed";
        EXPECT_EQ(sent_hooks, 0u);
    }
}

TEST_F(Http3Answers, AHeadIsAnsweredByTheHeadOfItsGet) {
    struct row {
        std::string body, declared;
        bool        trailers;
    };
    for (auto const &row :
         std::vector<row>{{"", "", false}, {"a body", "", false}, {"a body", "6", false}, {"a body", "", true}, {"", "", true}}) {
        SCOPED_TRACE("body '" + row.body + "', declared '" + row.declared + "', trailers " + std::to_string(row.trailers));
        const auto how = [&](Context &ctx) {
            ctx.response().status() = qb::http::status::OK;
            if (!row.declared.empty())
                ctx.response().set_header("content-length", row.declared);
            if (row.trailers)
                ctx.response().trailers().set_header("x-sum", "1");
            respond(ctx, false, row.body);
        };
        const auto get  = answered(how);
        const auto head = answered(how, qb::http::method::HEAD);
        EXPECT_EQ(get.status(), qb::http::status::OK);
        EXPECT_EQ(get.body().as<std::string>(), row.body);
        EXPECT_EQ(get.trailers().has_header("x-sum"), row.trailers);
        EXPECT_EQ(head.status(), qb::http::status::OK) << head.body().as<std::string>();
        EXPECT_TRUE(head.body().empty());
        EXPECT_FALSE(head.trailers().has_header("x-sum"));
        EXPECT_EQ(head.header("content-length"), get.header("content-length"));
        EXPECT_EQ(head.header("trailer"), get.header("trailer"));
        EXPECT_EQ(head.header("content-length"), row.body.empty() ? "" : std::to_string(row.body.size()));
        EXPECT_EQ(sent_hooks, 1u);
    }
}

TEST_F(Http3Answers, ABodyAHookLeavesMakesNoLengthOfAStreamedAnswer) {
    const auto how = [](Context &ctx) {
        ctx.response().status() = qb::http::status::OK;
        ctx.add_lifecycle_hook([](Context &at, qb::http::HookPoint point) {
            if (point == qb::http::HookPoint::PRE_RESPONSE_SEND && at.response().body().empty())
                at.response().body() = "left by a hook that found no body";
        });
        respond(ctx, true, "abc");
    };
    const auto get = answered(how);
    EXPECT_EQ(get.status(), qb::http::status::OK) << get.body().as<std::string>();
    EXPECT_EQ(get.body().as<std::string>(), "abc");
    EXPECT_EQ(get.header("content-length"), "");
    const auto head = answered(how, qb::http::method::HEAD);
    EXPECT_EQ(head.status(), qb::http::status::OK) << head.body().as<std::string>();
    EXPECT_EQ(head.header("content-length"), "") << "a length the GET does not have";
    EXPECT_EQ(sent_hooks, 1u);
}

// One stream has one answer (RFC 9114 section 4.1): the second its program writes is refused, and takes nothing back of the
// first, which may have left.
TEST_F(Http3Answers, ASecondAnswerIsRefusedAndTheFirstGoesOn) {
    for (const bool ends_first : {true, false}) { // the first whole in the transport's hands, or most of it still to come
        SCOPED_TRACE(ends_first);
        const std::string first(ends_first ? 100 : 1024 * 1024, 'a');
        const auto        got = answered([&](Context &ctx) {
            const auto session = ctx.session();
            for (auto const &body : {first, std::string{"the second"}}) {
                qb::http::Response response{qb::http::status::OK};
                response.body() = body;
                *session << response;
            }
        });
        EXPECT_EQ(got.status(), qb::http::status::OK) << got.body().as<std::string>();
        EXPECT_TRUE(got.body().as<std::string>() == first);
        EXPECT_FALSE(cancelled);
        EXPECT_EQ(sent_hooks, 1u);
    }
}

// A stream given up is reset, and stays so: its program hears that nothing of a later answer leaves.
TEST_F(Http3Answers, AnAnswerOnAStreamGivenUpIsRefused) {
    bool       first = true, later = true;
    const auto got = answered([&](Context &ctx) {
        const auto session = ctx.session();
        first = session->server().send_response(session->connection_id(), session->id(), qb::http::Response{qb::http::status::EARLY_HINTS});
        later = session->server().send_response(session->connection_id(), session->id(), qb::http::Response{qb::http::status::OK});
    });
    EXPECT_FALSE(first) << "an informational status answers no request";
    EXPECT_FALSE(later);
    EXPECT_EQ(got.status(), qb::http::status::BAD_GATEWAY) << "the stream is reset, its request alone failed";
    EXPECT_EQ(sent_hooks, 0u);
}

TEST_F(Http3Answers, AStreamedAnswerWhoseHeadIsRefusedIsCancelledForAHeadToo) {
    for (const qb::http::Method method : {qb::http::method::GET, qb::http::method::HEAD}) {
        SCOPED_TRACE(std::string(method));
        bool       over = false;
        const auto got  = answered(
            [&](Context &ctx) {
                ctx.response().status() = qb::http::status::OK;
                ctx.response().set_header("connection", "close"); // no field of HTTP/3: the head is refused
                const auto stream = ctx.begin_stream();
                over              = !stream || stream->cancelled();
            },
            method);
        EXPECT_EQ(got.status(), qb::http::status::BAD_GATEWAY) << "the stream is reset, its request alone failed";
        EXPECT_TRUE(cancelled) << "the request reads answered: nothing of its response left";
        EXPECT_TRUE(over);
        EXPECT_EQ(sent_hooks, 0u);
    }
}

} // namespace http3_answers_test

#else // !QBM_HTTP_HAS_HTTP3

TEST(Http3Answers, SkippedWithoutHttp3) {
    GTEST_SKIP() << "HTTP/3 is not built: QBM_HTTP_HAS_HTTP3 is off";
}

#endif
