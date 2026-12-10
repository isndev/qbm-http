/**
 * @file qbm/http/tests/system/http3/http3-client-failure.cpp
 * @brief What `Response::failure` says on each response the HTTP/3 client makes itself, read site by site (Huly QB-1284).
 *
 * A response the client makes -- instead of receiving it from a server -- carries the failure it was made for, as on
 * HTTP/1.1 and HTTP/2: a `qb::http::client_errc` (qb-io's QUIC events carry no `std::error_code` for a connection's
 * end: a written request whose connection ended is `connection_closed`). HTTP/3 adds what a stream says: the server's
 * H3_REQUEST_REJECTED is `not_processed` -- safe to send again --, any other reset of the server's `stream_reset`, the
 * code named; the client's own refusal of a response is `body_limit` or `protocol`; a request the application cancels
 * `cancelled`. Statuses are the client's as they were.
 *
 * The repository's HTTP/3 server and the client share the test thread's loop: the test drives both.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

#include <gtest/gtest.h>

#include <qb/io/async.h>
#include <qb/io/async/coroutine.h>
#include <qbm/http/http.h>

#include "../../shared/loopback_server.h"
#include "../../shared/ssl_test_resource.h"

using namespace std::chrono_literals;

namespace http3_client_failure_test {

using steady    = std::chrono::steady_clock;
using H3Session = qb::http3::DefaultSession;
using H3Ctx     = qb::http::Context<H3Session>;

/// What the client handed the application.
struct Outcome {
    int             count  = 0;
    int             status = 0;
    std::string     body;
    std::error_code failure; ///< `Response::failure`

    void
    take(qb::http::Response &&answer) {
        ++count;
        status  = answer.status().code();
        body    = answer.body().template as<std::string>();
        failure = answer.failure;
    }

    [[nodiscard]] std::string
    text() const {
        return std::to_string(count) + " answer(s), status " + std::to_string(status) + ", body \"" + body.substr(0, 200) + "\", failure "
               + (failure ? std::string(failure.category().name()) + ":" + std::to_string(failure.value()) : std::string("none"));
    }
};

/// Runs the thread's loop -- the server's and the client's -- until @p done holds, @p budget at most.
inline bool
pump(std::function<bool()> const &done, std::chrono::milliseconds const budget = 5s) {
    const auto deadline = steady::now() + budget;
    while (!done()) {
        if (steady::now() >= deadline)
            return false;
        if (!qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT))
            std::this_thread::sleep_for(1ms);
    }
    return true;
}

[[nodiscard]] inline std::string
origin(std::uint16_t const port) {
    return "https://127.0.0.1:" + std::to_string(port);
}

/// A server with this suite's routes, listening on @p port.
inline std::unique_ptr<qb::http3::Server<>>
server_on(std::uint16_t const port, std::function<void(qb::http3::Server<> &)> const &prepare = {}) {
    auto  server = qb::http3::make_server();
    auto &r      = server->router();
    r.get("/ok", [](std::shared_ptr<H3Ctx> ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = "ok";
        ctx->complete();
    });
    r.get("/big", [](std::shared_ptr<H3Ctx> ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = std::string(4096, 'b');
        ctx->complete();
    });
    r.get("/hold", [](std::shared_ptr<H3Ctx>) {}); // never answered: the request stays in flight
    r.get("/cancel", [](std::shared_ptr<H3Ctx> ctx) {
        ctx->response().status() = qb::http::status::OK;
        auto stream              = ctx->begin_stream();
        (void) stream->write("never whole");
        ctx->cancel("cancelled before the end"); // the server resets the stream: H3_REQUEST_CANCELLED
    });
    r.post("/upload", [](std::shared_ptr<H3Ctx> ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->complete();
    });
    if (prepare)
        prepare(*server);
    server->router().compile();
    if (!server->listen(qb::io::uri(origin(port)), qb::http::test::ssl_cert_path(), qb::http::test::ssl_key_path()))
        return nullptr;
    return server;
}

/// A client of @p port, verifying nothing (the test's self-signed identity).
inline std::shared_ptr<qb::http3::Client>
client_of(std::uint16_t const port) {
    auto client = qb::http3::make_client(origin(port));
    client->set_verify_peer(false);
    client->set_request_timeout(5s);
    return client;
}

} // namespace http3_client_failure_test

using http3_client_failure_test::Outcome;
using http3_client_failure_test::pump;
using qb::http::client_errc;

class Http3ClientFailure : public ::testing::Test {
protected:
    void
    SetUp() override {
        ASSERT_TRUE(qb::http::test::certs_available());
        qb::io::async::init();
        port = qb::http::test::ephemeral_udp_port();
    }

    std::uint16_t port = 0;
};

// ------------------------------------------------------------------------------------------------- what a stream says
// The server resets the request's stream -- a streamed response its handler cancelled, H3_REQUEST_CANCELLED --: the
// request may have been processed -- `stream_reset`, 502, the code named.
TEST_F(Http3ClientFailure, AStreamTheServerResetFailsStreamResetNamingTheCode) {
    auto server = http3_client_failure_test::server_on(port);
    ASSERT_TRUE(server);
    Outcome outcome;
    auto    client = http3_client_failure_test::client_of(port);
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri(http3_client_failure_test::origin(port) + "/cancel")},
                                     [&](qb::http::Response response) { outcome.take(std::move(response)); }));
    EXPECT_TRUE(pump([&] { return outcome.count > 0; })) << "the client never answered";
    EXPECT_EQ(outcome.status, 502) << outcome.text();
    EXPECT_EQ(outcome.failure, client_errc::stream_reset) << outcome.text();
    EXPECT_NE(outcome.body.find("H3_REQUEST_CANCELLED"), std::string::npos) << "the code is not named: " << outcome.text();
    client->disconnect();
    server->close();
}

// A body past the client's limit is the client's own refusal of the response (it resets the stream): `body_limit`, 502.
TEST_F(Http3ClientFailure, ABodyPastTheClientsLimitFailsBodyLimit) {
    auto server = http3_client_failure_test::server_on(port);
    ASSERT_TRUE(server);
    Outcome outcome;
    auto    client = http3_client_failure_test::client_of(port);
    client->set_max_body_size(16);
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri(http3_client_failure_test::origin(port) + "/big")},
                                     [&](qb::http::Response response) { outcome.take(std::move(response)); }));
    EXPECT_TRUE(pump([&] { return outcome.count > 0; })) << "the client never answered";
    EXPECT_EQ(outcome.status, 502) << outcome.text();
    EXPECT_EQ(outcome.failure, client_errc::body_limit) << outcome.text();
    client->disconnect();
    server->close();
}

// A complete response is delivered whatever the server does to the stream afterwards: a 413 it answers while the
// request's body still flows, then the end of its reading of that body (STOP_SENDING, H3_NO_ERROR) -- the 413 is the
// server's, with no failure (the pilot's decision (b)).
TEST_F(Http3ClientFailure, AResponseTheServerAnswersBeforeTheUploadEndsIsDelivered) {
    auto server = http3_client_failure_test::server_on(port, [](qb::http3::Server<> &srv) {
        qb::http::request_limits limits;
        limits.max_body_size = 1024;
        srv.set_request_limits(limits);
    });
    ASSERT_TRUE(server);
    Outcome           outcome;
    auto              client = http3_client_failure_test::client_of(port);
    qb::http::Request request{qb::http::method::POST, qb::io::uri(http3_client_failure_test::origin(port) + "/upload")};
    request.body() = std::string(256 * 1024, 'u');
    ASSERT_TRUE(client->push_request(std::move(request), [&](qb::http::Response response) { outcome.take(std::move(response)); }));
    EXPECT_TRUE(pump([&] { return outcome.count > 0; })) << "the client never answered";
    EXPECT_EQ(outcome.status, 413) << outcome.text();
    EXPECT_FALSE(outcome.failure) << "a response the server sent carries a failure: " << outcome.text();
    client->disconnect();
    server->close();
}

// ----------------------------------------------------------------------------------------------- the client's own
// A request's deadline in flight: `timeout`, 408.
TEST_F(Http3ClientFailure, ADeadlineInFlightFailsTimeout) {
    auto server = http3_client_failure_test::server_on(port);
    ASSERT_TRUE(server);
    Outcome outcome;
    auto    client = http3_client_failure_test::client_of(port);
    client->set_request_timeout(250ms);
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri(http3_client_failure_test::origin(port) + "/hold")},
                                     [&](qb::http::Response response) { outcome.take(std::move(response)); }));
    EXPECT_TRUE(pump([&] { return outcome.count > 0; })) << "the client never answered";
    EXPECT_EQ(outcome.status, 408) << outcome.text();
    EXPECT_EQ(outcome.failure, client_errc::timeout) << outcome.text();
    client->disconnect();
    server->close();
}

// A request whose deadline passes while it waits for a connection that does not come: `timeout`, 408; a connection
// that cannot be made, its own deadline first: `unavailable`, 503 -- never written either way.
TEST_F(Http3ClientFailure, ARequestThatWaitsForAConnectionFailsTimeoutOrUnavailableNeverWritten) {
    for (const bool request_first : {true, false}) {
        Outcome outcome;
        auto    client = http3_client_failure_test::client_of(port); // nothing listens on the port
        client->set_auto_reconnect(false);
        client->set_connect_timeout(request_first ? 5s : 200ms);
        client->set_request_timeout(request_first ? 200ms : 5s);
        ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri(http3_client_failure_test::origin(port) + "/ok")},
                                         [&](qb::http::Response response) { outcome.take(std::move(response)); }));
        EXPECT_TRUE(pump([&] { return outcome.count > 0; })) << "the client never answered";
        if (request_first) {
            EXPECT_EQ(outcome.status, 408) << outcome.text();
            EXPECT_EQ(outcome.failure, client_errc::timeout) << outcome.text();
        } else {
            EXPECT_EQ(outcome.status, 503) << outcome.text();
            EXPECT_EQ(outcome.failure, client_errc::unavailable) << outcome.text();
        }
        client->disconnect();
    }
}

// A request the application cancels -- in flight, or still queued for a connection -- is `cancelled`, 499.
TEST_F(Http3ClientFailure, ARequestTheApplicationCancelsFailsCancelled) {
    auto server = http3_client_failure_test::server_on(port);
    ASSERT_TRUE(server);
    Outcome    queued, in_flight;
    auto       client    = http3_client_failure_test::client_of(port);
    const auto queued_id = client->push_request_with_id(qb::http::Request{qb::io::uri(http3_client_failure_test::origin(port) + "/hold")},
                                                        [&](qb::http::Response response) { queued.take(std::move(response)); });
    ASSERT_NE(queued_id, 0u);
    EXPECT_TRUE(client->cancel_request(queued_id)); // before the connection: queued
    EXPECT_TRUE(pump([&] { return queued.count > 0; }));
    const auto in_flight_id = client->push_request_with_id(qb::http::Request{qb::io::uri(http3_client_failure_test::origin(port) + "/hold")},
                                                           [&](qb::http::Response response) { in_flight.take(std::move(response)); });
    ASSERT_NE(in_flight_id, 0u);
    EXPECT_TRUE(pump([&] { return client->is_connected(); })) << "the client never connected";
    http3_client_failure_test::pump([] { return false; }, 100ms); // the request on its stream
    EXPECT_TRUE(client->cancel_request(in_flight_id));
    EXPECT_TRUE(pump([&] { return in_flight.count > 0; }));
    EXPECT_EQ(queued.status, 499) << queued.text();
    EXPECT_EQ(queued.failure, client_errc::cancelled) << queued.text();
    EXPECT_EQ(in_flight.status, 499) << in_flight.text();
    EXPECT_EQ(in_flight.failure, client_errc::cancelled) << in_flight.text();
    client->disconnect();
    server->close();
}

// The application's disconnect(): a request in flight fails `connection_closed`, one queued behind it -- never written --
// `unavailable`, both 503; a batch answers each member with its own.
TEST_F(Http3ClientFailure, TheApplicationsDisconnectFailsInFlightConnectionClosedAndQueuedUnavailable) {
    auto server = http3_client_failure_test::server_on(port);
    ASSERT_TRUE(server);
    Outcome in_flight, queued;
    auto    client = http3_client_failure_test::client_of(port);
    client->set_max_concurrent_streams(1); // the second request waits behind the first
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri(http3_client_failure_test::origin(port) + "/hold")},
                                     [&](qb::http::Response response) { in_flight.take(std::move(response)); }));
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri(http3_client_failure_test::origin(port) + "/hold")},
                                     [&](qb::http::Response response) { queued.take(std::move(response)); }));
    EXPECT_TRUE(pump([&] { return client->is_connected(); })) << "the client never connected";
    http3_client_failure_test::pump([] { return false; }, 100ms); // the first request on its stream
    client->disconnect();
    EXPECT_TRUE(pump([&] { return in_flight.count > 0 && queued.count > 0; }));
    EXPECT_EQ(in_flight.status, 503) << in_flight.text();
    EXPECT_EQ(in_flight.failure, client_errc::connection_closed) << "in flight: " << in_flight.text();
    EXPECT_EQ(queued.status, 503) << queued.text();
    EXPECT_EQ(queued.failure, client_errc::unavailable) << "queued: " << queued.text();
    server->close();
}

TEST_F(Http3ClientFailure, TheApplicationsDisconnectAnswersEachMemberOfABatchWithItsOwnFailure) {
    auto server = http3_client_failure_test::server_on(port);
    ASSERT_TRUE(server);
    std::vector<qb::http::Response> responses;
    bool                            heard  = false;
    auto                            client = http3_client_failure_test::client_of(port);
    client->set_max_concurrent_streams(1); // the second member waits behind the first
    std::vector<qb::http::Request> requests;
    requests.emplace_back(qb::io::uri(http3_client_failure_test::origin(port) + "/hold"));
    requests.emplace_back(qb::io::uri(http3_client_failure_test::origin(port) + "/hold"));
    ASSERT_TRUE(client->push_requests(std::move(requests), [&](std::vector<qb::http::Response> answers) {
        responses = std::move(answers);
        heard     = true;
    }));
    EXPECT_TRUE(pump([&] { return client->is_connected(); })) << "the client never connected";
    http3_client_failure_test::pump([] { return false; }, 100ms); // the first member on its stream
    client->disconnect();
    EXPECT_TRUE(pump([&] { return heard; }));
    ASSERT_EQ(responses.size(), 2u);
    EXPECT_EQ(responses[0].status().code(), 503);
    EXPECT_EQ(responses[0].failure, client_errc::connection_closed) << "the member in flight";
    EXPECT_EQ(responses[1].status().code(), 503);
    EXPECT_EQ(responses[1].failure, client_errc::unavailable) << "the member never written";
    server->close();
}

// A request the client refuses before writing it -- a scheme other than https -- is `refused`, 400.
TEST_F(Http3ClientFailure, ARequestTheClientCannotSendIsRefused) {
    Outcome outcome;
    auto    client = http3_client_failure_test::client_of(port);
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("http://127.0.0.1:" + std::to_string(port) + "/f")},
                                     [&](qb::http::Response response) { outcome.take(std::move(response)); }));
    EXPECT_TRUE(pump([&] { return outcome.count > 0; }));
    EXPECT_EQ(outcome.status, 400) << outcome.text();
    EXPECT_EQ(outcome.failure, client_errc::refused) << outcome.text();
}

// A push awaited on a client that is gone by the time it is awaited: never written -- `unavailable`, 503.
TEST_F(Http3ClientFailure, AnAwaitedPushOnAClientThatIsGoneFailsUnavailable) {
    auto client  = http3_client_failure_test::client_of(port);
    auto pending = client->push_request(qb::http::Request{qb::io::uri(http3_client_failure_test::origin(port) + "/ok")});
    client.reset();
    Outcome    outcome;
    bool       done     = false;
    auto const scenario = [&]() -> qb::io::async::task<void> {
        auto response = co_await std::move(pending);
        outcome.take(std::move(response));
        done = true;
    };
    auto task = scenario();
    task.handle().resume();
    EXPECT_TRUE(pump([&] { return done; }));
    EXPECT_EQ(outcome.status, 503) << outcome.text();
    EXPECT_EQ(outcome.failure, client_errc::unavailable) << outcome.text();
}

// The client's pending limit reached: the request is refused unwritten -- `unavailable`, 503.
TEST_F(Http3ClientFailure, APushPastThePendingLimitFailsUnavailable) {
    Outcome outcome;
    auto    client = http3_client_failure_test::client_of(port); // nothing listens: both wait for a connection
    client->set_max_pending_requests(1);
    static_cast<void>(
        client->push_request(qb::http::Request{qb::io::uri(http3_client_failure_test::origin(port) + "/a")}, [](qb::http::Response) {}));
    static_cast<void>(client->push_request(qb::http::Request{qb::io::uri(http3_client_failure_test::origin(port) + "/b")},
                                           [&](qb::http::Response response) { outcome.take(std::move(response)); }));
    EXPECT_TRUE(pump([&] { return outcome.count > 0; }));
    EXPECT_EQ(outcome.status, 503) << outcome.text();
    EXPECT_EQ(outcome.failure, client_errc::unavailable) << outcome.text();
    client->disconnect();
}

// A server shutting down (its GOAWAY heard, the connection kept by a request still in flight): a request pushed then is
// refused unwritten -- `unavailable`, 503. With nothing in flight the connection closes once the GOAWAY is acknowledged,
// and the next push is served on a new one (graceful_shutdown() serves what arrives afterwards).
TEST_F(Http3ClientFailure, APushAfterTheServersGoawayFailsUnavailable) {
    auto server = http3_client_failure_test::server_on(port);
    ASSERT_TRUE(server);
    Outcome held, refused;
    auto    client = http3_client_failure_test::client_of(port);
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri(http3_client_failure_test::origin(port) + "/hold")},
                                     [&](qb::http::Response response) { held.take(std::move(response)); }));
    EXPECT_TRUE(pump([&] { return client->is_connected(); })) << "the client never connected";
    http3_client_failure_test::pump([] { return false; }, 100ms); // the held request on its stream
    server->graceful_shutdown();
    http3_client_failure_test::pump([] { return false; }, 300ms); // the client reads the notice, then the final GOAWAY
    static_cast<void>(client->push_request(qb::http::Request{qb::io::uri(http3_client_failure_test::origin(port) + "/ok")},
                                           [&](qb::http::Response response) { refused.take(std::move(response)); }));
    EXPECT_TRUE(pump([&] { return refused.count > 0; }));
    EXPECT_EQ(refused.status, 503) << refused.text();
    EXPECT_EQ(refused.failure, client_errc::unavailable) << refused.text();
    client->disconnect();
    server->close();
}

// The server's H3_REQUEST_REJECTED: it processed none of the request -- `not_processed`, 502, the code named (RFC 9114
// §4.1.1). A live path of a qb server: drain() as the client's handshake completes, the client's request already on its
// stream and not yet read -- the server's GOAWAY names stream 0, and the request is rejected (http3.h, drain()). The
// client fails the request on the reset; the GOAWAY's identifier it reads nothing from yet. The premise is observed, not timed:
// drain() follows the very pass the client reports connected on, and the handler must not have run -- when the server
// read the request in that pass already, the attempt proves nothing and is made again, on a fresh server and client.
TEST_F(Http3ClientFailure, ARequestTheServerRejectedFailsNotProcessed) {
    int attempts = 0;
    for (bool proven = false; !proven && attempts < 20; ++attempts) {
        const auto       p = qb::http::test::ephemeral_udp_port();
        std::atomic<int> served{0};
        auto             server = http3_client_failure_test::server_on(p, [&served](qb::http3::Server<> &srv) {
            srv.router().get("/counted", [&served](std::shared_ptr<http3_client_failure_test::H3Ctx> ctx) {
                ++served;
                ctx->response().status() = qb::http::status::OK;
                ctx->complete();
            });
        });
        ASSERT_TRUE(server);
        Outcome outcome;
        auto    client = http3_client_failure_test::client_of(p);
        client->set_auto_reconnect(false);
        ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri(http3_client_failure_test::origin(p) + "/counted")},
                                         [&](qb::http::Response response) { outcome.take(std::move(response)); }));
        const auto deadline = http3_client_failure_test::steady::now() + 5s;
        while (!client->is_connected() && http3_client_failure_test::steady::now() < deadline)
            qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT);
        ASSERT_TRUE(client->is_connected()) << "the client never connected";
        server->drain(2s); // the pass the client connected on: its request is on its stream
        EXPECT_TRUE(pump([&] { return outcome.count > 0; })) << "the client never answered";
        proven = served.load() == 0; // the server never read it: the premise held
        if (proven) {
            EXPECT_EQ(outcome.status, 502) << outcome.text();
            EXPECT_EQ(outcome.failure, client_errc::not_processed) << outcome.text();
            EXPECT_NE(outcome.body.find("H3_REQUEST_REJECTED"), std::string::npos) << "the code is not named: " << outcome.text();
        }
        client->disconnect();
        pump([] { return false; }, 50ms);
        server->close();
    }
    EXPECT_LT(attempts, 20) << "the premise never held: the server read the request before its drain every time";
}
