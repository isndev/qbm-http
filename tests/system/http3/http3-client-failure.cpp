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
 * And a client a `std::shared_ptr` owns, released by its own callback under each dispatch that runs one: it lives to
 * the end of that dispatch (Huly QB-1284).
 *
 * The repository's HTTP/3 server and the client share the test thread's loop: the test drives both.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <iostream>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <system_error>
#include <thread>
#include <type_traits>
#include <vector>

#include <gtest/gtest.h>

#include <qb/io/async.h>
#include <qb/io/async/coroutine.h>
#include <qb/io/tcp/socket.h>
#include <qbm/http/http.h>

#include "../../shared/closure_end.h"
#include "../../shared/closure_end_places.h"
#include "../../shared/loopback_server.h"
#include "../../shared/quic_held_backend.h"
#include "../../shared/ssl_test_resource.h"
#include "loop_budget.h"

using namespace std::chrono_literals;

namespace http3_client_failure_test {

/// The system's resolver keeps a descriptor of its own from its first use (macOS: its connection to mDNSResponder): made
/// at the binary's start, so that no case's census meets it as a descriptor the case left (Huly QB-1284).
inline const bool resolver_used_once = [] {
    static_cast<void>(qb::io::tcp::resolve_endpoints(AF_INET, std::string(70, 'b') + ".com", 443));
    return true;
}();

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

/// Runs the thread's loop -- the server's and the client's -- until @p done holds, @p budget of its own time at most
/// (loop_budget): a thread the host holds does not spend it.
inline bool
pump(std::function<bool()> const &done, std::chrono::milliseconds const budget = 30s) {
    qb::http::test::loop_budget time(budget);
    while (!done()) {
        if (!time.left())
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

/// Whether @p client read a GOAWAY of its server (the client's own record; defined after the test peer).
[[nodiscard]] bool read_a_goaway(qb::http3::Client const &client);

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
// server's, with no failure (a response the server sent stays its own).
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
    ASSERT_TRUE(client->connect(nullptr));
    ASSERT_TRUE(pump([&] { return client->is_connected(); }));
    client->set_request_timeout(250ms);
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri(http3_client_failure_test::origin(port) + "/hold")},
                                     [&](qb::http::Response response) { outcome.take(std::move(response)); }));
    ASSERT_EQ(client->get_active_request_count(), 1u) << "the case proves nothing: the request waits";
    EXPECT_TRUE(pump([&] { return outcome.count > 0; })) << "the client never answered";
    EXPECT_EQ(outcome.status, 408) << outcome.text();
    EXPECT_EQ(outcome.failure, client_errc::timeout) << outcome.text();
    EXPECT_EQ(outcome.body.find("while pending"), std::string::npos) << outcome.text();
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
    ASSERT_TRUE(pump([&] { return client->get_active_request_count() == 1; })) << "the case proves nothing: the request never left the queue";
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
    ASSERT_TRUE(pump([&] { return client->get_active_request_count() == 1; })) << "the case proves nothing: the request never left the queue";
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
    ASSERT_TRUE(pump([&] { return client->get_active_request_count() == 1; })) << "the case proves nothing: the first member never left";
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
    int  routed = 0; // the server read the held request: its side of the connection is up, and graceful_shutdown() reaches it
    auto server = http3_client_failure_test::server_on(port, [&routed](qb::http3::Server<> &srv) {
        srv.router().get("/counted-hold", [&routed](std::shared_ptr<http3_client_failure_test::H3Ctx>) { ++routed; });
    });
    ASSERT_TRUE(server);
    Outcome held, refused;
    auto    client = http3_client_failure_test::client_of(port);
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri(http3_client_failure_test::origin(port) + "/counted-hold")},
                                     [&](qb::http::Response response) { held.take(std::move(response)); }));
    ASSERT_TRUE(pump([&] { return routed == 1; })) << "the server never read the held request";
    server->graceful_shutdown();
    ASSERT_TRUE(pump([&] { return http3_client_failure_test::read_a_goaway(*client); })) << "the client never read the notice";
    static_cast<void>(client->push_request(qb::http::Request{qb::io::uri(http3_client_failure_test::origin(port) + "/ok")},
                                           [&](qb::http::Response response) { refused.take(std::move(response)); }));
    EXPECT_TRUE(pump([&] { return refused.count > 0; }));
    EXPECT_EQ(refused.status, 503) << refused.text();
    EXPECT_EQ(refused.failure, client_errc::unavailable) << refused.text();
    client->disconnect();
    server->close();
}

// A live path of a qb server: drain() while the server has not completed the connection's handshake -- it serves
// nothing then: its GOAWAY names stream 0 and every request on the connection is rejected, H3_REQUEST_REJECTED, never
// routed (http3.h, drain()). The order is forced, not raced: drain() is called from the client's connect callback,
// which runs inside the client's own handshake completion, before the server has read the client's Finished; the
// request, pushed before the connection, is submitted after that callback. The server processed none of it (its
// handler never ran): `not_processed` -- 503 at the GOAWAY, or 502 at the stream's H3_REQUEST_REJECTED, whichever the
// client reads first (both measured, the GOAWAY 9 times in 10). It was retried up to twenty times for its premise.
TEST_F(Http3ClientFailure, ARequestTheServerRejectedFailsNotProcessed) {
    std::atomic<int> served{0};
    auto             server = http3_client_failure_test::server_on(port, [&served](qb::http3::Server<> &srv) {
        srv.router().get("/counted", [&served](std::shared_ptr<http3_client_failure_test::H3Ctx> ctx) {
            ++served;
            ctx->response().status() = qb::http::status::OK;
            ctx->complete();
        });
    });
    ASSERT_TRUE(server);
    Outcome outcome;
    bool    drained_in_the_callback = false;
    auto    client                  = http3_client_failure_test::client_of(port);
    client->set_auto_reconnect(false);
    ASSERT_TRUE(client->connect([&](bool ok, std::string const &) {
        if (ok)
            drained_in_the_callback = server->drain(2s); // inside the client's handshake completion
    }));
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri(http3_client_failure_test::origin(port) + "/counted")},
                                     [&](qb::http::Response response) { outcome.take(std::move(response)); }));
    EXPECT_TRUE(pump([&] { return outcome.count > 0; })) << "the client never answered";
    ASSERT_TRUE(drained_in_the_callback) << "the drain was not called from the connect callback";
    EXPECT_EQ(served.load(), 0) << "the server routed the request: the case proves nothing";
    EXPECT_EQ(outcome.failure, client_errc::not_processed) << outcome.text();
    client->disconnect();
    static_cast<void>(pump([] { return false; }, 50ms));
    server->close();
}

// ------------------------------------------------------------------------------------------- a GOAWAY, its identifier
// The test gives the GOAWAY's identifier: nghttp3 picks its own -- the largest for a shutdown notice, the first request
// a server has not read for its final GOAWAY -- and a qb server reads a request as it arrives. What a real server does
// that produces it (RFC 9114 §5.2): a GOAWAY whose identifier is below a request stream the client already opened --
// one the server will not process. The seam is the one this client already has for its tests (`ClientTestPeer`, a
// friend declared by client.h, defined here, in the test alone): it calls the private callback nghttp3 calls, with what
// nghttp3 gives it -- the identifier, nothing else.
namespace qb::http3 {
struct ClientTestPeer {
    static void
    goaway(Client &client, std::uint64_t const last_stream_id) {
        client.on_http3_shutdown(0, last_stream_id);
    }
    /// The stream close nghttp3 tells the client of, with the code the server's reset carried.
    static void
    stream_closed(Client &client, std::uint64_t const stream_id, std::uint64_t const app_error_code) {
        client.on_http3_stream_closed(stream_id, app_error_code);
    }
    /// The close the client makes when nghttp3's read or write finds an error of the server's -- what h3_connection does
    /// with a negative read: an application error code and a reason (Huly QB-1284).
    static void
    protocol_error(Client &client) {
        client.close_http3_connection(0, 0x0101 /* H3_GENERAL_PROTOCOL_ERROR */, "HTTP/3 protocol read error");
    }
    /// The client connection's own refusal of the response of its one request in flight, as its header callback makes it
    /// for a field past its limits (Huly QB-1284).
    static void discard_response(Client &client);
    /// nghttp3's own refusal of the stream of the client's one request in flight (Huly QB-1284).
    static void library_refuses(Client &client);
    /// Whether a response had begun on the client's stream @p stream_id (the connection's own record).
    static bool
    response_begun(Client &client, std::uint64_t const stream_id) {
        return client._h3 && client._h3->response_begun(stream_id);
    }
    /// Whether the client read a GOAWAY: it opens no stream more.
    static bool
    remote_shutdown(Client const &client) {
        return client._remote_shutdown;
    }
    /// The requests waiting in the client's queue, and those on a stream (Huly QB-1284).
    static std::size_t
    queued(Client const &client) {
        return client._pending_requests.size();
    }
    static std::size_t
    in_flight(Client const &client) {
        return client._active_requests.size();
    }
    /// The stream of the client's latest request in flight; 0 when none.
    static std::uint64_t
    last_stream_in_flight(Client const &client) {
        std::uint64_t last = 0;
        for (auto const &[stream_id, ctx] : client._active_requests)
            last = std::max(last, stream_id);
        return last;
    }
    /// The client's connect attempts.
    static std::uint64_t
    connect_attempts(Client const &client) {
        return client._connect_attempt;
    }
    /// The registry of requests in flight grown to @p grown requests, then emptied: as if that many had been in flight
    /// at once and every one was answered (Huly QB-1284).
    static void
    grow_then_empty(Client &client, std::size_t const grown) {
        const std::uint64_t base = std::uint64_t{1} << 40; // ids and streams no request of the client's own has
        for (std::size_t i = 0; i < grown; ++i) {
            auto context        = std::make_unique<RequestContext>();
            context->request_id = base + i;
            context->stream_id  = base + 4 * i;
            client._active_requests.hold(base + 4 * i, context);
        }
        for (std::size_t i = 0; i < grown; ++i) {
            const auto held = client._active_requests.find(base + 4 * i);
            ASSERT_TRUE(held != client._active_requests.end()) << "request " << i << " was not held";
            static_cast<void>(client._active_requests.release(held));
        }
    }
    /// The slots a walk of the registry reads, and the requests its index of ids holds.
    static std::size_t
    registry_slots(Client const &client) {
        return client._active_requests.slots();
    }
    static std::size_t
    indexed(Client const &client) {
        return client._active_requests.indexed();
    }
    /// The entries of the registry the timeouts and the cancellations have read.
    static std::uint64_t
    timing_out_reads(Client const &client) {
        return client._step_reads.timing_out;
    }
    static std::uint64_t
    cancelling_reads(Client const &client) {
        return client._step_reads.cancelling;
    }
    /// The timer of the request @p id fires, as the loop fires it.
    static void
    timer_fires(Client &client, request_id const id) {
        client.request_timed_out(id);
    }
    /// The requests that wait which the steps about one request have read, and the lookups of the registry the pushes
    /// taken back have made.
    static std::uint64_t
    waiting_reads(Client const &client) {
        return client._step_reads.waiting;
    }
    static std::uint64_t
    taking_back_reads(Client const &client) {
        return client._step_reads.taking_back;
    }
    /// The request @p id, or the batch @p batch, taken back as the push an exception leaves takes it back.
    static void
    taken_back(Client &client, request_id const id, std::uint64_t const batch) {
        client.withdraw(id, batch);
    }
    /// The batch pushed last.
    static std::uint64_t
    last_batch(Client const &client) {
        return client._next_batch_id - 1;
    }
    /// An answer owed to the request @p id or to the batch @p batch, as the client keeps one for its turn; and the
    /// answers owed that the pushes taken back have read.
    static void
    owe(Client &client, std::function<void()> answer, request_id const id, std::uint64_t const batch = 0) {
        client.owe(std::move(answer), id, batch);
    }
    static std::uint64_t
    owed_reads(Client const &client) {
        return client._step_reads.owed;
    }
    /// The ids of the requests that wait, the first to be sent first; and read from the last pushed.
    static std::vector<request_id>
    waiting_order(Client const &client) {
        std::vector<request_id> order;
        for (auto const *waits = client._pending_requests.first(); waits != nullptr; waits = waits->waits_behind)
            order.push_back(waits->request_id);
        return order;
    }
    static std::vector<request_id>
    waiting_order_from_the_last(Client const &client) {
        std::vector<request_id> order;
        for (auto const *waits = client._pending_requests.last(); waits != nullptr; waits = waits->waits_ahead)
            order.push_back(waits->request_id);
        return order;
    }
    /// The requests that wait with no timer armed.
    static std::size_t
    waiting_untimed(Client const &client) {
        std::size_t untimed = 0;
        for (auto const *waits = client._pending_requests.first(); waits != nullptr; waits = waits->waits_behind)
            untimed += waits->timed && waits->timer ? 0 : 1;
        return untimed;
    }
    /// As if the request @p id, which waits, had been pushed @p ago earlier.
    static void
    waiting_pushed_earlier(Client &client, request_id const id, std::chrono::seconds const ago) {
        std::uint64_t unread = 0;
        auto *const   waits  = client._pending_requests.of(id, unread);
        ASSERT_TRUE(waits != nullptr) << "request " << id << " does not wait";
        waits->created_at -= ago;
    }
    /// As if the request in flight @p id had been pushed @p ago earlier.
    static void
    pushed_earlier(Client &client, request_id const id, std::chrono::seconds const ago) {
        const auto held = client._active_requests.of_request(id);
        ASSERT_TRUE(held != client._active_requests.end()) << "request " << id << " is not in flight";
        held->second->created_at -= ago;
    }
    /// The client's queue of requests and its registry of the requests in flight (Huly QB-1284).
    using waiting_requests_type   = decltype(Client::_pending_requests);
    using in_flight_requests_type = decltype(Client::_active_requests);
};
} // namespace qb::http3

template <>
struct qb::protocol::http3::ConnectionTestPeer<qb::protocol::http3::connection<qb::http3::Client>> {
    using Connection = qb::protocol::http3::connection<qb::http3::Client>;
    static void
    discard_response(Connection &connection, std::uint64_t const stream_id) {
        connection.discard_response(stream_id, connection.state_for(stream_id));
    }
    /// What nghttp3 does for a stream it finds malformed: it asks the owner, through its two callbacks, to send
    /// STOP_SENDING and to reset the stream, H3_MESSAGE_ERROR -- the callbacks called as nghttp3 calls them.
    static void
    library_refuses(Connection &connection, std::uint64_t const stream_id) {
        static_cast<void>(Connection::stop_sending_cb(connection._conn, static_cast<int64_t>(stream_id), NGHTTP3_H3_MESSAGE_ERROR,
                                                      connection._anchor.get(), nullptr));
        static_cast<void>(Connection::reset_stream_cb(connection._conn, static_cast<int64_t>(stream_id), NGHTTP3_H3_MESSAGE_ERROR,
                                                      connection._anchor.get(), nullptr));
    }
};

bool
http3_client_failure_test::read_a_goaway(qb::http3::Client const &client) {
    return qb::http3::ClientTestPeer::remote_shutdown(client);
}

void
qb::http3::ClientTestPeer::library_refuses(Client &client) {
    ASSERT_TRUE(client._h3);
    ASSERT_EQ(client._active_requests.size(), 1u);
    qb::protocol::http3::ConnectionTestPeer<Client::h3_connection>::library_refuses(*client._h3, client._active_requests.begin()->first);
}

void
qb::http3::ClientTestPeer::discard_response(Client &client) {
    ASSERT_TRUE(client._h3);
    ASSERT_EQ(client._active_requests.size(), 1u);
    qb::protocol::http3::ConnectionTestPeer<Client::h3_connection>::discard_response(*client._h3, client._active_requests.begin()->first);
}

namespace http3_client_failure_test {
/// The server's side of the requests the GOAWAY cases hold: answered when the test says.
inline std::vector<std::shared_ptr<H3Ctx>> held;

inline void
hold_route(qb::http3::Server<> &server) {
    server.router().get("/later", [](std::shared_ptr<H3Ctx> ctx) { held.push_back(std::move(ctx)); });
}

/// Answers every request the server holds, 200.
inline void
answer_held() {
    for (auto &ctx : held) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = "later";
        ctx->complete();
    }
    held.clear();
}
} // namespace http3_client_failure_test

// A GOAWAY fails AT ONCE every request in flight on a stream at or above its identifier -- `not_processed`, 503: safe
// to send again --, the queued one `unavailable`; the one below goes on to its answer (Huly QB-1284). What this holds is
// the CLIENT's mapping of a GOAWAY's identifier (on_http3_shutdown()): the server here did run the handlers of the
// requests the GOAWAY names; a server that really processed none of a request is ARequestTheServerRejectedFailsNotProcessed.
TEST_F(Http3ClientFailure, AGoawayFailsAtOnceTheRequestsInFlightAtOrAboveItsIdentifierNotProcessed) {
    http3_client_failure_test::held.clear();
    auto server = http3_client_failure_test::server_on(port, http3_client_failure_test::hold_route);
    ASSERT_TRUE(server);
    struct Release { // the contexts the server holds go before it does, on any return
        ~Release() {
            http3_client_failure_test::held.clear();
        }
    } release;
    std::vector<Outcome> outcomes(4);
    auto                 client = http3_client_failure_test::client_of(port);
    client->set_max_concurrent_streams(3); // three on streams 0, 4 and 8, the fourth queued
    for (std::size_t i = 0; i < outcomes.size(); ++i)
        ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri(http3_client_failure_test::origin(port) + "/later")},
                                         [&outcomes, i](qb::http::Response response) { outcomes[i].take(std::move(response)); }));
    ASSERT_TRUE(pump([] { return http3_client_failure_test::held.size() == 3; })) << "the server never held the three requests";
    qb::http3::ClientTestPeer::goaway(*client, 4);
    ASSERT_TRUE(pump([&] { return outcomes[1].count > 0 && outcomes[2].count > 0 && outcomes[3].count > 0; }, 1s))
        << "the requests at or above the identifier were not failed at the GOAWAY";
    for (const std::size_t i : {1u, 2u}) {
        EXPECT_EQ(outcomes[i].status, 503) << i << ": " << outcomes[i].text();
        EXPECT_EQ(outcomes[i].failure, client_errc::not_processed) << i << ": " << outcomes[i].text();
    }
    EXPECT_EQ(outcomes[3].status, 503) << "queued: " << outcomes[3].text();
    EXPECT_EQ(outcomes[3].failure, client_errc::unavailable) << "queued: " << outcomes[3].text();
    EXPECT_EQ(outcomes[0].count, 0) << "the request below the identifier was failed: " << outcomes[0].text();
    http3_client_failure_test::answer_held();
    EXPECT_TRUE(pump([&] { return outcomes[0].count > 0; })) << "the request below the identifier never got its answer";
    EXPECT_EQ(outcomes[0].status, 200) << outcomes[0].text();
    EXPECT_FALSE(outcomes[0].failure) << outcomes[0].text();
    client->disconnect();
    server->close();
}

// A GOAWAY that places above its identifier a stream on which a response had BEGUN -- the server's handler began a
// streamed response, whose head and a part reached the client, or its head alone -- comes from a server that contradicts
// itself: the client claims nothing, `connection_closed`, 503, the text saying a response had begun; the request on
// which nothing was received fails `not_processed` as before (Huly QB-1284). The GOAWAY is the test's, through
// ClientTestPeer: what this holds is the client's mapping of it, on requests whose handlers ran.
TEST_F(Http3ClientFailure, AGoawayOverAResponseBegunFailsConnectionClosedAndOverNothingNotProcessed) {
    http3_client_failure_test::held.clear();
    std::vector<std::shared_ptr<void>> begun; // the streamed responses, kept open
    auto                               server = http3_client_failure_test::server_on(port, [&begun](qb::http3::Server<> &srv) {
        http3_client_failure_test::hold_route(srv);
        srv.router().get("/begun", [&begun](std::shared_ptr<http3_client_failure_test::H3Ctx> ctx) {
            ctx->response().status() = qb::http::status::OK;
            auto stream              = ctx->begin_stream();
            (void) stream->write("half");
            begun.push_back(std::move(stream));
            http3_client_failure_test::held.push_back(std::move(ctx));
        });
        srv.router().get("/head", [&begun](std::shared_ptr<http3_client_failure_test::H3Ctx> ctx) { // the head alone
            ctx->response().status() = qb::http::status::OK;
            begun.push_back(ctx->begin_stream());
            http3_client_failure_test::held.push_back(std::move(ctx));
        });
    });
    ASSERT_TRUE(server);
    struct Release {
        std::vector<std::shared_ptr<void>> &streams;
        ~Release() {
            streams.clear();
            http3_client_failure_test::held.clear();
        }
    } release{begun};
    std::vector<Outcome> outcomes(3);
    auto                 client = http3_client_failure_test::client_of(port);
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri(http3_client_failure_test::origin(port) + "/begun")},
                                     [&outcomes](qb::http::Response response) { outcomes[0].take(std::move(response)); }));
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri(http3_client_failure_test::origin(port) + "/later")},
                                     [&outcomes](qb::http::Response response) { outcomes[1].take(std::move(response)); }));
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri(http3_client_failure_test::origin(port) + "/head")},
                                     [&outcomes](qb::http::Response response) { outcomes[2].take(std::move(response)); }));
    ASSERT_TRUE(pump([] { return http3_client_failure_test::held.size() == 3; })) << "the server never held the three requests";
    ASSERT_TRUE(pump([&] { return qb::http3::ClientTestPeer::response_begun(*client, 0); })) << "the begun response never reached the client";
    ASSERT_TRUE(pump([&] { return qb::http3::ClientTestPeer::response_begun(*client, 8); })) << "the head never reached the client";
    qb::http3::ClientTestPeer::goaway(*client, 0);
    ASSERT_TRUE(pump([&] { return outcomes[0].count > 0 && outcomes[1].count > 0 && outcomes[2].count > 0; }, 1s))
        << "the GOAWAY failed nothing";
    EXPECT_EQ(outcomes[0].status, 503) << outcomes[0].text();
    EXPECT_EQ(outcomes[0].failure, client_errc::connection_closed) << "a response had begun: " << outcomes[0].text();
    EXPECT_NE(outcomes[0].body.find("a response had begun"), std::string::npos) << outcomes[0].text();
    EXPECT_EQ(outcomes[2].failure, client_errc::connection_closed) << "the head alone had arrived: " << outcomes[2].text();
    EXPECT_EQ(outcomes[1].status, 503) << outcomes[1].text();
    EXPECT_EQ(outcomes[1].failure, client_errc::not_processed) << "nothing received: " << outcomes[1].text();
    client->disconnect();
    server->close();
}

// A later GOAWAY with a smaller identifier fails what it names, at once; one with a LARGER identifier -- a connection
// error by the RFC (§5.2: "MUST NOT increase"), which nghttp3 refuses on the wire before any callback -- reaches the
// client through the seam alone, and fails nothing more: what it names was failed already.
TEST_F(Http3ClientFailure, ALaterGoawayWithASmallerIdentifierFailsWhatItNamesAndALargerOneNothingMore) {
    http3_client_failure_test::held.clear();
    auto server = http3_client_failure_test::server_on(port, http3_client_failure_test::hold_route);
    ASSERT_TRUE(server);
    struct Release { // the contexts the server holds go before it does, on any return
        ~Release() {
            http3_client_failure_test::held.clear();
        }
    } release;
    std::vector<Outcome> outcomes(3);
    auto                 client = http3_client_failure_test::client_of(port);
    client->set_max_concurrent_streams(3);
    for (std::size_t i = 0; i < outcomes.size(); ++i)
        ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri(http3_client_failure_test::origin(port) + "/later")},
                                         [&outcomes, i](qb::http::Response response) { outcomes[i].take(std::move(response)); }));
    ASSERT_TRUE(pump([] { return http3_client_failure_test::held.size() == 3; }));
    qb::http3::ClientTestPeer::goaway(*client, 8);
    ASSERT_TRUE(pump([&] { return outcomes[2].count > 0; }, 1s));
    EXPECT_EQ(outcomes[2].failure, client_errc::not_processed) << outcomes[2].text();
    qb::http3::ClientTestPeer::goaway(*client, 12); // larger: nothing more
    pump([] { return false; }, 100ms);
    EXPECT_EQ(outcomes[0].count + outcomes[1].count, 0) << "a GOAWAY with a larger identifier failed a request below the first one";
    qb::http3::ClientTestPeer::goaway(*client, 4); // smaller: the request on stream 4
    ASSERT_TRUE(pump([&] { return outcomes[1].count > 0; }, 1s));
    EXPECT_EQ(outcomes[1].status, 503) << outcomes[1].text();
    EXPECT_EQ(outcomes[1].failure, client_errc::not_processed) << outcomes[1].text();
    EXPECT_EQ(outcomes[0].count, 0) << outcomes[0].text();
    http3_client_failure_test::answer_held();
    EXPECT_TRUE(pump([&] { return outcomes[0].count > 0; }));
    EXPECT_EQ(outcomes[0].status, 200) << outcomes[0].text();
    client->disconnect();
    server->close();
}

// The server's H3_REQUEST_REJECTED on a request's stream: it processed none of it (RFC 9114 §4.1.1, §8.1) --
// `not_processed`, 502, the code named. A qb server rejects a request only at or above its GOAWAY's identifier, which
// fails it first (above): the stream's close is given by the seam, with the code, as nghttp3 tells it.
TEST_F(Http3ClientFailure, AStreamTheServerRejectedFailsNotProcessedNamingTheCode) {
    http3_client_failure_test::held.clear();
    auto server = http3_client_failure_test::server_on(port, http3_client_failure_test::hold_route);
    ASSERT_TRUE(server);
    struct Release { // the contexts the server holds go before it does, on any return
        ~Release() {
            http3_client_failure_test::held.clear();
        }
    } release;
    Outcome outcome;
    auto    client = http3_client_failure_test::client_of(port);
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri(http3_client_failure_test::origin(port) + "/later")},
                                     [&](qb::http::Response response) { outcome.take(std::move(response)); }));
    ASSERT_TRUE(pump([] { return http3_client_failure_test::held.size() == 1; })) << "the request never reached the server";
    qb::http3::ClientTestPeer::stream_closed(*client, 0, 0x10b); // H3_REQUEST_REJECTED on the request's stream, 0
    ASSERT_TRUE(pump([&] { return outcome.count > 0; }, 1s));
    EXPECT_EQ(outcome.status, 502) << outcome.text();
    EXPECT_EQ(outcome.failure, client_errc::not_processed) << outcome.text();
    EXPECT_NE(outcome.body.find("H3_REQUEST_REJECTED"), std::string::npos) << "the code is not named: " << outcome.text();
    client->disconnect();
    server->close();
}

// ------------------------------------------------------------------------------------- every site that sets a value
// One case per site the arm mutants found unread (Huly QB-1284): the rule from both sides -- what was never written reads
// `unavailable` (or `refused`, the client's own refusal), what was written never does.

// The client destroyed under a request in flight: that request fails `connection_closed` (it was written); the one
// queued behind it, never written, `unavailable`; a push its callback makes under the destructor -- a single request
// and a batch -- is answered at once, `unavailable`.
TEST_F(Http3ClientFailure, TheClientsDestructionFailsWhatItWroteConnectionClosedAndAnswersAPushFromItsCallbacksUnavailable) {
    auto server = http3_client_failure_test::server_on(port);
    ASSERT_TRUE(server);
    Outcome                         in_flight, queued, pushed;
    std::vector<qb::http::Response> batch;
    bool                            batch_heard = false;
    const auto                      origin      = http3_client_failure_test::origin(port);
    {
        auto        client = http3_client_failure_test::client_of(port);
        auto *const raw    = client.get();
        client->set_max_concurrent_streams(1);
        ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri(origin + "/hold")}, [&, raw](qb::http::Response response) {
            in_flight.take(std::move(response));
            static_cast<void>(raw->push_request(qb::http::Request{qb::io::uri(origin + "/ok")},
                                                [&pushed](qb::http::Response r) { pushed.take(std::move(r)); }));
            std::vector<qb::http::Request> members;
            members.emplace_back(qb::io::uri(origin + "/ok"));
            members.emplace_back(qb::io::uri(origin + "/ok"));
            static_cast<void>(raw->push_requests(std::move(members), [&](std::vector<qb::http::Response> answers) {
                batch       = std::move(answers);
                batch_heard = true;
            }));
        }));
        ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri(origin + "/hold")},
                                         [&](qb::http::Response response) { queued.take(std::move(response)); }));
        EXPECT_TRUE(pump([&] { return client->is_connected(); })) << "the client never connected";
        ASSERT_TRUE(pump([&] { return client->get_active_request_count() == 1; }))
            << "the case proves nothing: the request never left the queue";
    } // the client's destruction
    http3_client_failure_test::pump([] { return false; }, 30ms);
    EXPECT_EQ(in_flight.status, 503) << in_flight.text();
    EXPECT_EQ(in_flight.failure, client_errc::connection_closed) << "in flight: " << in_flight.text();
    EXPECT_EQ(queued.failure, client_errc::unavailable) << "queued: " << queued.text();
    EXPECT_EQ(pushed.count, 1) << pushed.text();
    EXPECT_EQ(pushed.failure, client_errc::unavailable) << "pushed under the destructor: " << pushed.text();
    ASSERT_TRUE(batch_heard) << "the batch pushed under the destructor was not answered";
    ASSERT_EQ(batch.size(), 2u);
    for (auto const &member : batch)
        EXPECT_EQ(member.failure, client_errc::unavailable);
    server->close();
}

// What the client refuses where it is pushed, before writing anything: `refused`, 400 -- a request-target it cannot
// send (a SP in the query), another origin than its own.
TEST_F(Http3ClientFailure, EachRequestTheClientRefusesWhereItIsPushedIsRefused) {
    for (char const *url : {"https://127.0.0.1:9/f?a b", "https://127.0.0.2:9/f"}) {
        SCOPED_TRACE(url);
        Outcome outcome;
        auto    client = qb::http3::make_client("https://127.0.0.1:9");
        static_cast<void>(
            client->push_request(qb::http::Request{qb::io::uri(url)}, [&](qb::http::Response response) { outcome.take(std::move(response)); }));
        EXPECT_TRUE(pump([&] { return outcome.count > 0; }));
        EXPECT_EQ(outcome.status, 400) << outcome.text();
        EXPECT_EQ(outcome.failure, client_errc::refused) << outcome.text();
    }
}

// A batch member past the client's pending limit is answered at its index, never written: `unavailable`, 503.
TEST_F(Http3ClientFailure, ABatchMemberPastThePendingLimitFailsUnavailable) {
    auto server = http3_client_failure_test::server_on(port);
    ASSERT_TRUE(server);
    std::vector<qb::http::Response> responses;
    bool                            heard  = false;
    auto                            client = http3_client_failure_test::client_of(port);
    client->set_max_concurrent_streams(1);
    client->set_max_pending_requests(1);
    client->set_request_timeout(1s);
    std::vector<qb::http::Request> requests;
    for (int i = 0; i < 3; ++i)
        requests.emplace_back(qb::io::uri(http3_client_failure_test::origin(port) + "/hold"));
    static_cast<void>(client->push_requests(std::move(requests), [&](std::vector<qb::http::Response> answers) {
        responses = std::move(answers);
        heard     = true;
    }));
    EXPECT_TRUE(pump([&] { return heard; }, 8s)) << "the batch was never answered";
    ASSERT_EQ(responses.size(), 3u);
    EXPECT_EQ(responses[1].status().code(), 503);
    EXPECT_EQ(responses[1].failure, client_errc::unavailable) << "the member past the limit";
    client->disconnect();
    server->close();
}

// Where the request is submitted: a field no HTTP/1.1 peer could receive is the request's own fault -- `refused`, 400,
// no stream opened --; more regular fields than the engine takes (qb::http::protocol_limits::MAX_HEADERS_COUNT) is a
// request the engine refuses, a stream opened and reset for it, nothing written -- `unavailable`, 503.
TEST_F(Http3ClientFailure, ARequestRefusedWhereItIsSubmittedFailsRefusedForAFieldAndUnavailableForTheEngine) {
    auto server = http3_client_failure_test::server_on(port);
    ASSERT_TRUE(server);
    Outcome field, engine;
    auto    client = http3_client_failure_test::client_of(port);
    ASSERT_TRUE(client->connect(nullptr));
    ASSERT_TRUE(pump([&] { return client->is_connected(); })) << "the client never connected";
    qb::http::Request broken{qb::io::uri(http3_client_failure_test::origin(port) + "/ok")};
    broken.set_header("X-Broken", "a\r\nb: c");
    static_cast<void>(client->push_request(std::move(broken), [&](qb::http::Response response) { field.take(std::move(response)); }));
    qb::http::Request crowded{qb::io::uri(http3_client_failure_test::origin(port) + "/ok")};
    for (std::size_t i = 0; i <= qb::http::protocol_limits::MAX_HEADERS_COUNT; ++i)
        crowded.set_header("x-n" + std::to_string(i), "1");
    static_cast<void>(client->push_request(std::move(crowded), [&](qb::http::Response response) { engine.take(std::move(response)); }));
    EXPECT_TRUE(pump([&] { return field.count > 0 && engine.count > 0; }));
    EXPECT_EQ(field.status, 400) << field.text();
    EXPECT_EQ(field.failure, client_errc::refused) << field.text();
    EXPECT_EQ(engine.status, 503) << engine.text();
    EXPECT_EQ(engine.failure, client_errc::unavailable) << engine.text();
    EXPECT_EQ(engine.body, "Failed to submit HTTP/3 request") << engine.text();
    client->disconnect();
    server->close();
}

// A request whose submission ends its connection -- the transport closes it under an upload's sends, on a connection
// that is up -- was submitted, its stream written: `connection_closed`, 503, never `unavailable`.
TEST_F(Http3ClientFailure, ARequestWhoseSubmissionClosesItsConnectionFailsConnectionClosed) {
    auto server = http3_client_failure_test::server_on(port);
    ASSERT_TRUE(server);
    Outcome outcome;
    auto    client = http3_client_failure_test::client_of(port);
    client->set_auto_reconnect(false);
    auto settings                     = client->settings();
    settings.max_pending_stream_bytes = 16 * 1024;
    client->set_settings(settings);
    auto backend           = std::make_unique<qb::http::test::HeldQuicBackend>();
    backend->overfill_past = 1024; // a send of the upload below closes the transport
    client->set_backend(std::move(backend));
    ASSERT_TRUE(client->connect(nullptr));
    ASSERT_TRUE(pump([&] { return client->is_connected(); })) << "the client never connected";
    qb::http::Request upload{qb::http::method::POST, qb::io::uri(http3_client_failure_test::origin(port) + "/upload")};
    upload.body() = std::string(256 * 1024, 'x');
    static_cast<void>(client->push_request(std::move(upload), [&](qb::http::Response response) { outcome.take(std::move(response)); }));
    EXPECT_TRUE(pump([&] { return outcome.count > 0; }));
    EXPECT_EQ(outcome.body, "HTTP/3 connection closed during request submission") << "the case proves nothing: " << outcome.text();
    EXPECT_EQ(outcome.status, 503) << outcome.text();
    EXPECT_EQ(outcome.failure, client_errc::connection_closed) << outcome.text();
    server->close();
}

// The client's own refusal of a response for another cause than the body limit -- a field or a section past its limits
// (discard_response()), a malformed one (refuse_stream()) -- resets the stream: the request fails `protocol`, 502. A qb
// server sends none of those (it bounds what it sends by the limits the client reads with: a value of 8193 octets, 101
// fields, a content-length its body contradicts -- each measured, the server cancels the stream, H3_REQUEST_CANCELLED),
// so the test applies the client connection's own discard_response() to a request in flight, through its test peer
// (Huly QB-1284). The real path was tried first: a client whose own field limits are under what the server may send --
// none can be made, the client's limits being protocol_limits' constants, the ones the qb server bounds what it sends
// by. What this holds is the client's mapping of its own refusal (refused_by_this_side()); the limit checks of the
// header callback that call discard_response() are not run by it.
TEST_F(Http3ClientFailure, AResponseTheClientRefusesForItsFieldsFailsProtocol) {
    auto server = http3_client_failure_test::server_on(port);
    ASSERT_TRUE(server);
    Outcome outcome;
    auto    client = http3_client_failure_test::client_of(port);
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri(http3_client_failure_test::origin(port) + "/hold")},
                                     [&](qb::http::Response response) { outcome.take(std::move(response)); }));
    ASSERT_TRUE(pump([&] { return client->get_active_request_count() == 1; })) << "the request never left";
    qb::http3::ClientTestPeer::discard_response(*client);
    EXPECT_TRUE(pump([&] { return outcome.count > 0; })) << "the client never answered";
    EXPECT_EQ(outcome.status, 502) << outcome.text();
    EXPECT_EQ(outcome.failure, client_errc::protocol) << outcome.text();
    client->disconnect();
    server->close();
}

// A response nghttp3 itself refuses -- a stream it finds malformed: it asks the client, through its stop_sending and
// reset_stream callbacks, to stop the stream and reset it, H3_MESSAGE_ERROR -- is this side's refusal: `protocol`, 502,
// as the client's own discard. It read as the server's reset, `stream_reset` "(H3_MESSAGE_ERROR)" (Huly QB-1284). A qb
// server sends nothing nghttp3 finds malformed, so the test calls the two callbacks as nghttp3 calls them, through the
// connection's test peer.
TEST_F(Http3ClientFailure, AResponseNghttp3ItselfRefusesFailsProtocol) {
    auto server = http3_client_failure_test::server_on(port);
    ASSERT_TRUE(server);
    Outcome outcome;
    auto    client = http3_client_failure_test::client_of(port);
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri(http3_client_failure_test::origin(port) + "/hold")},
                                     [&](qb::http::Response response) { outcome.take(std::move(response)); }));
    ASSERT_TRUE(pump([&] { return client->get_active_request_count() == 1; })) << "the request never left";
    qb::http3::ClientTestPeer::library_refuses(*client);
    EXPECT_TRUE(pump([&] { return outcome.count > 0; })) << "the client never answered";
    EXPECT_EQ(outcome.status, 502) << outcome.text();
    EXPECT_EQ(outcome.failure, client_errc::protocol) << outcome.text();
    client->disconnect();
    server->close();
}

// A request in flight whose connection the server ends -- its close, no error QUIC carries -- was written:
// `connection_closed`, 503; the same end after the client closed the connection for an error of the server's (what
// nghttp3's read error does, through the test's seam): `protocol`.
TEST_F(Http3ClientFailure, ARequestInFlightFailsConnectionClosedAtTheServersCloseAndProtocolAtTheClientsOwnForAnError) {
    for (const bool protocol_error : {false, true}) {
        SCOPED_TRACE(protocol_error);
        auto server = http3_client_failure_test::server_on(port);
        ASSERT_TRUE(server);
        Outcome outcome;
        auto    client = http3_client_failure_test::client_of(port);
        client->set_auto_reconnect(false);
        ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri(http3_client_failure_test::origin(port) + "/hold")},
                                         [&](qb::http::Response response) { outcome.take(std::move(response)); }));
        EXPECT_TRUE(pump([&] { return client->is_connected(); })) << "the client never connected";
        ASSERT_TRUE(pump([&] { return client->get_active_request_count() == 1; })) << "the case proves nothing: the request is not in flight";
        if (protocol_error)
            qb::http3::ClientTestPeer::protocol_error(*client);
        else
            server->close();
        EXPECT_TRUE(pump([&] { return outcome.count > 0; }));
        EXPECT_EQ(outcome.status, 503) << outcome.text();
        EXPECT_EQ(outcome.failure,
                  protocol_error ? qb::http::make_error_code(client_errc::protocol) : qb::http::make_error_code(client_errc::connection_closed))
            << outcome.text();
        client.reset();
        server->close();
        http3_client_failure_test::pump([] { return false; }, 30ms);
        port = qb::http::test::ephemeral_udp_port();
    }
}

// A push awaited from a callback of a close -- the application's disconnect() failing what it carried -- is answered at
// once, never written: `unavailable`, 503, a single request and a batch alike (both awaited inside that callback).
TEST_F(Http3ClientFailure, APushAwaitedFromACallbackOfACloseFailsUnavailable) {
    auto server = http3_client_failure_test::server_on(port);
    ASSERT_TRUE(server);
    Outcome                         single;
    std::vector<qb::http::Response> batch;
    bool                            single_done = false, batch_done = false;
    auto                            client = http3_client_failure_test::client_of(port);
    client->set_auto_reconnect(false);
    const auto origin         = http3_client_failure_test::origin(port);
    auto const awaited_single = [&]() -> qb::io::async::task<void> {
        auto response = co_await client->push_request(qb::http::Request{qb::io::uri(origin + "/ok")});
        single.take(std::move(response));
        single_done = true;
    };
    auto const awaited_batch = [&]() -> qb::io::async::task<void> {
        std::vector<qb::http::Request> members;
        members.emplace_back(qb::io::uri(origin + "/ok"));
        batch      = co_await client->push_requests(std::move(members));
        batch_done = true;
    };
    std::optional<qb::io::async::task<void>> first, second;
    ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri(origin + "/hold")}, [&](qb::http::Response) {
        first.emplace(awaited_single()); // inside the close's failure callback, both
        first->handle().resume();
        second.emplace(awaited_batch());
        second->handle().resume();
    }));
    EXPECT_TRUE(pump([&] { return client->is_connected(); })) << "the client never connected";
    http3_client_failure_test::pump([] { return false; }, 100ms);
    client->disconnect();
    EXPECT_TRUE(pump([&] { return single_done && batch_done; })) << "the awaited pushes were not answered";
    EXPECT_EQ(single.status, 503) << single.text();
    EXPECT_EQ(single.failure, client_errc::unavailable) << single.text();
    ASSERT_EQ(batch.size(), 1u);
    EXPECT_EQ(batch[0].failure, client_errc::unavailable);
    server->close();
}

// A name the resolver refuses -- a label of 70 octets, past DNS's 63: no server is asked -- never connects: `unavailable`,
// 503, the text the resolver's own sentence: the client resolves the host itself, and keeps the resolver's answer (Huly
// QB-1284). It said "Unable to start QUIC connection" alone.
TEST_F(Http3ClientFailure, ANameTheResolverRefusesFailsUnavailableInTheResolversWords) {
    const std::string name = std::string(70, 'b') + ".com";
    std::error_code   said;
    ASSERT_TRUE(qb::io::tcp::resolve_endpoints(AF_INET, name, port, said).empty());
    ASSERT_TRUE(said) << "the resolver answered nothing";
    Outcome outcome; // before the client, which answers at its end
    {
        auto client = qb::http3::make_client("https://" + name + ":" + std::to_string(port));
        client->set_verify_peer(false);
        client->set_auto_reconnect(false);
        ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri("https://" + name + ":" + std::to_string(port) + "/f")},
                                         [&](qb::http::Response response) { outcome.take(std::move(response)); }));
        EXPECT_TRUE(pump([&] { return outcome.count > 0; }));
    }
    EXPECT_EQ(outcome.status, 503) << outcome.text();
    EXPECT_EQ(outcome.failure, client_errc::unavailable) << outcome.text();
    EXPECT_NE(outcome.body.find(said.message()), std::string::npos) << "the resolver's sentence is not named: " << outcome.text();
}

// A client whose origin names no host ("https:///") turns a relative request into one with none: `refused`, 400, "HTTP/3
// request URI is missing a host" -- nothing written.
TEST_F(Http3ClientFailure, ARequestWithNoHostIsRefused) {
    Outcome outcome;
    auto    client = qb::http3::make_client("https:///");
    static_cast<void>(
        client->push_request(qb::http::Request{qb::io::uri("/f")}, [&](qb::http::Response response) { outcome.take(std::move(response)); }));
    EXPECT_TRUE(pump([&] { return outcome.count > 0; }));
    EXPECT_EQ(outcome.status, 400) << outcome.text();
    EXPECT_EQ(outcome.failure, client_errc::refused) << outcome.text();
    EXPECT_EQ(outcome.body, "HTTP/3 request URI is missing a host") << outcome.text();
}

// ----------------------------------------------------------------------------------- the server's QUIC stream credit
// A request opens a bidirectional QUIC stream, and the server gives a credit of them -- cumulative, raised by MAX_STREAMS
// as streams end (RFC 9000 §4.6). A pass that opened past it had qb-io's open throw (NGTCP2_ERR_STREAM_ID_BLOCKED): the
// push threw, and the connection was closed with everything on it. The pass now stops at the credit, as HTTP/2's stops
// at the server's stream limit: what waits is queued -- its deadline, the pending bound, `unavailable` at a GOAWAY or a
// close --, and sent when qb-io tells the credit raised (Huly QB-1284).
namespace http3_client_failure_test {
/// A server whose credit is @p credit streams at a time, with a route whose requests it holds until the test answers.
inline std::unique_ptr<qb::http3::Server<>>
server_with_credit(std::uint16_t const port, std::uint64_t const credit, std::vector<std::shared_ptr<H3Ctx>> &waiting) {
    return server_on(port, [credit, &waiting](qb::http3::Server<> &srv) {
        auto settings             = srv.settings();
        settings.max_streams_bidi = credit;
        srv.set_settings(settings);
        srv.router().get("/held", [&waiting](std::shared_ptr<H3Ctx> ctx) { waiting.push_back(std::move(ctx)); });
    });
}

/// Releases the contexts a server holds before the server goes, on any return of the case -- an ASSERT that fails
/// included: a context that outlived its server was destroyed into it.
struct Released {
    std::vector<std::shared_ptr<H3Ctx>> &held;
    ~Released() {
        held.clear();
    }
};

inline void
answer(std::shared_ptr<H3Ctx> const &ctx) {
    ctx->response().status() = qb::http::status::OK;
    ctx->response().body()   = "answered";
    ctx->complete();
}

[[nodiscard]] inline qb::http::Request
get(std::uint16_t const port, std::string const &path) {
    return qb::http::Request{qb::io::uri(origin(port) + path)};
}
} // namespace http3_client_failure_test

// Three requests against a credit of two: the third waits, and is sent once a stream ends -- the three answered, on one
// connection, nothing thrown.
TEST_F(Http3ClientFailure, ThreeRequestsAgainstACreditOfTwoAreAllAnswered) {
    std::vector<std::shared_ptr<http3_client_failure_test::H3Ctx>> waiting;
    auto                                                           server = http3_client_failure_test::server_with_credit(port, 2, waiting);
    ASSERT_TRUE(server);
    http3_client_failure_test::Released released{waiting};
    std::vector<Outcome>                outcomes(3); // what the client's callbacks write: before the client, which answers at its end
    int                                 connected = 0;
    auto                                client    = http3_client_failure_test::client_of(port);
    ASSERT_TRUE(client->connect([&connected](bool ok, std::string const &) { connected += ok ? 1 : 0; }));
    for (std::size_t i = 0; i != 3; ++i) {
        ASSERT_NO_THROW(
            ASSERT_TRUE(client->push_request(http3_client_failure_test::get(port, "/ok"),
                                             [&outcomes, i](qb::http::Response response) { outcomes[i].take(std::move(response)); })));
    }
    EXPECT_TRUE(pump([&] { return outcomes[0].count + outcomes[1].count + outcomes[2].count == 3; })) << "not every request was answered";
    for (auto const &outcome : outcomes) {
        EXPECT_EQ(outcome.status, 200) << outcome.text();
        EXPECT_FALSE(outcome.failure) << outcome.text();
    }
    EXPECT_EQ(connected, 1);
    EXPECT_TRUE(client->is_connected()) << "the connection was lost";
    client->disconnect();
    server->close();
}

// The order forced: two requests the server holds take the credit, the third is pushed on the connected client and is
// observed queued, its stream unopened (the server read two), the credit at 0; it stays so while nothing ends. The
// server answers one: the stream ends, MAX_STREAMS raises the credit, and the third is sent and answered.
TEST_F(Http3ClientFailure, ARequestPastTheCreditWaitsUntilTheServerRaisesIt) {
    std::vector<std::shared_ptr<http3_client_failure_test::H3Ctx>> waiting;
    auto                                                           server = http3_client_failure_test::server_with_credit(port, 2, waiting);
    ASSERT_TRUE(server);
    http3_client_failure_test::Released released{waiting};
    std::vector<Outcome>                outcomes(3);
    auto                                client = http3_client_failure_test::client_of(port);
    for (std::size_t i = 0; i != 2; ++i) {
        ASSERT_TRUE(client->push_request(http3_client_failure_test::get(port, "/held"),
                                         [&outcomes, i](qb::http::Response response) { outcomes[i].take(std::move(response)); }));
    }
    ASSERT_TRUE(pump([&] { return waiting.size() == 2; })) << "the server never held the two requests";
    ASSERT_NO_THROW(ASSERT_TRUE(client->push_request(http3_client_failure_test::get(port, "/ok"),
                                                     [&outcomes](qb::http::Response response) { outcomes[2].take(std::move(response)); })));
    EXPECT_EQ(client->bidirectional_streams_left(), 0u);
    EXPECT_EQ(qb::http3::ClientTestPeer::queued(*client), 1u) << "the third is not queued";
    EXPECT_EQ(qb::http3::ClientTestPeer::in_flight(*client), 2u);
    static_cast<void>(pump([] { return false; }, 100ms)); // nothing ends: the third stays queued
    EXPECT_EQ(qb::http3::ClientTestPeer::queued(*client), 1u);
    EXPECT_EQ(outcomes[2].count, 0) << outcomes[2].text();
    EXPECT_TRUE(client->is_connected());
    http3_client_failure_test::answer(waiting[0]);
    EXPECT_TRUE(pump([&] { return outcomes[2].count > 0; })) << "the third was not sent when the credit was raised";
    EXPECT_EQ(outcomes[0].status, 200) << outcomes[0].text();
    EXPECT_EQ(outcomes[2].status, 200) << outcomes[2].text();
    EXPECT_FALSE(outcomes[2].failure) << outcomes[2].text();
    http3_client_failure_test::answer(waiting[1]);
    EXPECT_TRUE(pump([&] { return outcomes[1].count > 0; }));
    EXPECT_EQ(outcomes[1].status, 200) << outcomes[1].text();
    client->disconnect();
    server->close();
}

// A request waiting for the credit keeps its deadline: 408, `timeout`, "while pending" -- its stream never opened (the
// server read two requests). Its deadline is shorter than the two in flight, so nothing ends before it.
TEST_F(Http3ClientFailure, ARequestWaitingForTheCreditKeepsItsDeadline) {
    std::vector<std::shared_ptr<http3_client_failure_test::H3Ctx>> waiting;
    auto                                                           server = http3_client_failure_test::server_with_credit(port, 2, waiting);
    ASSERT_TRUE(server);
    http3_client_failure_test::Released released{waiting};
    std::vector<Outcome>                outcomes(3);
    auto                                client = http3_client_failure_test::client_of(port);
    for (std::size_t i = 0; i != 2; ++i) {
        ASSERT_TRUE(client->push_request(http3_client_failure_test::get(port, "/held"),
                                         [&outcomes, i](qb::http::Response response) { outcomes[i].take(std::move(response)); }));
    }
    ASSERT_TRUE(pump([&] { return waiting.size() == 2; })) << "the server never held the two requests";
    client->set_request_timeout(300ms); // the third's deadline: the two in flight keep 5 s
    ASSERT_NO_THROW(ASSERT_TRUE(client->push_request(http3_client_failure_test::get(port, "/ok"),
                                                     [&outcomes](qb::http::Response response) { outcomes[2].take(std::move(response)); })));
    ASSERT_EQ(qb::http3::ClientTestPeer::queued(*client), 1u) << "the third is not queued";
    EXPECT_TRUE(pump([&] { return outcomes[2].count > 0; }, 2s)) << "the deadline was not kept";
    EXPECT_EQ(outcomes[2].status, 408) << outcomes[2].text();
    EXPECT_EQ(outcomes[2].failure, client_errc::timeout) << outcomes[2].text();
    EXPECT_NE(outcomes[2].body.find("while pending"), std::string::npos) << outcomes[2].text();
    EXPECT_EQ(waiting.size(), 2u) << "the third reached the server";
    EXPECT_EQ(outcomes[0].count + outcomes[1].count, 0);
    client->disconnect();
    server->close();
}

// The server's GOAWAY while a request waits for the credit: it fails `unavailable`, 503 -- never written --, the two in
// flight below the GOAWAY's identifier go on to their answers.
TEST_F(Http3ClientFailure, ARequestWaitingForTheCreditFailsUnavailableAtAGoaway) {
    std::vector<std::shared_ptr<http3_client_failure_test::H3Ctx>> waiting;
    auto                                                           server = http3_client_failure_test::server_with_credit(port, 2, waiting);
    ASSERT_TRUE(server);
    http3_client_failure_test::Released released{waiting};
    std::vector<Outcome>                outcomes(3);
    auto                                client = http3_client_failure_test::client_of(port);
    for (std::size_t i = 0; i != 2; ++i) {
        ASSERT_TRUE(client->push_request(http3_client_failure_test::get(port, "/held"),
                                         [&outcomes, i](qb::http::Response response) { outcomes[i].take(std::move(response)); }));
    }
    ASSERT_TRUE(pump([&] { return waiting.size() == 2; })) << "the server never held the two requests";
    ASSERT_NO_THROW(ASSERT_TRUE(client->push_request(http3_client_failure_test::get(port, "/ok"),
                                                     [&outcomes](qb::http::Response response) { outcomes[2].take(std::move(response)); })));
    ASSERT_EQ(qb::http3::ClientTestPeer::queued(*client), 1u) << "the third is not queued";
    server->graceful_shutdown(); // its notice first: a GOAWAY naming the largest identifier
    EXPECT_TRUE(pump([&] { return outcomes[2].count > 0; }, 2s)) << "the GOAWAY failed nothing";
    EXPECT_EQ(outcomes[2].status, 503) << outcomes[2].text();
    EXPECT_EQ(outcomes[2].failure, client_errc::unavailable) << outcomes[2].text();
    EXPECT_EQ(waiting.size(), 2u) << "the third reached the server";
    http3_client_failure_test::answer(waiting[0]);
    http3_client_failure_test::answer(waiting[1]);
    EXPECT_TRUE(pump([&] { return outcomes[0].count > 0 && outcomes[1].count > 0; }));
    EXPECT_EQ(outcomes[0].status, 200) << outcomes[0].text();
    EXPECT_EQ(outcomes[1].status, 200) << outcomes[1].text();
    client->disconnect();
    server->close();
}

// The server's default credit, 100, and a server that holds its MAX_STREAMS back -- it answers none of the hundred --,
// the client's own bound above it: the 101st request waits, the connection kept; one answer raises the credit by one, and
// the 101st is sent.
TEST_F(Http3ClientFailure, TheHundredAndFirstRequestWaitsForAServerThatHoldsItsCreditBack) {
    std::vector<std::shared_ptr<http3_client_failure_test::H3Ctx>> waiting;
    auto server = http3_client_failure_test::server_on(port, [&waiting](qb::http3::Server<> &srv) {
        srv.router().get("/held", [&waiting](std::shared_ptr<http3_client_failure_test::H3Ctx> ctx) { waiting.push_back(std::move(ctx)); });
    });
    ASSERT_TRUE(server);
    http3_client_failure_test::Released released{waiting};
    std::vector<Outcome>                outcomes(101); // before the client, which answers at its end
    auto                                client = http3_client_failure_test::client_of(port);
    client->set_max_concurrent_streams(200); // the client's own bound is not the one met
    for (std::size_t i = 0; i != 100; ++i) {
        ASSERT_TRUE(client->push_request(http3_client_failure_test::get(port, "/held"),
                                         [&outcomes, i](qb::http::Response response) { outcomes[i].take(std::move(response)); }));
    }
    ASSERT_TRUE(pump([&] { return waiting.size() == 100; })) << "the server never held the hundred requests";
    ASSERT_NO_THROW(ASSERT_TRUE(client->push_request(http3_client_failure_test::get(port, "/held"),
                                                     [&outcomes](qb::http::Response response) { outcomes[100].take(std::move(response)); })));
    EXPECT_EQ(qb::http3::ClientTestPeer::queued(*client), 1u) << "the 101st is not queued";
    static_cast<void>(pump([] { return false; }, 100ms));
    EXPECT_EQ(waiting.size(), 100u);
    EXPECT_TRUE(client->is_connected()) << "the connection was lost";
    http3_client_failure_test::answer(waiting[0]);
    EXPECT_TRUE(pump([&] { return waiting.size() == 101; })) << "the 101st was not sent when the credit was raised";
    for (std::size_t i = 1; i != waiting.size(); ++i)
        http3_client_failure_test::answer(waiting[i]);
    EXPECT_TRUE(pump([&] {
        int answered = 0;
        for (auto const &outcome : outcomes)
            answered += outcome.count;
        return answered == 101;
    })) << "not every request was answered";
    for (auto const &outcome : outcomes)
        EXPECT_EQ(outcome.status, 200) << outcome.text();
    client->disconnect();
    server->close();
}

// A request pushed from the connect callback. Measured here, the credit already reads the server's when the callback
// runs (qb-io tells its initial event after `connected`, but ngtcp2 has applied the server's transport parameters): the
// request is sent at once and answered. A server whose initial credit is 0 forces the other order -- nothing to open
// when the callback pushes --: the request waits in the queue, the push does not throw (it threw, "ngtcp2 stream open
// failed with -206"), and with no credit ever given its deadline answers it, 408 "while pending", the connection kept.
TEST_F(Http3ClientFailure, ARequestPushedFromTheConnectCallbackNeverThrowsAndWaitsForACredit) {
    for (const std::uint64_t credit : {std::uint64_t{100}, std::uint64_t{0}}) {
        SCOPED_TRACE(credit);
        std::vector<std::shared_ptr<http3_client_failure_test::H3Ctx>> waiting;
        auto server = http3_client_failure_test::server_with_credit(port, credit, waiting);
        ASSERT_TRUE(server);
        http3_client_failure_test::Released released{waiting};
        Outcome                             outcome; // what the callbacks write: before the client, which answers at its end
        bool                                pushed            = false;
        std::size_t                         queued_after_push = 99;
        std::optional<std::uint64_t>        credit_read       = 99;
        std::string                         thrown;
        auto                                client = http3_client_failure_test::client_of(port);
        client->set_request_timeout(credit != 0 ? 30s : 300ms); // the one that no credit ever comes for
        ASSERT_TRUE(client->connect([&](bool ok, std::string const &) {
            if (!ok)
                return;
            credit_read = client->bidirectional_streams_left();
            try {
                pushed = client->push_request(http3_client_failure_test::get(port, "/ok"),
                                              [&outcome](qb::http::Response response) { outcome.take(std::move(response)); });
            } catch (std::exception const &error) {
                thrown = error.what();
            }
            queued_after_push = qb::http3::ClientTestPeer::queued(*client);
        }));
        EXPECT_TRUE(pump([&] { return outcome.count > 0; })) << "the request was never answered";
        EXPECT_EQ(thrown, "") << "the push threw";
        EXPECT_TRUE(pushed);
        EXPECT_EQ(credit_read, credit) << "the credit the callback read";
        if (credit != 0) {
            EXPECT_EQ(queued_after_push, 0u);
            EXPECT_EQ(outcome.status, 200) << outcome.text();
            EXPECT_FALSE(outcome.failure) << outcome.text();
        } else {
            EXPECT_EQ(queued_after_push, 1u) << "the request did not wait for a credit";
            EXPECT_EQ(outcome.status, 408) << outcome.text();
            EXPECT_EQ(outcome.failure, client_errc::timeout) << outcome.text();
            EXPECT_NE(outcome.body.find("while pending"), std::string::npos) << outcome.text();
            EXPECT_TRUE(client->is_connected()) << "the connection was lost";
        }
        client->disconnect();
        server->close();
        static_cast<void>(pump([] { return false; }, 20ms));
    }
}

// ------------------------------------------------------------------- what nghttp3 refuses of a real server (live)
// AResponseNghttp3ItselfRefusesFailsProtocol calls nghttp3's stop_sending / reset_stream callbacks as nghttp3 calls them.
// Here a real server's bytes are changed under its QUIC backend, so that the client's nghttp3 (1.19.0 on this host)
// meets what it refuses: a body past its content-length and an upper-case field name -- a malformed response (RFC
// 9114 §4.1.2) -- end the read with H3_MESSAGE_ERROR (0x10e): the client closes the connection for it, `protocol`, 503
// (measured: nghttp3 1.19.0 makes them a read error, not a stream error); a unidirectional stream of a type it does not
// know is stopped through its stop_sending callback, H3_STREAM_CREATION_ERROR (0x103), seen at the server, and the
// request goes on. The callbacks are reached live there, on a stream no request lives on (Huly QB-1284).
namespace http3_client_failure_test {
enum class Altered {
    body_past_its_length,
    upper_case_field_name,
    unknown_unidirectional_stream,
    cancelled_as_rejected,
    rejected_before_its_head
};

/// The native QUIC backend of a server, its sends on the client's first request stream altered by @p how.
class AlteredSends final : public qb::io::quic::backend {
    std::unique_ptr<qb::io::quic::backend> _native = qb::io::quic::make_native_backend();

public:
    explicit AlteredSends(Altered const how)
        : _how(how) {}

    int                                        altered = 0;
    std::uint64_t                              unknown = ~std::uint64_t{0}; ///< the unidirectional stream opened
    std::vector<std::pair<int, std::uint64_t>> unknown_events;              ///< (kind, code) the server read on it

    void
    configure(qb::io::quic::settings const &config) override {
        _native->configure(config);
    }
    void
    start_server(qb::io::endpoint const &local, std::vector<std::string> const &alpn, qb::io::quic::tls_config const &tls) override {
        _native->start_server(local, alpn, tls);
    }
    void
    start_client(qb::io::endpoint const &local, qb::io::endpoint const &remote, std::vector<std::string> const &alpn,
                 qb::io::quic::tls_config const &tls) override {
        _native->start_client(local, remote, alpn, tls);
    }
    void
    on_udp_datagram(qb::io::quic::packet_view packet) override {
        _native->on_udp_datagram(packet);
    }
    void
    on_timeout(std::chrono::steady_clock::time_point now) override {
        _native->on_timeout(now);
    }
    std::chrono::steady_clock::time_point
    next_timeout() const override {
        return _native->next_timeout();
    }
    bool
    wants_write() const noexcept override {
        return _native->wants_write();
    }
    std::vector<qb::io::quic::packet>
    drain_packets() override {
        return _native->drain_packets();
    }
    std::vector<qb::io::quic::backend_event>
    drain_events() override {
        auto events = _native->drain_events();
        for (auto const &event : events)
            if (unknown != ~std::uint64_t{0} && event.stream_id == unknown)
                unknown_events.emplace_back(static_cast<int>(event.type), event.error_code);
        return events;
    }
    std::uint64_t
    open_stream(qb::io::quic::stream_direction direction) override {
        return _native->open_stream(direction);
    }
    std::uint64_t
    open_stream(std::uint64_t id, qb::io::quic::stream_direction direction) override {
        return _native->open_stream(id, direction);
    }
    void
    send_stream_data(std::uint64_t id, std::uint64_t stream, std::span<const std::byte> bytes, bool fin) override {
        if (stream != 0) {
            _native->send_stream_data(id, stream, bytes, fin);
            return;
        }
        switch (_how) {
            case Altered::body_past_its_length:
                if (fin && altered++ == 0) {
                    _native->send_stream_data(id, stream, bytes, false);
                    static constexpr std::byte one_more[] = {std::byte{0x00}, std::byte{0x01}, std::byte{'x'}}; // DATA, 1 octet
                    _native->send_stream_data(id, stream, one_more, true);
                    return;
                }
                break;
            case Altered::upper_case_field_name:
                if (altered++ == 0) { // HEADERS: QPACK prefix 0 0, :status 200 (static index 25), literal name "X-Up" = "v"
                    static constexpr std::byte section[] = {std::byte{0x01}, std::byte{0x0a}, std::byte{0x00}, std::byte{0x00},
                                                            std::byte{0xd9}, std::byte{0x24}, std::byte{'X'},  std::byte{'-'},
                                                            std::byte{'U'},  std::byte{'p'},  std::byte{0x01}, std::byte{'v'}};
                    _native->send_stream_data(id, stream, section, false);
                }
                return; // the server's own response is not sent
            case Altered::cancelled_as_rejected:
                break; // its reset is altered (reset_stream()), not its bytes
            case Altered::rejected_before_its_head:
                if (altered++ == 0) // the response's first bytes: the stream is reset instead, nothing of a response sent
                    _native->reset_stream(id, stream, NGHTTP3_H3_REQUEST_REJECTED);
                return;
            case Altered::unknown_unidirectional_stream:
                if (altered++ == 0) {
                    unknown                            = _native->open_stream(id, qb::io::quic::stream_direction::unidirectional);
                    static constexpr std::byte typed[] = {std::byte{0x40}, std::byte{0x54}, std::byte{'z'}}; // stream type 0x54
                    _native->send_stream_data(id, unknown, typed, false);
                }
                break;
        }
        _native->send_stream_data(id, stream, bytes, fin);
    }
    void
    extend_stream_credit(std::uint64_t id, std::uint64_t stream, std::uint64_t bytes) override {
        _native->extend_stream_credit(id, stream, bytes);
    }
    void
    reset_stream(std::uint64_t id, std::uint64_t stream, std::uint64_t code) override {
        if (_how == Altered::cancelled_as_rejected && stream == 0 && code == NGHTTP3_H3_REQUEST_CANCELLED) {
            ++altered;
            code = NGHTTP3_H3_REQUEST_REJECTED; // what a server says of a stream it processed nothing of
        }
        _native->reset_stream(id, stream, code);
    }
    void
    stop_stream(std::uint64_t id, std::uint64_t stream, std::uint64_t code) override {
        _native->stop_stream(id, stream, code);
    }
    void
    send_datagram(std::uint64_t id, std::span<const std::byte> bytes) override {
        _native->send_datagram(id, bytes);
    }
    void
    close_connection(std::uint64_t id, std::uint64_t code, std::string_view reason) override {
        _native->close_connection(id, code, reason);
    }
    void
    close(std::uint64_t code, std::string_view reason) override {
        _native->close(code, reason);
    }
    qb::io::quic::stats
    current_stats() const noexcept override {
        return _native->current_stats();
    }
    std::optional<qb::duration>
    smoothed_rtt(std::uint64_t id) const noexcept override {
        return _native->smoothed_rtt(id);
    }
    bool
    set_accepting_connections(bool accepting) noexcept override {
        return _native->set_accepting_connections(accepting);
    }
    std::optional<std::uint64_t>
    do_local_streams_left(std::uint64_t id, qb::io::quic::stream_direction direction, qb::io::quic::backend_hook) const noexcept override {
        return _native->local_streams_left(id, direction);
    }

private:
    Altered _how;
};
/// A client's QUIC backend of the application's own (`set_backend()`): every operation forwarded to the native one,
/// `do_local_streams_left()` NOT overridden -- its default: no value, the credit not told, as a backend written against
/// 3.3.0's interface is --, and the open of a bidirectional stream refused on demand.
class ForwardingBackend : public qb::io::quic::backend {
protected:
    std::unique_ptr<qb::io::quic::backend> _native = qb::io::quic::make_native_backend();

public:
    int refuse = 0; ///< how many opens of a bidirectional stream to refuse from now
    int opens  = 0; ///< the opens of a bidirectional stream asked

    void
    configure(qb::io::quic::settings const &config) override {
        _native->configure(config);
    }
    void
    start_server(qb::io::endpoint const &local, std::vector<std::string> const &alpn, qb::io::quic::tls_config const &tls) override {
        _native->start_server(local, alpn, tls);
    }
    void
    start_client(qb::io::endpoint const &local, qb::io::endpoint const &remote, std::vector<std::string> const &alpn,
                 qb::io::quic::tls_config const &tls) override {
        _native->start_client(local, remote, alpn, tls);
    }
    void
    on_udp_datagram(qb::io::quic::packet_view packet) override {
        _native->on_udp_datagram(packet);
    }
    void
    on_timeout(std::chrono::steady_clock::time_point now) override {
        _native->on_timeout(now);
    }
    std::chrono::steady_clock::time_point
    next_timeout() const override {
        return _native->next_timeout();
    }
    bool
    wants_write() const noexcept override {
        return _native->wants_write();
    }
    std::vector<qb::io::quic::packet>
    drain_packets() override {
        return _native->drain_packets();
    }
    std::vector<qb::io::quic::backend_event>
    drain_events() override {
        return _native->drain_events();
    }
    std::uint64_t
    open_stream(qb::io::quic::stream_direction direction) override {
        return open_stream(0, direction);
    }
    std::uint64_t
    open_stream(std::uint64_t id, qb::io::quic::stream_direction direction) override {
        if (direction == qb::io::quic::stream_direction::bidirectional) {
            ++opens;
            if (refuse > 0) {
                --refuse;
                throw std::runtime_error("the backend refuses this stream");
            }
        }
        return _native->open_stream(id, direction);
    }
    void
    send_stream_data(std::uint64_t id, std::uint64_t stream, std::span<const std::byte> bytes, bool fin) override {
        _native->send_stream_data(id, stream, bytes, fin);
    }
    void
    extend_stream_credit(std::uint64_t id, std::uint64_t stream, std::uint64_t bytes) override {
        _native->extend_stream_credit(id, stream, bytes);
    }
    void
    reset_stream(std::uint64_t id, std::uint64_t stream, std::uint64_t code) override {
        _native->reset_stream(id, stream, code);
    }
    void
    stop_stream(std::uint64_t id, std::uint64_t stream, std::uint64_t code) override {
        _native->stop_stream(id, stream, code);
    }
    void
    send_datagram(std::uint64_t id, std::span<const std::byte> bytes) override {
        _native->send_datagram(id, bytes);
    }
    void
    close_connection(std::uint64_t id, std::uint64_t code, std::string_view reason) override {
        _native->close_connection(id, code, reason);
    }
    void
    close(std::uint64_t code, std::string_view reason) override {
        _native->close(code, reason);
    }
    qb::io::quic::stats
    current_stats() const noexcept override {
        return _native->current_stats();
    }
};

/// The same backend telling its credit: the native one's (a value).
class TellingCredit final : public ForwardingBackend {
public:
    std::optional<std::uint64_t>
    do_local_streams_left(std::uint64_t id, qb::io::quic::stream_direction direction, qb::io::quic::backend_hook) const noexcept override {
        return _native->local_streams_left(id, direction);
    }
};

/// A client of @p port on @p backend, connected; @p up says whether it came up.
inline std::shared_ptr<qb::http3::Client>
connected_on(std::uint16_t const port, std::unique_ptr<qb::io::quic::backend> backend, bool &up) {
    auto client = client_of(port);
    client->set_auto_reconnect(false);
    client->set_backend(std::move(backend));
    up = false;
    if (client->connect([&up](bool ok, std::string const &) { up = ok; }))
        static_cast<void>(pump([&] { return up; }));
    return client;
}
} // namespace http3_client_failure_test

TEST_F(Http3ClientFailure, WhatNghttp3RefusesOfARealServerIsThisSidesRefusal) {
    using http3_client_failure_test::Altered;
    for (const auto how : {Altered::body_past_its_length, Altered::upper_case_field_name, Altered::unknown_unidirectional_stream}) {
        SCOPED_TRACE(static_cast<int>(how));
        port                                             = qb::http::test::ephemeral_udp_port();
        http3_client_failure_test::AlteredSends *backend = nullptr;
        auto                                     server = http3_client_failure_test::server_on(port, [&backend, how](qb::http3::Server<> &srv) {
            auto altered = std::make_unique<http3_client_failure_test::AlteredSends>(how);
            backend      = altered.get();
            srv.set_backend(std::move(altered));
        });
        ASSERT_TRUE(server);
        Outcome outcome; // before the client, which answers at its end
        auto    client = http3_client_failure_test::client_of(port);
        client->set_auto_reconnect(false);
        ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri(http3_client_failure_test::origin(port) + "/ok")},
                                         [&](qb::http::Response response) { outcome.take(std::move(response)); }));
        ASSERT_TRUE(pump([&] { return outcome.count > 0; })) << "the client never answered";
        ASSERT_GT(backend->altered, 0) << "the case proves nothing: the server's sends were not altered";
        if (how != Altered::unknown_unidirectional_stream) {
            EXPECT_EQ(outcome.status, 503) << outcome.text();
            EXPECT_EQ(outcome.failure, client_errc::protocol) << outcome.text();
            EXPECT_EQ(outcome.body, "HTTP/3 protocol read error (270, this client's HTTP/3 code)") << outcome.text(); // H3_MESSAGE_ERROR
            EXPECT_FALSE(client->is_connected());
        } else {
            EXPECT_EQ(outcome.status, 200) << outcome.text();
            EXPECT_FALSE(outcome.failure) << outcome.text();
            EXPECT_TRUE(pump([&] {
                for (auto const &[kind, code] : backend->unknown_events)
                    if (kind == static_cast<int>(qb::io::quic::backend_event::kind::stream_closed) && code == 0x103)
                        return true;
                return false;
            })) << "the client's nghttp3 never stopped the stream of an unknown type (H3_STREAM_CREATION_ERROR)";
            EXPECT_TRUE(client->is_connected());
        }
        client->disconnect();
        server->close();
        static_cast<void>(pump([] { return false; }, 20ms));
    }
}

// A real server's H3_REQUEST_REJECTED, live -- its QUIC backend turns the reset of a cancelled response into one, or
// resets the stream in place of the response's first bytes: on a stream on which a response had begun (a head and part
// of a body arrived), the server contradicts itself and the client claims nothing -- `stream_reset`, 502, the code
// named, not safe to send again; on a stream on which nothing arrived, `not_processed` as before -- safe to send again
// (Huly QB-1284).
TEST_F(Http3ClientFailure, ARealServersRejectionAfterAResponseBeganFailsStreamResetAndBeforeItNotProcessed) {
    using http3_client_failure_test::Altered;
    for (const bool begun : {true, false}) {
        SCOPED_TRACE(begun ? "a head and part of a body, then H3_REQUEST_REJECTED" : "nothing, then H3_REQUEST_REJECTED");
        port                                             = qb::http::test::ephemeral_udp_port();
        http3_client_failure_test::AlteredSends *backend = nullptr;
        auto server = http3_client_failure_test::server_on(port, [&backend, begun](qb::http3::Server<> &srv) {
            auto altered = std::make_unique<http3_client_failure_test::AlteredSends>(begun ? Altered::cancelled_as_rejected
                                                                                           : Altered::rejected_before_its_head);
            backend      = altered.get();
            srv.set_backend(std::move(altered));
        });
        ASSERT_TRUE(server);
        Outcome outcome; // before the client, which answers at its end
        auto    client = http3_client_failure_test::client_of(port);
        client->set_auto_reconnect(false);
        ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri(http3_client_failure_test::origin(port) + (begun ? "/cancel" : "/ok"))},
                                         [&](qb::http::Response response) { outcome.take(std::move(response)); }));
        ASSERT_TRUE(pump([&] { return outcome.count > 0; })) << "the client never answered";
        ASSERT_GT(backend->altered, 0) << "the case proves nothing: the server's reset was not altered -- " << outcome.text();
        EXPECT_EQ(outcome.status, 502) << outcome.text();
        EXPECT_EQ(outcome.failure, begun ? client_errc::stream_reset : client_errc::not_processed) << outcome.text();
        EXPECT_EQ(qb::http::safe_to_send_again(outcome.failure), !begun) << outcome.text();
        EXPECT_NE(outcome.body.find("H3_REQUEST_REJECTED"), std::string::npos) << "the code is not named: " << outcome.text();
        client->disconnect();
        server->close();
        static_cast<void>(pump([] { return false; }, 20ms));
    }
}

// The open's refusal with a credit left -- a QUIC backend that refuses the stream for a reason of its own, through the
// suite's `set_backend()` seam --: that request alone fails `unavailable`, 503, "HTTP/3 request stream not opened" and
// the backend's reason -- nothing of it was written: safe to send again --, the push does not throw, the connection is
// kept, and the next request is answered (Huly QB-1284).
TEST_F(Http3ClientFailure, AnOpenTheTransportRefusesWithACreditLeftFailsThatRequestAloneUnavailable) {
    auto server = http3_client_failure_test::server_on(port);
    ASSERT_TRUE(server);
    Outcome refused, next; // before the client
    auto    backend = std::make_unique<http3_client_failure_test::TellingCredit>();
    auto   *probe   = backend.get();
    bool    up      = false;
    auto    client  = http3_client_failure_test::connected_on(port, std::move(backend), up);
    ASSERT_TRUE(up) << "never connected";
    ASSERT_NE(client->bidirectional_streams_left(), std::optional<std::uint64_t>{0}) << "the case proves nothing: no credit left";
    probe->refuse = 1;
    std::string thrown;
    bool        pushed = false;
    try {
        pushed = client->push_request(http3_client_failure_test::get(port, "/ok"),
                                      [&refused](qb::http::Response response) { refused.take(std::move(response)); });
    } catch (std::exception const &error) {
        thrown = error.what();
    }
    ASSERT_TRUE(pump([&] { return refused.count > 0; })) << "never answered";
    EXPECT_EQ(thrown, "") << "the push threw";
    EXPECT_TRUE(pushed);
    EXPECT_EQ(probe->opens, 1);
    EXPECT_EQ(refused.status, 503) << refused.text();
    EXPECT_EQ(refused.failure, client_errc::unavailable) << refused.text();
    EXPECT_EQ(refused.body, "HTTP/3 request stream not opened: the backend refuses this stream") << refused.text();
    EXPECT_TRUE(client->is_connected()) << "the refusal closed the connection";
    ASSERT_TRUE(client->push_request(http3_client_failure_test::get(port, "/ok"),
                                     [&next](qb::http::Response response) { next.take(std::move(response)); }));
    ASSERT_TRUE(pump([&] { return next.count > 0; })) << "the next request was never answered";
    EXPECT_EQ(next.status, 200) << next.text();
    client->disconnect();
    server->close();
}

// A QUIC backend that does not tell its credit (no value: `do_local_streams_left()` not overridden, as one written against
// 3.3.0's interface) tells no raise either: the pass is not gated by the credit -- the request is sent and answered;
// an open such a backend refuses fails that request alone, `unavailable`, and the next is sent. Read as a credit of 0,
// every request waited for a raise never told, to its deadline: 408 "while pending" (Huly QB-1284).
TEST_F(Http3ClientFailure, ABackendThatDoesNotTellTheCreditGatesNothing) {
    auto server = http3_client_failure_test::server_on(port);
    ASSERT_TRUE(server);
    Outcome first, refused, next; // before the client
    auto    backend = std::make_unique<http3_client_failure_test::ForwardingBackend>();
    auto   *probe   = backend.get();
    bool    up      = false;
    auto    client  = http3_client_failure_test::connected_on(port, std::move(backend), up);
    ASSERT_TRUE(up) << "never connected";
    ASSERT_FALSE(client->bidirectional_streams_left().has_value()) << "the case proves nothing: the credit is told";
    ASSERT_TRUE(client->push_request(http3_client_failure_test::get(port, "/ok"),
                                     [&first](qb::http::Response response) { first.take(std::move(response)); }));
    ASSERT_TRUE(pump([&] { return first.count > 0; })) << "never answered";
    EXPECT_EQ(first.status, 200) << first.text();
    EXPECT_FALSE(first.failure) << first.text();
    probe->refuse = 1;
    ASSERT_TRUE(client->push_request(http3_client_failure_test::get(port, "/ok"),
                                     [&refused](qb::http::Response response) { refused.take(std::move(response)); }));
    ASSERT_TRUE(pump([&] { return refused.count > 0; })) << "never answered";
    EXPECT_EQ(refused.status, 503) << refused.text();
    EXPECT_EQ(refused.failure, client_errc::unavailable) << refused.text();
    EXPECT_EQ(refused.body, "HTTP/3 request stream not opened: the backend refuses this stream") << refused.text();
    EXPECT_TRUE(client->is_connected());
    ASSERT_TRUE(client->push_request(http3_client_failure_test::get(port, "/ok"),
                                     [&next](qb::http::Response response) { next.take(std::move(response)); }));
    ASSERT_TRUE(pump([&] { return next.count > 0; })) << "never answered";
    EXPECT_EQ(next.status, 200) << next.text();
    client->disconnect();
    server->close();
}

// ------------------------------------------------------------------------------- a client its own callback releases
// A client a std::shared_ptr owns may drop its last reference from its own callback: each dispatch override that runs
// the program's code holds the client to its end (qb::http3::Client's ownership sentence), and the client goes on the
// next turn. One case per override that runs a callback: `connected` (the connect callback), `connection_closed` (a
// request in flight failed by the server's close), `stream_closed` (a request failed by its stream's reset) and
// `stream_limit_raised` (a request the engine refuses where the raised credit submits it); `stream_data` is
// Http3LoopbackTest.ResponseCallbackMayReleaseLastClientOwnerDuringNativeRead. `stream_data_acked` runs none: the
// client's acknowledgement hook is empty. Each reads, inside the callback, that the client outlived the release.
namespace http3_client_failure_test {
/// Drops the program's last reference to @p client from its own callback, once: whether the client outlived it.
inline bool
release_from_its_callback(std::shared_ptr<qb::http3::Client> &client, std::weak_ptr<qb::http3::Client> const &watched) {
    if (watched.expired()) // under the client's destructor (a case that failed): nothing left to drop
        return false;
    client.reset();
    return !watched.expired();
}
} // namespace http3_client_failure_test

TEST_F(Http3ClientFailure, AClientItsConnectCallbackReleasesLivesToTheEndOfTheDispatch) {
    auto server = http3_client_failure_test::server_on(port);
    ASSERT_TRUE(server);
    std::weak_ptr<qb::http3::Client> watched; // before the client: its destructor answers what it holds
    int                              told   = 0;
    bool                             alive  = false;
    auto                             client = http3_client_failure_test::client_of(port);
    watched                                 = client;
    ASSERT_TRUE(client->connect([&](bool ok, std::string const &) {
        ++told;
        EXPECT_TRUE(ok);
        alive = http3_client_failure_test::release_from_its_callback(client, watched);
    }));
    ASSERT_TRUE(pump([&] { return told > 0; })) << "the connect was never told";
    EXPECT_TRUE(alive) << "the client was destroyed under its connect callback";
    EXPECT_TRUE(pump([&] { return watched.expired(); })) << "the client outlived the dispatch's hold";
    server->close();
}

TEST_F(Http3ClientFailure, AClientTheFailureCallbackOfAClosedConnectionReleasesLivesToTheEndOfTheDispatch) {
    auto server = http3_client_failure_test::server_on(port);
    ASSERT_TRUE(server);
    std::weak_ptr<qb::http3::Client> watched;
    Outcome                          outcome;
    bool                             alive  = false;
    auto                             client = http3_client_failure_test::client_of(port);
    watched                                 = client;
    client->set_auto_reconnect(false);
    ASSERT_TRUE(client->push_request(http3_client_failure_test::get(port, "/hold"), [&](qb::http::Response response) {
        outcome.take(std::move(response));
        alive = http3_client_failure_test::release_from_its_callback(client, watched);
    }));
    ASSERT_TRUE(pump([&] { return client && client->get_active_request_count() == 1; })) << "the request is not in flight";
    server->close();
    ASSERT_TRUE(pump([&] { return outcome.count > 0; })) << "the request was never failed";
    EXPECT_EQ(outcome.failure, client_errc::connection_closed) << outcome.text();
    EXPECT_TRUE(alive) << "the client was destroyed under the failure callback";
    EXPECT_TRUE(pump([&] { return watched.expired(); })) << "the client outlived the dispatch's hold";
}

TEST_F(Http3ClientFailure, AClientTheFailureCallbackOfAResetStreamReleasesLivesToTheEndOfTheDispatch) {
    auto server = http3_client_failure_test::server_on(port);
    ASSERT_TRUE(server);
    std::weak_ptr<qb::http3::Client> watched;
    Outcome                          outcome;
    bool                             alive  = false;
    auto                             client = http3_client_failure_test::client_of(port);
    watched                                 = client;
    ASSERT_TRUE(client->push_request(http3_client_failure_test::get(port, "/cancel"), [&](qb::http::Response response) {
        outcome.take(std::move(response));
        alive = http3_client_failure_test::release_from_its_callback(client, watched);
    }));
    ASSERT_TRUE(pump([&] { return outcome.count > 0; })) << "the request was never failed";
    EXPECT_EQ(outcome.failure, client_errc::stream_reset) << outcome.text();
    EXPECT_TRUE(alive) << "the client was destroyed under the failure callback";
    EXPECT_TRUE(pump([&] { return watched.expired(); })) << "the client outlived the dispatch's hold";
    server->close();
}

TEST_F(Http3ClientFailure, AClientTheRefusalOfARequestTheRaisedCreditSubmitsReleasesLivesToTheEndOfTheDispatch) {
    std::vector<std::shared_ptr<http3_client_failure_test::H3Ctx>> waiting;
    auto                                                           server = http3_client_failure_test::server_with_credit(port, 2, waiting);
    ASSERT_TRUE(server);
    http3_client_failure_test::Released released{waiting};
    std::weak_ptr<qb::http3::Client>    watched;
    std::vector<Outcome>                held(2);
    Outcome                             refused;
    bool                                alive  = false;
    auto                                client = http3_client_failure_test::client_of(port);
    watched                                    = client;
    for (std::size_t i = 0; i != 2; ++i)
        ASSERT_TRUE(client->push_request(http3_client_failure_test::get(port, "/held"),
                                         [&held, i](qb::http::Response response) { held[i].take(std::move(response)); }));
    ASSERT_TRUE(pump([&] { return waiting.size() == 2; })) << "the server never held the two requests";
    qb::http::Request crowded = http3_client_failure_test::get(port, "/ok"); // more fields than the engine takes
    for (std::size_t i = 0; i <= qb::http::protocol_limits::MAX_HEADERS_COUNT; ++i)
        crowded.set_header("x-n" + std::to_string(i), "1");
    ASSERT_TRUE(client->push_request(std::move(crowded), [&](qb::http::Response response) {
        refused.take(std::move(response));
        alive = http3_client_failure_test::release_from_its_callback(client, watched);
    }));
    ASSERT_EQ(qb::http3::ClientTestPeer::queued(*client), 1u) << "the case proves nothing: the third is not queued";
    http3_client_failure_test::answer(waiting[0]);
    ASSERT_TRUE(pump([&] { return refused.count > 0; })) << "the raised credit never submitted the third";
    EXPECT_EQ(refused.failure, client_errc::unavailable) << refused.text();
    EXPECT_EQ(refused.body, "Failed to submit HTTP/3 request") << refused.text();
    EXPECT_TRUE(alive) << "the client was destroyed under the refusal's callback";
    EXPECT_TRUE(pump([&] { return watched.expired(); })) << "the client outlived the dispatch's hold";
    server->close();
}

// --------------------------------------------------------------------------------------------- what a close's code is
// The number a connection's close carries is read with what it is a number of: QUIC's transport codes and HTTP/3's share
// 0x0100 and up -- 266 is H3_MISSING_SETTINGS as the server's HTTP/3 code, a TLS alert 10 (CRYPTO_ERROR) as its QUIC
// transport code. A close of each space with that number fails the request in flight with two different texts; a close
// that tells no space, with the number alone (Huly QB-1284).
namespace http3_client_failure_test {
/// A client told a connection's close, as the endpoint tells one, with the code and the space the case gives it.
struct ToldClient : qb::http3::Client {
    using qb::http3::Client::Client;

    void
    told_closed(std::uint64_t const code, qb::io::quic::close_code_space const space, qb::io::quic::disconnect_reason const reason) {
        qb::io::async::quic::event::connection_closed closed;
        closed.reason        = reason;
        closed.error_code    = code;
        closed.reason_phrase = "the server's close";
        closed.code_space    = space;
        dispatch(closed);
    }
    /// The server's STOP_SENDING for @p stream, told as the endpoint tells it at its receipt.
    void
    told_stop(std::uint64_t const stream, std::uint64_t const code) {
        dispatch(qb::io::async::quic::event::peer_stop_sending{0, stream, code});
    }
};
} // namespace http3_client_failure_test

TEST_F(Http3ClientFailure, AClosesCodeIsReadWithWhatItIsACodeOf) {
    using qb::io::quic::close_code_space;
    using qb::io::quic::disconnect_reason;
    struct Told {
        close_code_space  space;
        disconnect_reason reason;
        std::string       text;
    };
    const std::vector<Told> told{
        {close_code_space::peer_application, disconnect_reason::application_close, "the server's close (266, the server's HTTP/3 code)"},
        {close_code_space::peer_transport, disconnect_reason::handshake_failed, "the server's close (266, the server's QUIC transport code)"},
        {close_code_space::none, disconnect_reason::application_close, "the server's close (266)"},
    };
    for (auto const &each : told) {
        SCOPED_TRACE(each.text);
        port        = qb::http::test::ephemeral_udp_port();
        auto server = http3_client_failure_test::server_on(port);
        ASSERT_TRUE(server);
        Outcome outcome; // before the client, which answers at its end
        auto    client = std::make_shared<http3_client_failure_test::ToldClient>(http3_client_failure_test::origin(port));
        client->set_verify_peer(false);
        client->set_auto_reconnect(false);
        ASSERT_TRUE(client->push_request(http3_client_failure_test::get(port, "/hold"),
                                         [&](qb::http::Response response) { outcome.take(std::move(response)); }));
        ASSERT_TRUE(pump([&] { return client->get_active_request_count() == 1; })) << "the case proves nothing: the request is not in flight";
        client->told_closed(266, each.space, each.reason);
        ASSERT_TRUE(pump([&] { return outcome.count > 0; })) << "the request was never failed";
        EXPECT_EQ(outcome.body, each.text) << outcome.text();
        client->disconnect();
        server->close();
        static_cast<void>(pump([] { return false; }, 30ms));
    }
}

// --------------------------------------------------------------------------- a STOP_SENDING, at its receipt (QB-1284)
// A peer's STOP_SENDING is told when it arrives, where the QUIC backend hears it (`tells_received_stop_sending()`: the
// native one with ngtcp2 1.24.0 and later); elsewhere, only at the stream's close. Server: a request the client stopped
// is cancelled at the receipt, and what the client still sends on that stream is dropped as it comes -- nothing of it
// kept, its receive credit given back. Client: a request the server stopped is no failure -- its upload given up, the
// answer read whole. Any other stream: as before.
namespace http3_client_failure_test {
using Held = qb::http::test::HeldQuicBackend;

using qb::http::test::hears_a_stop_at_its_receipt;

constexpr std::uint64_t request_cancelled = 0x010c; // H3_REQUEST_CANCELLED
} // namespace http3_client_failure_test

namespace qb::http3 {
struct ServerTestPeer {
    /// The id of the first connection the server holds; 0 when none.
    template <typename Derived, typename Session>
    static std::uint64_t
    first_connection(internal::server<Derived, Session> const &server) {
        return server._connections.empty() ? 0 : server._connections.begin()->first;
    }
    /// The request body bytes the server's HTTP/3 engines hold, every connection's streams together.
    template <typename Derived, typename Session>
    static std::size_t
    request_bytes_held(internal::server<Derived, Session> const &server) {
        std::size_t bytes = 0;
        for (auto const &[connection_id, engine] : server._connections)
            if (engine)
                bytes +=
                    qb::protocol::http3::ConnectionTestPeer<typename internal::server<Derived, Session>::h3_connection>::request_bytes_held(
                        *engine);
        return bytes;
    }
};
} // namespace qb::http3

template <typename Owner>
struct qb::protocol::http3::ConnectionTestPeer<qb::protocol::http3::connection<Owner>> {
    static std::size_t
    request_bytes_held(qb::protocol::http3::connection<Owner> const &connection) {
        std::size_t bytes = 0;
        for (auto const &[stream_id, state] : connection._streams)
            if (state)
                bytes += state->request.body().size();
        return bytes;
    }
};

// The client stops reading the response of a request in flight, and reads nothing more: no acknowledgement of the
// reset the server answers with, so the stream does not close. Its own reset, which a server hears in every build, is
// kept from the wire: the stop is alone here. A build that hears the stop at its receipt cancels the
// request then -- its context reads cancelled; one that cannot, at the stream's close, which does not come here.
TEST_F(Http3ClientFailure, AClientsStopOfARequestStreamCancelsTheRequestAtItsReceipt) {
    std::vector<std::shared_ptr<http3_client_failure_test::H3Ctx>> waiting;
    auto                                                           server = http3_client_failure_test::server_with_credit(port, 100, waiting);
    ASSERT_TRUE(server);
    http3_client_failure_test::Released released{waiting};
    Outcome                             outcome; // before the client, which answers at its end
    auto                                client = http3_client_failure_test::client_of(port);
    auto                                held   = std::make_unique<http3_client_failure_test::Held>();
    auto                               *probe  = held.get();
    client->set_backend(std::move(held));
    client->set_auto_reconnect(false);
    ASSERT_TRUE(client->push_request(http3_client_failure_test::get(port, "/held"),
                                     [&outcome](qb::http::Response response) { outcome.take(std::move(response)); }));
    ASSERT_TRUE(pump([&] { return waiting.size() == 1; })) << "the server never held the request";
    const auto stream  = qb::http3::ClientTestPeer::last_stream_in_flight(*client);
    const bool hears   = http3_client_failure_test::hears_a_stop_at_its_receipt();
    probe->hold        = true; // nothing of the server read from here: the stream does not close
    probe->drop_resets = true; // the stop alone: the client resets its half too, which cancels the request in every build
    client->stop_stream(0, stream, http3_client_failure_test::request_cancelled);
    const bool cancelled = pump([&] { return waiting.front()->is_cancelled(); }, 1500ms);
    std::cout << "[stop sending] the server hears a stop at its receipt " << hears << "; the request cancelled " << cancelled
              << " while the stream stays open" << std::endl;
    if (hears) {
        EXPECT_TRUE(cancelled) << "the request was not cancelled at the stop's receipt";
    } else {
        EXPECT_FALSE(cancelled) << "a build that cannot hear the receipt cancels at the stream's close, which did not come";
    }
    probe->release();
    client->disconnect();
    server->close();
    static_cast<void>(pump([] { return false; }, 30ms));
}

// Uploads larger than the stream's receive window, each stopped by its client as soon as it is pushed, on one
// connection: the server holds none of what arrived of them, no handler runs, and the connection serves the next
// request. Kept, each stopped upload held what it had received for the life of its stream. The client resets its half
// with the stop, the rest of the body being nobody's: a build that cannot hear a stop at its receipt hears that reset.
TEST_F(Http3ClientFailure, UploadsTheClientStoppedCostTheConnectionNothing) {
    int  uploads_handled = 0;
    auto server          = http3_client_failure_test::server_on(port, [&uploads_handled](qb::http3::Server<> &srv) {
        auto settings                        = srv.settings();
        settings.max_stream_data_bidi_remote = 256 * 1024;
        settings.stream_recv_window          = 256 * 1024;
        settings.connection_recv_window      = 1024 * 1024;
        srv.set_settings(settings);
        srv.router().post("/count", [&uploads_handled](std::shared_ptr<http3_client_failure_test::H3Ctx> ctx) {
            ++uploads_handled;
            ctx->response().status() = qb::http::status::OK;
            ctx->complete();
        });
    });
    ASSERT_TRUE(server);
    constexpr int        uploads = 6;
    std::vector<Outcome> stopped(uploads);
    Outcome              next; // before the client
    auto                 client = http3_client_failure_test::client_of(port);
    client->set_auto_reconnect(false);
    bool up = false;
    ASSERT_TRUE(client->connect([&up](bool ok, std::string const &) { up = ok; }));
    ASSERT_TRUE(pump([&] { return up; })) << "the client never connected";
    for (int i = 0; i != uploads; ++i) {
        qb::http::Request upload{qb::http::method::POST, qb::io::uri(http3_client_failure_test::origin(port) + "/count")};
        upload.body() = std::string(1024 * 1024, 'u');
        ASSERT_TRUE(
            client->push_request(std::move(upload), [&stopped, i](qb::http::Response response) { stopped[i].take(std::move(response)); }));
        client->stop_stream(0, qb::http3::ClientTestPeer::last_stream_in_flight(*client), http3_client_failure_test::request_cancelled);
        ASSERT_TRUE(pump([&] { return stopped[i].count > 0; })) << "upload " << i << " was never answered";
    }
    static_cast<void>(pump([] { return false; }, 200ms)); // what the client still had in flight has arrived by now
    const auto held = qb::http3::ServerTestPeer::request_bytes_held(*server);
    ASSERT_TRUE(client->push_request(http3_client_failure_test::get(port, "/ok"),
                                     [&next](qb::http::Response response) { next.take(std::move(response)); }));
    ASSERT_TRUE(pump([&] { return next.count > 0; })) << "the next request was never answered";
    std::cout << "[stop sending] " << uploads << " uploads stopped: the server holds " << held << " byte(s) of them, ran " << uploads_handled
              << " handler(s); the next request " << next.text() << ", connect attempts "
              << qb::http3::ClientTestPeer::connect_attempts(*client) << std::endl;
    EXPECT_EQ(uploads_handled, 0) << "a handler ran for an upload its client stopped";
    EXPECT_EQ(held, 0u) << "the server kept what the client had sent before its stop";
    EXPECT_EQ(next.status, 200) << next.text();
    EXPECT_EQ(qb::http3::ClientTestPeer::connect_attempts(*client), 1u) << "the next request was not served on the same connection";
    client->disconnect();
    server->close();
    static_cast<void>(pump([] { return false; }, 30ms));
}

// The server answers an upload past its body limit at once -- 413, then STOP_SENDING, H3_NO_ERROR: "stop sending what is
// left of the request" (RFC 9114 §4.1.1) -- while the client still uploads. The client hears the stop where its build
// tells it; it is no failure: the rest of the body is given up, the answer read whole and delivered, the connection
// serving on.
TEST_F(Http3ClientFailure, AServersStopOfAnUploadIsNoFailureAndItsEarlyAnswerIsReadWhole) {
    auto server = http3_client_failure_test::server_on(port, [](qb::http3::Server<> &srv) { srv.set_max_body_size(64 * 1024); });
    ASSERT_TRUE(server);
    Outcome answered, next; // before the client
    auto    client = http3_client_failure_test::client_of(port);
    client->set_auto_reconnect(false);
    qb::http::Request upload{qb::http::method::POST, qb::io::uri(http3_client_failure_test::origin(port) + "/upload")};
    upload.body() = std::string(2 * 1024 * 1024, 'u');
    ASSERT_TRUE(client->push_request(std::move(upload), [&answered](qb::http::Response response) { answered.take(std::move(response)); }));
    ASSERT_TRUE(pump([&] { return answered.count > 0; })) << "the upload was never answered";
    ASSERT_TRUE(client->push_request(http3_client_failure_test::get(port, "/ok"),
                                     [&next](qb::http::Response response) { next.take(std::move(response)); }));
    ASSERT_TRUE(pump([&] { return next.count > 0; })) << "the next request was never answered";
    std::cout << "[stop sending] an upload past the server's limit: " << answered.text() << "; the next request " << next.text()
              << "; connect attempts " << qb::http3::ClientTestPeer::connect_attempts(*client) << std::endl;
    EXPECT_EQ(answered.status, 413) << answered.text();
    EXPECT_FALSE(answered.failure) << "the server's stop failed the request: " << answered.text();
    EXPECT_EQ(next.status, 200) << next.text();
    EXPECT_EQ(qb::http3::ClientTestPeer::connect_attempts(*client), 1u) << "the next request was not served on the same connection";
    client->disconnect();
    server->close();
}

// A stop for a stream that is not a request stream of this server -- a server-initiated bidirectional stream, which
// HTTP/3 never opens -- or that names no stream it knows, told as the endpoint tells one: nothing new. The request in
// flight on the connection is not cancelled, and is answered.
namespace http3_client_failure_test {
struct ToldServer : qb::http3::Server<> {
    void
    told_stop(std::uint64_t const connection_id, std::uint64_t const stream_id) {
        dispatch(qb::io::async::quic::event::peer_stop_sending{connection_id, stream_id, request_cancelled});
    }
};
} // namespace http3_client_failure_test

TEST_F(Http3ClientFailure, AStopForNoRequestStreamOfTheServerChangesNothing) {
    std::vector<std::shared_ptr<http3_client_failure_test::H3Ctx>> waiting;
    http3_client_failure_test::Released                            released{waiting};
    std::vector<std::uint64_t>                                     peers;
    auto                                                           server = std::make_unique<http3_client_failure_test::ToldServer>();
    server->router().get("/held", [&waiting](std::shared_ptr<http3_client_failure_test::H3Ctx> ctx) { waiting.push_back(std::move(ctx)); });
    server->router().compile();
    ASSERT_TRUE(
        server->listen(qb::io::uri(http3_client_failure_test::origin(port)), qb::http::test::ssl_cert_path(), qb::http::test::ssl_key_path()));
    Outcome outcome; // before the client
    auto    client = http3_client_failure_test::client_of(port);
    ASSERT_TRUE(client->push_request(http3_client_failure_test::get(port, "/held"),
                                     [&outcome](qb::http::Response response) { outcome.take(std::move(response)); }));
    ASSERT_TRUE(pump([&] { return waiting.size() == 1; })) << "the server never held the request";
    const auto connection = qb::http3::ServerTestPeer::first_connection(*server);
    ASSERT_NE(connection, 0u);
    server->told_stop(connection, 1);       // a server-initiated bidirectional stream: never a request
    server->told_stop(connection, 400);     // a request stream the client never opened
    server->told_stop(connection + 100, 0); // a connection the server does not hold
    static_cast<void>(pump([] { return false; }, 100ms));
    EXPECT_FALSE(waiting.front()->is_cancelled()) << "a stop for no request stream of the server cancelled the request in flight";
    http3_client_failure_test::answer(waiting.front());
    ASSERT_TRUE(pump([&] { return outcome.count > 0; })) << "the request was never answered";
    EXPECT_EQ(outcome.status, 200) << outcome.text();
    waiting.clear();
    client->disconnect();
    server->close();
}

// The server's stop of a request stream told while the request is in flight, before any of its answer: the client fails
// nothing -- the answer that follows is read and delivered.
TEST_F(Http3ClientFailure, AServersStopBeforeItsAnswerFailsNothing) {
    std::vector<std::shared_ptr<http3_client_failure_test::H3Ctx>> waiting;
    auto                                                           server = http3_client_failure_test::server_with_credit(port, 100, waiting);
    ASSERT_TRUE(server);
    http3_client_failure_test::Released released{waiting};
    Outcome                             outcome; // before the client
    auto client = std::make_shared<http3_client_failure_test::ToldClient>(http3_client_failure_test::origin(port));
    client->set_verify_peer(false);
    client->set_auto_reconnect(false);
    ASSERT_TRUE(client->push_request(http3_client_failure_test::get(port, "/held"),
                                     [&outcome](qb::http::Response response) { outcome.take(std::move(response)); }));
    ASSERT_TRUE(pump([&] { return waiting.size() == 1; })) << "the server never held the request";
    client->told_stop(qb::http3::ClientTestPeer::last_stream_in_flight(*client), 0x0100 /* H3_NO_ERROR */);
    static_cast<void>(pump([] { return false; }, 50ms));
    EXPECT_EQ(outcome.count, 0) << "the server's stop failed the request: " << outcome.text();
    http3_client_failure_test::answer(waiting.front());
    ASSERT_TRUE(pump([&] { return outcome.count > 0; })) << "the answer was never delivered";
    EXPECT_EQ(outcome.status, 200) << outcome.text();
    EXPECT_FALSE(outcome.failure) << outcome.text();
    client->disconnect();
    server->close();
}

// A request's cancellation and its timeout look the request up by its id (Huly QB-1284): one entry of the registry of
// requests in flight is read, whatever the registry grew to. Each walked it, and a walk reads every slot the registry
// ever grew to. Here it grew to 10000 requests and holds three; the timer's firing is called as the loop calls it, a
// timer that is not due included -- the loop's timer may wake before the request's deadline.
TEST_F(Http3ClientFailure, ACancellationAndATimeoutReadOneRequestWhateverTheRegistryGrewTo) {
    using peer  = qb::http3::ClientTestPeer;
    auto server = http3_client_failure_test::server_on(port);
    ASSERT_TRUE(server);
    Outcome cancelled, timed_out, held; // before the client
    auto    client = http3_client_failure_test::client_of(port);
    peer::grow_then_empty(*client, 10000);
    ASSERT_GE(peer::registry_slots(*client), 10000u) << "the case proves nothing: the registry did not grow";
    ASSERT_EQ(peer::in_flight(*client), 0u);
    ASSERT_EQ(peer::indexed(*client), 0u) << "the index kept a request that left the registry";
    const auto push = [&](Outcome &outcome) {
        return client->push_request_with_id(qb::http::Request{qb::io::uri(http3_client_failure_test::origin(port) + "/hold")},
                                            [&outcome](qb::http::Response response) { outcome.take(std::move(response)); });
    };
    const auto cancelled_id = push(cancelled);
    const auto timed_out_id = push(timed_out);
    const auto held_id      = push(held);
    ASSERT_NE(cancelled_id, 0u);
    ASSERT_NE(timed_out_id, 0u);
    ASSERT_NE(held_id, 0u);
    ASSERT_TRUE(pump([&] { return peer::in_flight(*client) == 3; })) << "the case proves nothing: the requests never left the queue";
    EXPECT_EQ(peer::indexed(*client), 3u);

    auto before = peer::timing_out_reads(*client);
    peer::timer_fires(*client, held_id); // not due: armed again for what is left, nothing answered
    peer::timer_fires(*client, held_id);
    EXPECT_EQ(peer::timing_out_reads(*client) - before, 2u) << "a timer's firing read more than its request";
    EXPECT_EQ(held.count, 0) << held.text();

    before = peer::cancelling_reads(*client);
    EXPECT_TRUE(client->cancel_request(cancelled_id));
    EXPECT_EQ(peer::cancelling_reads(*client) - before, 1u) << "a cancellation read more than its request";
    EXPECT_TRUE(pump([&] { return cancelled.count > 0; }));
    EXPECT_EQ(cancelled.status, 499) << cancelled.text();
    EXPECT_EQ(cancelled.failure, client_errc::cancelled) << cancelled.text();
    EXPECT_FALSE(client->cancel_request(cancelled_id)) << "a request was cancelled twice";
    EXPECT_EQ(peer::cancelling_reads(*client) - before, 2u);

    peer::pushed_earlier(*client, timed_out_id, 10s); // its deadline of 5 s has passed
    before = peer::timing_out_reads(*client);
    peer::timer_fires(*client, timed_out_id);
    EXPECT_EQ(peer::timing_out_reads(*client) - before, 1u) << "a timeout read more than its request";
    EXPECT_TRUE(pump([&] { return timed_out.count > 0; }));
    EXPECT_EQ(timed_out.status, 408) << timed_out.text();
    EXPECT_EQ(timed_out.failure, client_errc::timeout) << timed_out.text();
    EXPECT_EQ(held.count, 0) << "the request that was neither cancelled nor due was answered: " << held.text();
    EXPECT_EQ(peer::in_flight(*client), 1u);
    EXPECT_EQ(peer::indexed(*client), 1u) << "the index kept a request that was answered";

    client->disconnect();
    EXPECT_TRUE(pump([&] { return held.count > 0; }));
    EXPECT_EQ(held.status, 503) << held.text();
    EXPECT_EQ(peer::in_flight(*client), 0u);
    EXPECT_EQ(peer::indexed(*client), 0u) << "the index kept a request the disconnect answered";
    server->close();
}

// A step about one request that waits to be sent -- its cancellation, its timeout, the taking back of its push -- reads
// that request, whatever waits beside it (Huly QB-1284): three hundred wait here behind one stream. The request is
// answered as it is with one alone in the queue, a step about a request in flight or about none reads no request that
// waits, and the others are sent in the order they were pushed.
TEST_F(Http3ClientFailure, AStepAboutOneRequestThatWaitsReadsThatRequestWhateverWaitsBesideIt) {
    using peer                       = qb::http3::ClientTestPeer;
    using id_t                       = qb::http3::request_id;
    constexpr std::size_t    waiting = 300;
    std::vector<std::string> served; // before the server: its route writes here
    auto                     server = http3_client_failure_test::server_on(port, [&served](qb::http3::Server<> &srv) {
        srv.router().get("/order/:id", [&served](std::shared_ptr<http3_client_failure_test::H3Ctx> ctx) {
            served.push_back(ctx->path_param("id"));
            ctx->response().status() = qb::http::status::OK;
            ctx->complete();
        });
    });
    ASSERT_TRUE(server);
    Outcome              held;
    std::vector<Outcome> outcomes(waiting); // before the client
    int                  owed_heard = 0, taken_back_heard = 0;
    auto                 client = http3_client_failure_test::client_of(port);
    client->set_max_concurrent_streams(1); // every request but the first waits
    peer::grow_then_empty(*client, 10000);
    const auto held_id = client->push_request_with_id(http3_client_failure_test::get(port, "/hold"),
                                                      [&held](qb::http::Response response) { held.take(std::move(response)); });
    ASSERT_NE(held_id, 0u);
    ASSERT_TRUE(pump([&] { return peer::in_flight(*client) == 1; })) << "the case proves nothing: no request is in flight";
    std::vector<id_t> ids;
    for (std::size_t i = 0; i < waiting; ++i) {
        ids.push_back(client->push_request_with_id(http3_client_failure_test::get(port, "/order/" + std::to_string(i)),
                                                   [&outcomes, i](qb::http::Response response) { outcomes[i].take(std::move(response)); }));
        ASSERT_NE(ids.back(), 0u);
    }
    ASSERT_EQ(peer::queued(*client), waiting) << "the case proves nothing: the requests do not wait";
    ASSERT_EQ(peer::waiting_order(*client), ids);
    EXPECT_EQ(peer::waiting_untimed(*client), 0u) << "a request waits with no timer armed";

    std::vector<std::size_t> gone; // the places, in the push order, of the requests that left the queue unsent
    const auto               still_waiting = [&] {
        std::vector<id_t> left;
        for (std::size_t i = 0; i < waiting; ++i)
            if (std::find(gone.begin(), gone.end(), i) == gone.end())
                left.push_back(ids[i]);
        return left;
    };
    const auto in_order = [&](char const *const after) {
        const auto left = still_waiting();
        EXPECT_EQ(peer::waiting_order(*client), left) << after;
        EXPECT_EQ(peer::waiting_order_from_the_last(*client), std::vector<id_t>(left.rbegin(), left.rend())) << after;
        EXPECT_EQ(peer::queued(*client), left.size()) << after;
    };

    // Cancelled: in the middle, the last pushed, the first to be sent.
    for (const std::size_t place : {waiting / 2, waiting - 1, std::size_t{0}}) {
        const auto before = peer::waiting_reads(*client);
        EXPECT_TRUE(client->cancel_request(ids[place]));
        EXPECT_EQ(peer::waiting_reads(*client) - before, 1u) << "the cancellation of the request at " << place << " read others";
        EXPECT_EQ(outcomes[place].count, 1) << "a request that waits is answered inside its cancellation";
        EXPECT_EQ(outcomes[place].status, 499) << outcomes[place].text();
        EXPECT_EQ(outcomes[place].failure, client_errc::cancelled) << outcomes[place].text();
        gone.push_back(place);
        in_order("after a cancellation");
        const auto again = peer::waiting_reads(*client);
        EXPECT_FALSE(client->cancel_request(ids[place])) << "a request was cancelled twice";
        EXPECT_EQ(peer::waiting_reads(*client) - again, 0u) << "the cancellation of no request read requests that wait";
    }

    // Its timer fires: early, the request stays and is armed again; due, it is answered 408.
    {
        const std::size_t place  = waiting / 3;
        auto              before = peer::waiting_reads(*client);
        peer::timer_fires(*client, ids[place]);
        EXPECT_EQ(peer::waiting_reads(*client) - before, 1u) << "a timer that fired early read others";
        EXPECT_EQ(outcomes[place].count, 0) << outcomes[place].text();
        in_order("after a timer that fired early");
        peer::waiting_pushed_earlier(*client, ids[place], 10s); // its deadline of 5 s has passed
        before = peer::waiting_reads(*client);
        peer::timer_fires(*client, ids[place]);
        EXPECT_EQ(peer::waiting_reads(*client) - before, 1u) << "the timeout of a request that waits read others";
        EXPECT_EQ(outcomes[place].count, 1) << "a request that waits is answered inside its timeout";
        EXPECT_EQ(outcomes[place].status, 408) << outcomes[place].text();
        EXPECT_EQ(outcomes[place].failure, client_errc::timeout) << outcomes[place].text();
        gone.push_back(place);
        in_order("after a timeout");
    }

    // The timer of the request in flight fires early: no request that waits is read.
    {
        const auto before = peer::waiting_reads(*client);
        peer::timer_fires(*client, held_id);
        EXPECT_EQ(peer::waiting_reads(*client) - before, 0u) << "the timer of a request in flight read requests that wait";
        EXPECT_EQ(held.count, 0) << held.text();
    }

    // Its push taken back: it leaves the queue unanswered, and the registry is looked up once, not walked.
    {
        const std::size_t place   = 2 * waiting / 3;
        const auto        before  = peer::waiting_reads(*client);
        const auto        lookups = peer::taking_back_reads(*client);
        peer::taken_back(*client, ids[place], 0);
        EXPECT_EQ(peer::waiting_reads(*client) - before, 1u) << "the taking back of a request that waits read others";
        EXPECT_EQ(peer::taking_back_reads(*client) - lookups, 0u) << "a request found waiting was looked up in flight";
        gone.push_back(place);
        in_order("after a push taken back");
    }

    // The answers owed: a push taken back reads none when its request is found, waiting or in flight -- it was not
    // answered --, and reads them for a request found nowhere, whose answer is then never heard.
    {
        const auto answered = peer::last_batch(*client) + 1000000; // the id of no request that waits or is in flight
        for (int i = 0; i < 50; ++i)
            peer::owe(*client, [&owed_heard] { ++owed_heard; }, 0);
        peer::owe(*client, [&taken_back_heard] { ++taken_back_heard; }, answered);
        const auto told = peer::last_batch(*client) + 7; // a batch that is registered no more: it was told
        peer::owe(*client, [&taken_back_heard] { ++taken_back_heard; }, 0, told);
        const std::size_t place  = waiting / 5;
        auto              before = peer::owed_reads(*client);
        peer::taken_back(*client, ids[place], 0);
        EXPECT_EQ(peer::owed_reads(*client) - before, 0u) << "the taking back of a request that waits read the answers owed";
        gone.push_back(place);
        in_order("after a push taken back with answers owed");
        before = peer::owed_reads(*client);
        peer::taken_back(*client, answered, 0);
        EXPECT_EQ(peer::owed_reads(*client) - before, 52u);
        before = peer::owed_reads(*client);
        peer::taken_back(*client, 0, told);
        EXPECT_EQ(peer::owed_reads(*client) - before, 52u);
        ASSERT_TRUE(pump([&] { return owed_heard == 50; })) << "the answers owed were never heard";
        EXPECT_EQ(taken_back_heard, 0) << "the answer owed to a request or to a batch taken back was heard";
    }

    // A batch whose members wait, taken back: its members are read, by their ids, and nothing of what waits beside them.
    {
        bool                           heard = false;
        std::vector<qb::http::Request> members;
        for (int i = 0; i < 3; ++i)
            members.push_back(http3_client_failure_test::get(port, "/order/member"));
        ASSERT_TRUE(client->push_requests(std::move(members), [&heard](std::vector<qb::http::Response>) { heard = true; }));
        ASSERT_EQ(peer::queued(*client), still_waiting().size() + 3) << "the case proves nothing: the members do not wait";
        const auto before  = peer::waiting_reads(*client);
        const auto lookups = peer::taking_back_reads(*client);
        peer::taken_back(*client, 0, peer::last_batch(*client));
        EXPECT_EQ(peer::waiting_reads(*client) - before, 3u) << "the taking back of a batch of three read more than its members";
        EXPECT_EQ(peer::taking_back_reads(*client) - lookups, 3u);
        in_order("after a batch taken back");
        static_cast<void>(pump([] { return false; }, 20ms));
        EXPECT_FALSE(heard) << "a batch taken back was heard";
    }

    // The request in flight, taken back: one lookup of the registry, which grew to ten thousand requests.
    {
        ASSERT_GE(peer::registry_slots(*client), 10000u) << "the case proves nothing: the registry did not grow";
        const auto before  = peer::waiting_reads(*client);
        const auto lookups = peer::taking_back_reads(*client);
        peer::taken_back(*client, held_id, 0);
        EXPECT_EQ(peer::waiting_reads(*client) - before, 0u) << "the taking back of a request in flight read requests that wait";
        EXPECT_EQ(peer::taking_back_reads(*client) - lookups, 1u) << "the taking back of one request read more of the registry";
        EXPECT_EQ(peer::in_flight(*client), 0u) << "a request taken back stayed in flight";
        in_order("after a request in flight taken back");
    }

    // The others are sent in the order they were pushed: one stream at a time, each answered before the next leaves.
    // Nothing is in flight: one more push runs the pass that sends them, and waits behind them all.
    Outcome last;
    ASSERT_NE(client->push_request_with_id(http3_client_failure_test::get(port, "/order/last"),
                                           [&last](qb::http::Response response) { last.take(std::move(response)); }),
              0u);
    ASSERT_TRUE(pump([&] { return last.count > 0; }, 30s)) << "the requests that waited never left";
    EXPECT_EQ(last.status, 200) << last.text();
    std::vector<std::string> expected;
    for (std::size_t i = 0; i < waiting; ++i)
        if (std::find(gone.begin(), gone.end(), i) == gone.end())
            expected.push_back(std::to_string(i));
    expected.emplace_back("last");
    EXPECT_EQ(served, expected) << "the requests that waited were not sent in the order they were pushed";
    for (std::size_t i = 0; i < waiting; ++i) {
        if (i == 2 * waiting / 3 || i == waiting / 5) {
            EXPECT_EQ(outcomes[i].count, 0) << "a request taken back was answered: " << outcomes[i].text();
        } else {
            EXPECT_EQ(outcomes[i].count, 1) << "request " << i << ": " << outcomes[i].text();
            if (std::find(gone.begin(), gone.end(), i) == gone.end()) {
                EXPECT_EQ(outcomes[i].status, 200) << "request " << i << ": " << outcomes[i].text();
            }
        }
    }
    EXPECT_EQ(peer::queued(*client), 0u);
    EXPECT_EQ(peer::in_flight(*client), 0u);
    EXPECT_EQ(held.count, 0) << "a request taken back was answered: " << held.text();
    client->disconnect();
    server->close();
}

// A batch pushed before the connection is made: each member that waits is timed, the last pushed and those ahead of
// it. One member in flight and two that wait, taken back: every member is found by its id, the one in flight leaves the
// registry, and the batch is never heard. What a disconnect finds waiting is answered 503, each request once.
TEST_F(Http3ClientFailure, ABatchTakenBackIsFoundByItsMembersIdsWhereverTheyAre) {
    using peer  = qb::http3::ClientTestPeer;
    auto server = http3_client_failure_test::server_on(port);
    ASSERT_TRUE(server);
    Outcome first, second; // before the client
    bool    heard  = false;
    auto    client = http3_client_failure_test::client_of(port);
    client->set_max_concurrent_streams(1);
    std::vector<qb::http::Request> members;
    for (int i = 0; i < 3; ++i)
        members.push_back(http3_client_failure_test::get(port, "/hold"));
    ASSERT_TRUE(client->push_requests(std::move(members), [&heard](std::vector<qb::http::Response>) { heard = true; }));
    ASSERT_EQ(peer::queued(*client), 3u) << "the case proves nothing: the members do not wait for the connection";
    EXPECT_EQ(peer::waiting_untimed(*client), 0u) << "a member waits for the connection with no timer armed";
    const auto first_id  = client->push_request_with_id(http3_client_failure_test::get(port, "/hold"),
                                                        [&first](qb::http::Response response) { first.take(std::move(response)); });
    const auto second_id = client->push_request_with_id(http3_client_failure_test::get(port, "/hold"),
                                                        [&second](qb::http::Response response) { second.take(std::move(response)); });
    ASSERT_NE(first_id, 0u);
    ASSERT_NE(second_id, 0u);
    ASSERT_TRUE(pump([&] { return peer::in_flight(*client) == 1; })) << "the case proves nothing: no member is in flight";
    ASSERT_EQ(peer::queued(*client), 4u);

    const auto before  = peer::waiting_reads(*client);
    const auto lookups = peer::taking_back_reads(*client);
    peer::taken_back(*client, 0, peer::last_batch(*client));
    EXPECT_EQ(peer::waiting_reads(*client) - before, 2u) << "two members waited";
    EXPECT_EQ(peer::taking_back_reads(*client) - lookups, 3u) << "the registry is looked up once for each member";
    EXPECT_EQ(peer::in_flight(*client), 0u) << "the member in flight stayed there";
    EXPECT_EQ(peer::waiting_order(*client), (std::vector<qb::http3::request_id>{first_id, second_id}));
    static_cast<void>(pump([] { return false; }, 20ms));
    EXPECT_FALSE(heard) << "a batch taken back was heard";

    client->disconnect();
    EXPECT_TRUE(pump([&] { return first.count > 0 && second.count > 0; }));
    EXPECT_EQ(first.count, 1) << first.text();
    EXPECT_EQ(second.count, 1) << second.text();
    EXPECT_EQ(first.status, 503) << first.text();
    EXPECT_EQ(second.status, 503) << second.text();
    EXPECT_EQ(peer::queued(*client), 0u);
    EXPECT_FALSE(heard) << "a batch taken back was heard at the disconnect";
    server->close();
}

// The client's queue and its registry are its own, where it made them: the queue and its requests are linked to one
// another by address, and the registry's map and index change together by its members alone -- neither is copied nor
// moved (Huly QB-1284); each is made by its default constructor.
TEST(Http3ClientRequestHolders, AreNeitherCopiedNorMoved) {
    using waiting   = qb::http3::ClientTestPeer::waiting_requests_type;
    using in_flight = qb::http3::ClientTestPeer::in_flight_requests_type;
    EXPECT_TRUE(std::is_default_constructible_v<waiting>) << "the queue";
    EXPECT_FALSE(std::is_copy_constructible_v<waiting>) << "the queue is copied";
    EXPECT_FALSE(std::is_copy_assignable_v<waiting>) << "the queue is copied";
    EXPECT_FALSE(std::is_move_constructible_v<waiting>) << "the queue is moved";
    EXPECT_FALSE(std::is_move_assignable_v<waiting>) << "the queue is moved";
    EXPECT_TRUE(std::is_default_constructible_v<in_flight>) << "the registry";
    EXPECT_FALSE(std::is_copy_constructible_v<in_flight>) << "the registry is copied";
    EXPECT_FALSE(std::is_copy_assignable_v<in_flight>) << "the registry is copied";
    EXPECT_FALSE(std::is_move_constructible_v<in_flight>) << "the registry is moved";
    EXPECT_FALSE(std::is_move_assignable_v<in_flight>) << "the registry is moved";
}

// ------------------------------------------------------------------------------------ the end of a callback's closure
// What the closure of a request's callback does as it ends (Huly QB-1284; tests/shared/closure_end.h): the HTTP/3
// client holds every case.
namespace closure_end_test {

/// The HTTP/3 kit: a server and a client over QUIC.
struct Http3 {
    using session_type                                  = qb::http3::DefaultSession;
    static constexpr int  told_of_an_answer_that_closes = 502;   ///< a field no HTTP/3 response carries (RFC 9114 section 4.2)
    static constexpr bool carries_one_request_at_a_time = false; ///< several requests are in flight at once

    std::unique_ptr<qb::http3::Server<>> server = qb::http3::make_server();
    std::uint16_t                        port   = qb::http::test::ephemeral_udp_port();

    [[nodiscard]] static bool
    ready() {
        return qb::http::test::certs_available();
    }
    [[nodiscard]] bool
    listen() {
        return server->listen(qb::io::uri("https://127.0.0.1:" + std::to_string(port)), qb::http::test::ssl_cert_path(),
                              qb::http::test::ssl_key_path());
    }
    [[nodiscard]] std::shared_ptr<qb::http3::Client>
    client() const {
        auto made = qb::http3::make_client("https://127.0.0.1:" + std::to_string(port));
        made->set_verify_peer(false);
        return made;
    }
    /// The server ends the connection of @p ctx, its request in flight.
    template <typename Ctx>
    void
    end(Ctx &ctx) {
        if (auto session = ctx.session())
            server->close_connection(session->connection_id(), NGHTTP3_H3_NO_ERROR, "the server ends the connection");
    }
    /// How many requests @p client has in flight at once.
    template <typename Client>
    static void
    carries(Client &client, std::size_t const count) {
        client.set_max_concurrent_streams(count);
    }
};

INSTANTIATE_TYPED_TEST_SUITE_P(Http3, ClosureEnd, Http3);
INSTANTIATE_TYPED_TEST_SUITE_P(Http3, TakenBackClosureEnd, Http3);
INSTANTIATE_TYPED_TEST_SUITE_P(Http3, ConnectClosureEnd, Http3);
INSTANTIATE_TYPED_TEST_SUITE_P(Http3, PushedBackClosureEnd, Http3);
INSTANTIATE_TYPED_TEST_SUITE_P(Http3, DrainClosureEnd, Http3);
INSTANTIATE_TYPED_TEST_SUITE_P(Http3, GivenByName, Http3);

} // namespace closure_end_test

namespace closure_end_test {
/// connect() calls made while a close is under way, which wait for its end: they start together there, or are given up by a
/// second disconnect(). Each closure holds its object by value, and every end asks for another connection, four times at
/// most: every callback of a connect() the client accepted is heard once.
void
connects_behind_a_close(bool const given_up) {
    ASSERT_TRUE(Http3::ready());
    qb::io::async::init();
    constexpr int asked = 3;
    Seen          seen;
    Plan          plan(seen);
    int           more = 4, extra = 0, extra_accepted = 0;
    bool          over = false;
    Http3         kit;
    kit.server->router().get("/ok", [](auto ctx) { ctx->text("ok"); });
    kit.server->router().compile();
    ASSERT_TRUE(kit.listen());
    auto        client = kit.client();
    auto *const raw    = client.get();
    client->set_connect_timeout(30s);
    plan.then = [&, raw] {
        if (over || more == 0)
            return;
        --more;
        if (raw->connect([&extra](bool, std::string const &) { ++extra; }))
            ++extra_accepted;
    };
    ASSERT_TRUE(client->push_request(get("/ok"), [&, raw](qb::http::Response) {
        ++seen.first;
        raw->disconnect(); // under the read of the response: the close waits for its end, and so does what connects now
        for (int i = 0; i < asked; ++i)
            EXPECT_TRUE(raw->connect([acts = Acts{plan}](bool, std::string const &) { ++acts.seen().connects; }));
        plan.armed = true; // every connect() has returned: from here the client alone ends copies
        if (given_up)
            raw->disconnect();
    }));
    EXPECT_TRUE(pump([&] { return seen.first == 1 && seen.connects == asked && extra == extra_accepted; }))
        << "heard " << seen.connects << " of " << asked << ", and " << extra << " of " << extra_accepted;
    turns();
    over = true;
    EXPECT_GE(plan.acted, asked);
    client.reset();
    turns();
    kit.server.reset();
    turns();
    EXPECT_EQ(seen.connects, asked);
    EXPECT_EQ(extra, extra_accepted);
}
} // namespace closure_end_test

TEST(Http3ConnectClosureEnd, BehindACloseEveryEndConnectsAndEachCallbackIsHeardOnce) {
    closure_end_test::connects_behind_a_close(false);
}
TEST(Http3ConnectClosureEnd, GivenUpBehindACloseEveryEndConnectsAndEachCallbackIsHeardOnce) {
    closure_end_test::connects_behind_a_close(true);
}

// A request the client accepts: what its push ends of the copies of a closure held by value, as it keeps the callback in
// its request, does what a callback may do (closure_end.h).
TEST(Http3ClosureEndAtAPush, AnAcceptedPushWhoseEndsOfAClosureHeldByValueDisconnect) {
    closure_end_test::accepted_with_its_push_armed<closure_end_test::Http3>(closure_end_test::Does::disconnects);
}
TEST(Http3ClosureEndAtAPush, AnAcceptedPushWhoseEndsOfAClosureHeldByValuePush) {
    closure_end_test::accepted_with_its_push_armed<closure_end_test::Http3>(closure_end_test::Does::pushes);
}
TEST(Http3ClosureEndAtAPush, AnAcceptedPushWhoseEndsOfAClosureHeldByValueDropTheLastReference) {
    closure_end_test::accepted_with_its_push_armed<closure_end_test::Http3>(closure_end_test::Does::drops_the_last_reference);
}

// A callback the client takes: what the end of a copy of its closure does as it is moved into the client (closure_end.h).
TEST(Http3ClosureEndWhereItIsTaken, ByAPush) {
    closure_end_test::taken<closure_end_test::Http3>(closure_end_test::Taken::by_a_push);
}
TEST(Http3ClosureEndWhereItIsTaken, APushMadeThereCountsAgainstTheBound) {
    closure_end_test::pushed_past_the_bound_as_it_is_taken<closure_end_test::Http3>();
}
TEST(Http3ClosureEndWhereItIsTaken, ByABatch) {
    closure_end_test::taken<closure_end_test::Http3>(closure_end_test::Taken::by_a_batch);
}
TEST(Http3ClosureEndWhereItIsTaken, ByAConnect) {
    closure_end_test::taken<closure_end_test::Http3>(closure_end_test::Taken::by_a_connect);
}
TEST(Http3ClosureEndWhereItIsTaken, ByAConnectThatWaits) {
    closure_end_test::taken<closure_end_test::Http3>(closure_end_test::Taken::by_a_connect_that_waits);
}
