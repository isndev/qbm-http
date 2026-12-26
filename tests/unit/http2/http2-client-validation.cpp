/**
 * @file qbm/http/tests/unit/http2/http2-client-validation.cpp
 * @brief Server-free validation tests for the persistent HTTP/2 client object.
 *
 * The unit half of the former `test-coro-http2-client.cpp`. These cases drive
 * `qb::http2::Client` WITHOUT a live server, a socket, or TLS: they exercise the
 * deterministic, parallel-safe portion of the public client surface —
 *
 *   - construction-time base-URI scheme validation (`make_client` rejects plain
 *     `http://`),
 *   - same-origin enforcement on absolute request URIs (single + batch),
 *   - per-request statistics (`get_stats()` total/successful/failed),
 *   - reentrancy of the batch failure path (a failure callback may queue a new
 *     batch that a later failure pass must still drain),
 *   - awaiter lifetime when the client is destroyed before the coroutine is
 *     resumed (connect awaiter, and a request awaiter destroyed mid-flight).
 *
 * No TLS handshake RUNS here — but the TU is nonetheless `REQUIRES ssl`, and that is
 * not a conservatism. `qb::http2::Client` is *defined* as
 * `qb::io::async::tcp::client<Client, qb::io::transport::stcp>` and the `2/http2.h`
 * server it pulls in as `::acceptor<..., qb::io::transport::saccept>`; neither transport
 * type exists when `QB_HAS_SSL=OFF`, so this file does not compile there. (An earlier
 * comment here claimed the opposite and the test was registered un-gated — which is
 * exactly how the SSL-off lane broke.) The live loopback+TLS half lives in
 * `system/http2/http2-client-coro.cpp`.
 *
 * The twelve sibling http2 unit TUs really are OpenSSL-free: they include only the
 * `2/protocol/` wire codec (frame layer, HPACK, stream state), which is compiled
 * unconditionally into libqbm-http.
 *
 * The `origin::same` comparison helper is also pinned here because the client's
 * same-origin rejection is built on it and these are the most direct, fixture-
 * free assertions of that contract.
 *
 * A case declares what its callbacks write BEFORE its client: a client answers every callback it still holds from its
 * destructor (Huly QB-1246), and a case that fails returns early, so state declared after the client is dead by then.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <type_traits>
#include <string>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include <qbm/http/2/client.h>
#include <qbm/http/2/http2.h>
#include <qbm/http/coro.h>
#include <qbm/http/origin.h>

using namespace std::chrono_literals;

namespace http2_client_validation_test {

qb::io::async::task<void>
await_one_request(std::shared_ptr<qb::http2::Client> client, bool &entered, bool &resumed) {
    qb::http::Request request{qb::io::uri("https://localhost:1/armed-abandon")};
    entered = true;
    (void) co_await client->push_request(std::move(request));
    resumed = true;
}

} // namespace http2_client_validation_test

// The suite's door to the client (declared by client.h, defined here, in the test alone): requests in flight and
// queued with no connection, held as the client's own pass holds them; the steps the loop runs for them, called as the
// loop calls them; and what those steps read (Huly QB-1284).
namespace qb::http2 {
struct ClientTestPeer {
    using instant = std::chrono::steady_clock::time_point;

    /// A request in flight, as send_pending() holds one: sent under @p key on @p stream_id, pushed at @p pushed_at.
    static void
    hold(Client &client, std::uint32_t const key, std::uint32_t const stream_id, instant const pushed_at, ResponseCallback callback) {
        auto context        = std::make_unique<RequestContext>();
        context->callback   = std::move(callback);
        context->created_at = pushed_at;
        context->timeout    = client._request_timeout;
        client.include_timeout(context->timeout);
        context->stream_id = stream_id;
        client._active_requests.hold(key, std::move(context));
    }
    /// A request in the queue, as push_request() leaves one: pushed at @p pushed_at.
    static void
    queue(Client &client, instant const pushed_at, ResponseCallback callback) {
        auto context        = std::make_unique<RequestContext>();
        context->callback   = std::move(callback);
        context->created_at = pushed_at;
        context->timeout    = client._request_timeout;
        client.include_timeout(context->timeout);
        context->id = client._next_request_id++;
        client._pending_requests.push_back(std::move(context));
    }
    static void
    age_queue(Client &client, std::chrono::seconds elapsed) {
        for (auto *ctx = client._pending_requests.first(); ctx; ctx = ctx->waits_behind)
            ctx->created_at -= elapsed;
    }
    /// The steps: a response heard for the request sent under @p key; the timeout armed; the timer's firing; the stream
    /// @p stream_id reset by the server.
    static void
    answer(Client &client, std::uint32_t const key) {
        client.on(qb::http::Response{}, key);
    }
    static void
    arm(Client &client) {
        client.arm_request_timeout();
    }
    static void
    fire(Client &client) {
        client.check_request_timeouts();
    }
    static void
    reset_by_the_server(Client &client, std::uint32_t const stream_id) {
        client.on(qb::protocol::http2::Http2StreamErrorEvent{stream_id, qb::protocol::http2::ErrorCode::CANCEL, "reset by the test"});
    }
    /// What the steps read.
    static std::uint64_t
    arming_reads(Client const &client) {
        return client._step_reads.arming;
    }
    static std::uint64_t
    firing_reads(Client const &client) {
        return client._step_reads.firing;
    }
    static std::uint64_t
    failing_reads(Client const &client) {
        return client._step_reads.failing;
    }
    /// The registry: the slots a walk of it reads, the streams it indexes, and its keys in the order a walk reads them.
    static std::size_t
    registry_slots(Client const &client) {
        return client._active_requests.slots();
    }
    static std::size_t
    indexed(Client const &client) {
        return client._active_requests.indexed();
    }
    static std::vector<std::uint32_t>
    keys_in_walk_order(Client const &client) {
        std::vector<std::uint32_t> keys;
        for (auto const &[key, context] : client._active_requests)
            keys.push_back(key);
        return keys;
    }
    static std::size_t
    queued(Client const &client) {
        return client._pending_requests.size();
    }
    /// The number the next request pushed is given, and the numbers of the requests that wait, the queue's first first.
    static std::uint64_t
    next_number(Client const &client) {
        return client._next_request_id;
    }
    static std::vector<std::uint64_t>
    waiting_numbers(Client const &client) {
        std::vector<std::uint64_t> numbers;
        for (auto const *waits = client._pending_requests.first(); waits; waits = waits->waits_behind)
            numbers.push_back(waits->id);
        return numbers;
    }
    /// A request in flight as hold() holds one, with the number its push gave it. @return that number.
    static std::uint64_t
    hold_numbered(Client &client, std::uint32_t const key, std::uint32_t const stream_id, instant const pushed_at, ResponseCallback callback) {
        auto context        = std::make_unique<RequestContext>();
        context->callback   = std::move(callback);
        context->created_at = pushed_at;
        context->timeout    = client._request_timeout;
        client.include_timeout(context->timeout);
        context->stream_id = stream_id;
        context->id        = client._next_request_id++;
        const auto number  = context->id;
        client._active_requests.hold(key, std::move(context));
        return number;
    }
    /// A batch of @p members members in the queue, as push_requests() leaves one: pushed at @p pushed_at. @return its id.
    static std::uint64_t
    queue_batch(Client &client, instant const pushed_at, std::size_t const members, BatchResponseCallback callback) {
        auto batch        = std::make_unique<BatchRequestContext>();
        batch->callback   = std::move(callback);
        batch->created_at = pushed_at;
        batch->responses.resize(members);
        batch->first_member = batch->members_end = client._next_request_id;
        const auto batch_id                      = client._next_batch_id++;
        for (std::size_t i = 0; i < members; ++i) {
            auto context        = std::make_unique<RequestContext>();
            context->created_at = pushed_at;
            context->timeout    = client._request_timeout;
            client.include_timeout(context->timeout);
            context->batch_id    = batch_id;
            context->batch_index = i;
            context->id          = client._next_request_id++;
            batch->members_end   = client._next_request_id;
            client._pending_requests.push_back(std::move(context));
        }
        client._active_batches[batch_id] = std::move(batch);
        return batch_id;
    }
    /// The batch pushed last.
    static std::uint64_t
    last_batch(Client const &client) {
        return client._next_batch_id - 1;
    }
    /// The request @p number pushed at @p pushed_at, or the batch @p batch, taken back as the push an exception leaves
    /// takes it back; and what the taking back read, of the requests that wait and of those in flight.
    static void
    taken_back(Client &client, std::uint64_t const number, std::uint64_t const batch, instant const pushed_at = {}) {
        client.withdraw(number, batch, pushed_at);
    }
    static std::uint64_t
    taking_back_waiting_reads(Client const &client) {
        return client._step_reads.taking_back_waiting;
    }
    static std::uint64_t
    taking_back_in_flight_reads(Client const &client) {
        return client._step_reads.taking_back_in_flight;
    }
    static std::uint64_t
    taking_back_owed_reads(Client const &client) {
        return client._step_reads.taking_back_owed;
    }
    /// An answer owed to the request @p number or to the batch @p batch, as the client keeps one for its turn; and
    /// that turn.
    static void
    owe(Client &client, std::function<void()> answer, std::uint64_t const number, std::uint64_t const batch = 0) {
        client.owe(std::move(answer), number, batch);
    }
    static void
    turn(Client &client) {
        client.run_turn();
    }
    /// What the client's timer is armed for; zero when it is not armed.
    static qb::duration
    armed_for(Client const &client) {
        return client.getTimeout();
    }
    /// The client's registry of the requests in flight (Huly QB-1284).
    using in_flight_requests_type = decltype(Client::_active_requests);
};
} // namespace qb::http2

namespace http2_client_validation_test {

using peer    = qb::http2::ClientTestPeer;
using instant = std::chrono::steady_clock::time_point;

/// What the callbacks of a case's requests heard, in the order they heard it: the request's key (0 for a queued one)
/// and the status. Declared before the case's client (the file's note).
struct Heard {
    std::vector<std::pair<std::uint32_t, int>> answers;

    [[nodiscard]] qb::http2::ResponseCallback
    by(std::uint32_t const key) {
        return [this, key](qb::http::Response response) {
            answers.emplace_back(key, static_cast<int>(response.status().code()));
        };
    }
};

/// A registry that grew to @p grown requests in flight and holds one: the requests sent under 1..@p grown, on the
/// streams 1, 3, 5, ..., each pushed @p age ago, and every one but the last answered.
void
grow_then_answer_all_but_one(qb::http2::Client &client, Heard &heard, std::uint32_t const grown, std::chrono::seconds const age) {
    const auto pushed = std::chrono::steady_clock::now() - age;
    for (std::uint32_t key = 1; key <= grown; ++key)
        peer::hold(client, key, 2 * key - 1, pushed, heard.by(key));
    for (std::uint32_t key = 1; key < grown; ++key)
        peer::answer(client, key);
}

/// Whether the timer is armed for the deadline of a request pushed at @p pushed, under a timeout of @p timeout: the
/// time left read between two readings of the clock, one before the arming and one after.
::testing::AssertionResult
armed_for_the_request_pushed_at(qb::http2::Client const &client, instant const pushed, qb::duration const timeout, instant const before,
                                instant const after) {
    const auto armed    = peer::armed_for(client);
    const auto at_most  = timeout - std::chrono::duration_cast<qb::duration>(before - pushed) + std::chrono::microseconds(1);
    const auto at_least = timeout - std::chrono::duration_cast<qb::duration>(after - pushed) - std::chrono::microseconds(1);
    if (armed >= at_least && armed <= at_most)
        return ::testing::AssertionSuccess();
    return ::testing::AssertionFailure() << "armed for " << std::chrono::duration_cast<std::chrono::microseconds>(armed).count()
                                         << " us, expected between " << std::chrono::duration_cast<std::chrono::microseconds>(at_least).count()
                                         << " and " << std::chrono::duration_cast<std::chrono::microseconds>(at_most).count() << " us";
}

} // namespace http2_client_validation_test

namespace {

// ---------------------------------------------------------------------------
// origin::same — the same-origin oracle the client's request validation rests on
// ---------------------------------------------------------------------------

TEST(HttpOriginTest, ComparesHostCaseInsensitivelyAndNormalizesDefaultPorts) {
    using qb::http::origin::same;
    using qb::io::uri;

    // Host case-insensitivity + implicit-vs-explicit default https port (443).
    EXPECT_TRUE(same(uri("https://LOCALHOST/resource"), uri("https://localhost:443/")));
    // Leading zeros in the port are still the default port.
    EXPECT_TRUE(same(uri("https://localhost:0443/resource"), uri("https://localhost:443/")));
    // Default http port (80), explicit vs implicit, host case-insensitive.
    EXPECT_TRUE(same(uri("http://Example.com:80/path"), uri("http://example.COM/")));
    EXPECT_TRUE(same(uri("http://example.com:00080/path"), uri("http://EXAMPLE.com/")));

    // Different explicit port -> different origin.
    EXPECT_FALSE(same(uri("https://localhost:444/path"), uri("https://localhost/")));
    // Out-of-range port string must not silently compare equal to the default.
    EXPECT_FALSE(same(uri("https://localhost:65536/path"), uri("https://localhost:443/")));
    // Different scheme -> different origin even with the same host.
    EXPECT_FALSE(same(uri("http://localhost/path"), uri("https://localhost/")));
}

// ---------------------------------------------------------------------------
// Construction-time scheme validation
// ---------------------------------------------------------------------------

TEST(Http2ClientConfigTest, MakeClientRejectsPlainHttpBaseUri) {
    EXPECT_THROW(
        {
            auto client = qb::http2::make_client("http://localhost:29881");
            (void) client;
        },
        std::invalid_argument);
}

TEST(Http2ClientConfigTest, MakeClientAcceptsHttpsBaseUriAndExposesIt) {
    auto client = qb::http2::make_client("https://localhost:8443");
    ASSERT_NE(client, nullptr);
    EXPECT_FALSE(client->is_connecting());
    EXPECT_FALSE(client->is_connected());
    EXPECT_EQ(client->get_active_request_count(), 0u);

    const auto &base = client->get_base_uri();
    EXPECT_EQ(base.scheme(), "https");
    EXPECT_EQ(base.host(), "localhost");

    auto [total, successful, failed] = client->get_stats();
    EXPECT_EQ(total, 0u);
    EXPECT_EQ(successful, 0u);
    EXPECT_EQ(failed, 0u);
}

// Pure configuration accessor surface: the verify_peer round-trip plus the
// max-concurrent-streams / max-pending setters (pure stores) that the rest of the
// suite does not otherwise reach.
TEST(Http2ClientConfigTest, ConfigurationAccessorsRoundTrip) {
    auto client = qb::http2::make_client("https://localhost:8443");

    EXPECT_TRUE(client->verify_peer()); // default: TLS verification on
    client->set_verify_peer(false);
    EXPECT_FALSE(client->verify_peer());
    client->set_verify_peer(true);
    EXPECT_TRUE(client->verify_peer());

    // Pure stores; assert callable on the public API (no observable getter, but
    // they must compile + run without disturbing the request counters / state).
    client->set_connect_timeout(5s);
    client->set_request_timeout(7s);
    client->set_max_concurrent_streams(8);
    client->set_max_pending_requests(64);
    client->set_auto_reconnect(false);

    EXPECT_FALSE(client->is_connecting());
    EXPECT_FALSE(client->is_connected());
    EXPECT_EQ(client->get_active_request_count(), 0u);
    auto [total, successful, failed] = client->get_stats();
    EXPECT_EQ(total, 0u);
    EXPECT_EQ(successful, 0u);
    EXPECT_EQ(failed, 0u);
}

// max_pending_requests(0): a same-origin request that PASSES scheme/origin
// validation still trips the outstanding-request bound (0 pending + 0 active >= 0)
// and is rejected synchronously with 503 "pending request limit reached", failing
// the request and returning false — without ever connecting.
TEST(Http2ClientConfigTest, PendingRequestLimitRejectsValidatedRequestWith503) {
    bool               done = false;
    qb::http::Response response;
    auto               client = qb::http2::make_client("https://localhost:443");
    client->set_max_pending_requests(0);

    qb::http::Request request{qb::io::uri("https://localhost:443/ping")};
    const bool        queued = client->push_request(std::move(request), [&](qb::http::Response res) {
        response = std::move(res);
        done     = true;
    });

    EXPECT_FALSE(queued); // over the bound -> push_request returns false
    ASSERT_TRUE(done);    // synchronous error callback
    EXPECT_EQ(response.status(), qb::http::status::SERVICE_UNAVAILABLE);
    EXPECT_EQ(response.body().template as<std::string>(), "HTTP/2 client pending request limit reached");
    EXPECT_FALSE(client->is_connecting());
    EXPECT_FALSE(client->is_connected());

    auto [total, successful, failed] = client->get_stats();
    EXPECT_EQ(total, 1u);
    EXPECT_EQ(successful, 0u);
    EXPECT_EQ(failed, 1u);
}

// An empty batch is a synchronous no-op completion: the callback fires with an
// empty vector and the client never connects (push_requests "requests.empty()").
TEST(Http2ClientConfigTest, EmptyBatchCompletesImmediatelyWithEmptyVector) {
    bool                            done = false;
    std::vector<qb::http::Response> responses{qb::http::Response{}}; // pre-seed non-empty; before the client, as `done`
    auto                            client = qb::http2::make_client("https://localhost:443");

    const bool queued = client->push_requests({}, [&](std::vector<qb::http::Response> res) {
        responses = std::move(res);
        done      = true;
    });

    EXPECT_TRUE(queued);
    ASSERT_TRUE(done);
    EXPECT_TRUE(responses.empty());
    EXPECT_FALSE(client->is_connecting());
}

// Empty callbacks are rejected up front (return false) with no counter side
// effects, for both the single- and batch-request entry points.
TEST(Http2ClientConfigTest, EmptyCallbacksAreRejectedWithoutSideEffects) {
    auto client = qb::http2::make_client("https://localhost:443");

    qb::http::Request req{qb::io::uri("https://localhost:443/ping")};
    EXPECT_FALSE(client->push_request(std::move(req), qb::http2::ResponseCallback{}));

    std::vector<qb::http::Request> reqs;
    reqs.emplace_back(qb::io::uri("https://localhost:443/ping"));
    EXPECT_FALSE(client->push_requests(std::move(reqs), qb::http2::BatchResponseCallback{}));

    auto [total, successful, failed] = client->get_stats();
    EXPECT_EQ(total, 0u);
    EXPECT_EQ(successful, 0u);
    EXPECT_EQ(failed, 0u);
}

// ---------------------------------------------------------------------------
// Per-request validation rejects (callback API, no connection)
// ---------------------------------------------------------------------------

TEST(Http2ClientConfigTest, RejectsPlainHttpAbsoluteRequestWithoutConnecting) {
    bool               done = false;
    qb::http::Response response;
    auto               client = qb::http2::make_client("https://localhost:1");
    client->set_connect_timeout(10ms);

    qb::http::Request request{qb::io::uri("http://localhost:1/plain")};
    ASSERT_TRUE(client->push_request(std::move(request), [&](qb::http::Response res) {
        response = std::move(res);
        done     = true;
    }));

    // The reject is synchronous: the callback fires before push_request returns,
    // and the client never enters a connecting/connected state.
    EXPECT_TRUE(done);
    EXPECT_EQ(response.status(), qb::http::status::BAD_REQUEST);
    EXPECT_EQ(response.body().template as<std::string>(), "HTTP/2 request URI must use https");
    EXPECT_FALSE(client->is_connecting());
    EXPECT_FALSE(client->is_connected());

    auto [total, successful, failed] = client->get_stats();
    EXPECT_EQ(total, 1u);
    EXPECT_EQ(successful, 0u);
    EXPECT_EQ(failed, 1u);
}

TEST(Http2ClientConfigTest, RejectsCrossOriginAbsoluteRequestWithoutConnecting) {
    bool               done = false;
    qb::http::Response response;
    auto               client = qb::http2::make_client("https://localhost:443");

    qb::http::Request request{qb::io::uri("https://example.com:443/other")};
    ASSERT_TRUE(client->push_request(std::move(request), [&](qb::http::Response res) {
        response = std::move(res);
        done     = true;
    }));

    EXPECT_TRUE(done);
    EXPECT_EQ(response.status(), qb::http::status::BAD_REQUEST);
    EXPECT_EQ(response.body().template as<std::string>(), "HTTP/2 persistent client only accepts same-origin requests");
    EXPECT_FALSE(client->is_connecting());
    EXPECT_FALSE(client->is_connected());

    auto [total, successful, failed] = client->get_stats();
    EXPECT_EQ(total, 1u);
    EXPECT_EQ(successful, 0u);
    EXPECT_EQ(failed, 1u);
}

TEST(Http2ClientConfigTest, BatchRejectsInvalidSchemesWithoutConnecting) {
    bool                            done = false;
    std::vector<qb::http::Response> responses;
    auto                            client = qb::http2::make_client("https://localhost:1");
    client->set_connect_timeout(10ms);

    std::vector<qb::http::Request> requests;
    requests.emplace_back(qb::io::uri("http://localhost:1/plain"));
    requests.emplace_back(qb::io::uri("ws://localhost:1/ws"));

    ASSERT_TRUE(client->push_requests(std::move(requests), [&](std::vector<qb::http::Response> res) {
        responses = std::move(res);
        done      = true;
    }));

    ASSERT_TRUE(done);
    ASSERT_EQ(responses.size(), 2u);
    EXPECT_EQ(responses[0].status(), qb::http::status::BAD_REQUEST);
    EXPECT_EQ(responses[0].body().template as<std::string>(), "HTTP/2 request URI must use https");
    EXPECT_EQ(responses[1].status(), qb::http::status::BAD_REQUEST);
    EXPECT_EQ(responses[1].body().template as<std::string>(), "HTTP/2 request URI must use https");
    EXPECT_FALSE(client->is_connecting());
    EXPECT_FALSE(client->is_connected());

    auto [total, successful, failed] = client->get_stats();
    EXPECT_EQ(total, 2u);
    EXPECT_EQ(successful, 0u);
    EXPECT_EQ(failed, 2u);
}

TEST(Http2ClientConfigTest, BatchRejectsCrossOriginRequestsAndPreservesOrder) {
    bool                            done = false;
    std::vector<qb::http::Response> responses;
    auto                            client = qb::http2::make_client("https://localhost:443");

    std::vector<qb::http::Request> requests;
    requests.emplace_back(qb::io::uri("https://example.com/first"));        // cross-origin host
    requests.emplace_back(qb::io::uri("http://localhost/plain"));           // wrong scheme
    requests.emplace_back(qb::io::uri("https://localhost:444/wrong-port")); // cross-origin port

    ASSERT_TRUE(client->push_requests(std::move(requests), [&](std::vector<qb::http::Response> res) {
        responses = std::move(res);
        done      = true;
    }));

    ASSERT_TRUE(done);
    ASSERT_EQ(responses.size(), 3u);
    // Responses must come back positionally aligned with the requests.
    EXPECT_EQ(responses[0].status(), qb::http::status::BAD_REQUEST);
    EXPECT_EQ(responses[0].body().template as<std::string>(), "HTTP/2 persistent client only accepts same-origin requests");
    EXPECT_EQ(responses[1].status(), qb::http::status::BAD_REQUEST);
    EXPECT_EQ(responses[1].body().template as<std::string>(), "HTTP/2 request URI must use https");
    EXPECT_EQ(responses[2].status(), qb::http::status::BAD_REQUEST);
    EXPECT_EQ(responses[2].body().template as<std::string>(), "HTTP/2 persistent client only accepts same-origin requests");
    EXPECT_FALSE(client->is_connecting());
    EXPECT_FALSE(client->is_connected());

    auto [total, successful, failed] = client->get_stats();
    EXPECT_EQ(total, 3u);
    EXPECT_EQ(successful, 0u);
    EXPECT_EQ(failed, 3u);
}

// ---------------------------------------------------------------------------
// Coroutine validation path (no connection): rejection surfaces through co_await
// ---------------------------------------------------------------------------

TEST(Http2ClientConfigTest, CoroPushRequestRejectsCrossOriginWithoutConnecting) {
    auto response = qb::http::run_sync([]() -> qb::io::async::task<qb::http::Response> {
        auto              client = qb::http2::make_client("https://localhost:443");
        qb::http::Request request{qb::io::uri("https://example.com:443/coro")};
        co_return co_await client->push_request(std::move(request));
    }());

    EXPECT_EQ(response.status(), qb::http::status::BAD_REQUEST);
    EXPECT_EQ(response.body().template as<std::string>(), "HTTP/2 persistent client only accepts same-origin requests");
}

// ---------------------------------------------------------------------------
// Reentrancy: a failure callback may queue another batch that a later failure
// pass must still observe and complete.
// ---------------------------------------------------------------------------

TEST(Http2ClientReentrancyTest, BatchCallbackMayQueueAnotherBatchAcrossFailurePasses) {
    bool             first_batch_callback_called  = false;
    bool             second_batch_callback_called = false;
    std::size_t      second_batch_response_count  = 0;
    qb::http::Status first_batch_status{0}; // 0: no callback yet
    qb::http::Status second_batch_status{0};
    auto             make_get_request = [](const std::string &path) { // before the client too: a callback it answers calls it
        qb::http::Request req;
        req.method() = qb::http::Method::GET;
        req.uri()    = qb::io::uri(path);
        return req;
    };
    auto client = qb::http2::make_client("https://localhost:1"); // what the callbacks write is declared above
    client->set_auto_reconnect(false);

    ASSERT_TRUE(client->push_requests({make_get_request("/first")}, [&](std::vector<qb::http::Response> responses) {
        first_batch_callback_called = true;
        EXPECT_EQ(responses.size(), 1u);
        first_batch_status = responses.empty() ? qb::http::Status{0} : responses[0].status();
        // Re-enter from inside the failure callback: queue a fresh batch.
        ASSERT_TRUE(client->push_requests({make_get_request("/second")}, [&](std::vector<qb::http::Response> second_responses) {
            second_batch_callback_called = true;
            second_batch_response_count  = second_responses.size();
            second_batch_status          = second_responses.empty() ? qb::http::Status{0} : second_responses[0].status();
        }));
    }));

    // First failure pass completes the first batch but must NOT recursively
    // drain the batch that callback just queued.
    client->on(qb::io::async::event::disconnected{1});
    EXPECT_TRUE(first_batch_callback_called);
    EXPECT_FALSE(second_batch_callback_called);
    EXPECT_EQ(first_batch_status, qb::http::status::SERVICE_UNAVAILABLE) << "an unanswered member is a 503, not a 200";

    // A subsequent failure pass observes and completes the queued batch.
    client->on(qb::io::async::event::disconnected{1});
    EXPECT_TRUE(second_batch_callback_called);
    EXPECT_EQ(second_batch_response_count, 1u);
    EXPECT_EQ(second_batch_status, qb::http::status::SERVICE_UNAVAILABLE);
}

// ---------------------------------------------------------------------------
// A failure pass answers every batch member still unanswered with 503 and keeps
// the members already answered -- here the 400 an invalid member got at
// admission -- through exactly one batch callback. The unanswered slots used to
// reach the callback as default-constructed Responses, 200 with an empty body:
// the members' own failures looked their batch up in the registry the pass had
// just emptied (Huly QB-495).
// ---------------------------------------------------------------------------

TEST(Http2ClientReentrancyTest, FailurePassAnswersUnansweredBatchMembersWith503) {
    int                             calls = 0;
    std::vector<qb::http::Response> responses;
    auto                            client = qb::http2::make_client("https://localhost:1");
    client->set_auto_reconnect(false);

    std::vector<qb::http::Request> requests;
    requests.emplace_back(qb::io::uri("https://localhost:1/first"));
    requests.emplace_back(qb::io::uri("http://localhost:1/plain")); // refused at admission: 400
    requests.emplace_back(qb::io::uri("https://localhost:1/third"));

    ASSERT_TRUE(client->push_requests(std::move(requests), [&](std::vector<qb::http::Response> res) {
        responses = std::move(res);
        ++calls;
    }));
    EXPECT_EQ(calls, 0);

    client->on(qb::io::async::event::disconnected{1});
    ASSERT_EQ(calls, 1);
    ASSERT_EQ(responses.size(), 3u);
    EXPECT_EQ(responses[0].status(), qb::http::status::SERVICE_UNAVAILABLE);
    EXPECT_FALSE(responses[0].body().template as<std::string>().empty()) << "the failure reason";
    EXPECT_EQ(responses[1].status(), qb::http::status::BAD_REQUEST);
    EXPECT_EQ(responses[1].body().template as<std::string>(), "HTTP/2 request URI must use https");
    EXPECT_EQ(responses[2].status(), qb::http::status::SERVICE_UNAVAILABLE);

    client->on(qb::io::async::event::disconnected{1}); // nothing left for a later pass
    EXPECT_EQ(calls, 1);
}

// ---------------------------------------------------------------------------
// Awaiter lifetime: the client may die before the coroutine is resumed.
// ---------------------------------------------------------------------------

TEST(Http2ClientLifetimeTest, ConnectAwaiterReturnsErrorWhenClientExpiresBeforeAwait) {
    auto connect_result = qb::io::async::run_sync([]() -> qb::io::async::task<qb::http2::ConnectResult> {
        auto client  = qb::http2::make_client("https://localhost:1");
        auto awaiter = client->connect();
        client.reset(); // destroy the client before the awaiter is co_awaited
        co_return co_await awaiter;
    }());

    EXPECT_FALSE(connect_result.ok);
    EXPECT_FALSE(connect_result.error_message.empty());
}

TEST(Http2ClientLifetimeTest, PushRequestAwaiterCompletesWhenClientExpiresBeforeAwait) {
    // A request awaiter held past the client's own lifetime must still resolve
    // (to a failure Response) rather than dangle or hang the run loop.
    auto response = qb::io::async::run_sync([]() -> qb::io::async::task<qb::http::Response> {
        auto client = qb::http2::make_client("https://localhost:1");
        client->set_connect_timeout(10ms);
        qb::http::Request request{qb::io::uri("https://localhost:1/never")};
        auto              awaiter = client->push_request(std::move(request));
        client.reset(); // destroy mid-flight, before resuming the awaiter
        co_return co_await awaiter;
    }());

    // The exact status depends on teardown timing, but the coroutine MUST resume
    // with a concrete error response (never a 2xx, never a hang).
    EXPECT_GE(static_cast<int>(response.status().code()), 400);
    EXPECT_FALSE(response.body().template as<std::string>().empty());
}

TEST(Http2ClientLifetimeTest, AbandonedRequestAwaiterDestroyedWithoutAwaitDoesNotCrash) {
    // Control case: a lazy awaiter that is never awaited never registers an
    // operation with the client.
    {
        auto client = qb::http2::make_client("https://localhost:1");
        client->set_connect_timeout(10ms);
        qb::http::Request request{qb::io::uri("https://localhost:1/abandon")};
        auto              awaiter = client->push_request(std::move(request));
        (void) awaiter; // never co_awaited; destroyed at end of scope with client
    }
    // Pumping the loop afterwards must not resurrect any dead continuation.
    qb::io::async::init();
    for (int i = 0; i < 8; ++i) {
        qb::io::async::run(EVRUN_NOWAIT);
    }
    SUCCEED();
}

TEST(Http2ClientLifetimeTest, DestroyedSuspendedRequestFrameIgnoresLateCompletionAndCleansRequest) {
    qb::io::async::init();
    auto client = qb::http2::make_client("https://localhost:1");
    client->set_auto_reconnect(false);
    client->set_connect_timeout(5s);

    bool entered = false;
    bool resumed = false;
    {
        auto waiter = http2_client_validation_test::await_one_request(client, entered, resumed);
        ASSERT_TRUE(waiter.handle());
        waiter.handle().resume();

        ASSERT_TRUE(entered);
        ASSERT_FALSE(resumed);
        ASSERT_FALSE(waiter.done());
        const auto [total, successful, failed] = client->get_stats();
        EXPECT_EQ(total, 1u);
        EXPECT_EQ(successful, 0u);
        EXPECT_EQ(failed, 0u);

        // Destroy the actually suspended coroutine frame. The awaiter's alive
        // sentinel must make the client callback below a no-op.
        waiter = {};
    }

    client->disconnect();
    for (int i = 0; i < 8; ++i) {
        qb::io::async::run(EVRUN_NOWAIT);
    }

    EXPECT_FALSE(resumed);
    EXPECT_EQ(client->get_active_request_count(), 0u);
    const auto [total, successful, failed] = client->get_stats();
    EXPECT_EQ(total, 1u);
    EXPECT_EQ(successful, 0u);
    EXPECT_EQ(failed, 1u);
    client.reset();
    qb::io::async::listener::current.clear();
}

// ---------------------------------------------------------------------------
// What a recurring step reads (Huly QB-1284): the registry of requests in flight is a hash table, whose walk reads
// every slot it ever grew to. The cases hold requests with no connection, through the suite's door, and run the steps
// as the loop runs them; what a step read is the client's own count.
// ---------------------------------------------------------------------------

// Arming the timeout -- after each answer, each failure, each push -- reads the oldest request in flight and the
// queue's first, whatever the registry grew to and however many wait: it walked the registry and the queue.
TEST(Http2ClientStepReads, ArmingTheTimeoutReadsTwoRequestsWhateverTheRegistryGrewTo) {
    using namespace http2_client_validation_test;
    qb::io::async::init();
    Heard heard;
    auto  client = qb::http2::make_client("https://localhost:1");
    grow_then_answer_all_but_one(*client, heard, 10000, 30s);
    ASSERT_EQ(client->get_active_request_count(), 1u);
    ASSERT_EQ(heard.answers.size(), 9999u);
    ASSERT_GE(peer::registry_slots(*client), 10000u) << "the case proves nothing: the registry did not grow";
    EXPECT_EQ(peer::indexed(*client), 1u) << "the streams' index kept an answered request";

    auto before = peer::arming_reads(*client);
    peer::arm(*client);
    EXPECT_EQ(peer::arming_reads(*client) - before, 1u) << "one in flight, none queued: one request is read";

    // An answer: the request sent under 10001 is held, then heard.
    peer::hold(*client, 10001, 20001, std::chrono::steady_clock::now(), heard.by(10001));
    before = peer::arming_reads(*client);
    peer::answer(*client, 10001);
    EXPECT_EQ(heard.answers.size(), 10000u);
    EXPECT_LE(peer::arming_reads(*client) - before, 1u) << "an answer armed the timeout by reading more than the oldest in flight";

    // With 500 requests queued behind: the queue's first is read, not the queue.
    for (int i = 0; i < 500; ++i)
        peer::queue(*client, std::chrono::steady_clock::now(), heard.by(0));
    before = peer::arming_reads(*client);
    peer::arm(*client);
    EXPECT_EQ(peer::arming_reads(*client) - before, 2u) << "the oldest in flight and the queue's first";
    client.reset();
    qb::io::async::listener::current.clear();
}

// The timer is armed for the earliest deadline: the oldest request in flight's, whichever request is answered -- the
// oldest, or another --, then with none in flight the queue's first; and for nothing once no request is left. The ages
// are minutes apart: what the case itself takes makes no other request due.
TEST(Http2ClientStepReads, TheTimeoutIsArmedForTheOldestRequestInFlightThenForTheQueuesFirst) {
    using namespace http2_client_validation_test;
    qb::io::async::init();
    Heard heard;
    auto  client = qb::http2::make_client("https://localhost:1");
    client->set_request_timeout(60min);
    const auto now = std::chrono::steady_clock::now();
    // In the order they were sent, which is the order they were pushed: 50, 40 and 10 minutes ago; two more wait.
    const std::array<instant, 3> sent{now - 50min, now - 40min, now - 10min};
    const std::array<instant, 2> waiting{now - 5min, now - 1min};
    // Their keys are not in that order: the order is the sending's, not the keys'.
    peer::hold(*client, 30, 1, sent[0], heard.by(30));
    peer::hold(*client, 10, 3, sent[1], heard.by(10));
    peer::hold(*client, 20, 5, sent[2], heard.by(20));
    for (const auto pushed : waiting)
        peer::queue(*client, pushed, heard.by(0));

    const auto armed_after = [&](auto &&step, instant const expected) {
        const auto before = std::chrono::steady_clock::now();
        step();
        const auto after = std::chrono::steady_clock::now();
        return armed_for_the_request_pushed_at(*client, expected, 60min, before, after);
    };
    EXPECT_TRUE(armed_after([&] { peer::arm(*client); }, sent[0])) << "three in flight: the oldest's deadline";
    EXPECT_TRUE(armed_after([&] { peer::answer(*client, 20); }, sent[0])) << "the newest answered: still the oldest's";
    EXPECT_TRUE(armed_after([&] { peer::answer(*client, 30); }, sent[1])) << "the oldest answered: the next sent";
    EXPECT_TRUE(armed_after([&] { peer::answer(*client, 10); }, waiting[0])) << "none in flight: the queue's first";
    EXPECT_EQ(heard.answers.size(), 3u);
    EXPECT_EQ(peer::indexed(*client), 0u);

    // A request held after one pushed later -- a callback under a send that sent another first -- is still the first
    // due: the timer is armed for it, and it alone is answered when it alone is due.
    peer::hold(*client, 41, 7, now - 12min, heard.by(41));
    peer::hold(*client, 42, 9, now - 3min, heard.by(42));
    EXPECT_TRUE(armed_after(
        [&] {
            peer::hold(*client, 43, 11, now - 55min, heard.by(43));
            peer::arm(*client);
        },
        now - 55min))
        << "held last, pushed first: its deadline";
    peer::hold(*client, 44, 13, now - 61min, heard.by(44)); // due
    peer::fire(*client);
    ASSERT_EQ(heard.answers.size(), 4u) << "the request pushed 61 min ago under a timeout of 60 min was not answered, or not alone";
    EXPECT_EQ(heard.answers.back(), (std::pair<std::uint32_t, int>{44u, 408}));
    EXPECT_TRUE(armed_after([&] { peer::arm(*client); }, now - 55min));
    EXPECT_TRUE(armed_after([&] { peer::answer(*client, 43); }, now - 12min));
    EXPECT_TRUE(armed_after([&] { peer::answer(*client, 42); }, now - 12min));
    EXPECT_TRUE(armed_after([&] { peer::answer(*client, 41); }, waiting[0])) << "none in flight: the queue's first";
    ASSERT_EQ(heard.answers.size(), 7u);
    EXPECT_EQ(peer::indexed(*client), 0u);

    // The queue's requests time out in their turn; with none left the timer is not armed.
    peer::age_queue(*client, 58min); // now 63 and 59 minutes old under a limit of 60
    peer::fire(*client);
    ASSERT_EQ(heard.answers.size(), 8u) << "the first queued request was due after 60 minutes";
    EXPECT_EQ(heard.answers.back(), (std::pair<std::uint32_t, int>{0u, 408}));
    EXPECT_EQ(peer::queued(*client), 1u);
    peer::age_queue(*client, 2min);
    peer::fire(*client);
    ASSERT_EQ(heard.answers.size(), 9u);
    EXPECT_EQ(peer::queued(*client), 0u);
    EXPECT_EQ(peer::armed_for(*client), qb::duration::zero()) << "no request is left: the timer is armed for one";
    client.reset();
    qb::io::async::listener::current.clear();
}

// A firing reads the requests that are due and the first that is not: with one request in flight due, that one and
// the one sent after it, and the queue's first -- whatever the registry grew to. It walked the registry and took every
// queued request out and back.
TEST(Http2ClientStepReads, AFiringReadsTheRequestThatIsDueAndTheFirstThatIsNot) {
    using namespace http2_client_validation_test;
    qb::io::async::init();
    Heard heard;
    auto  client = qb::http2::make_client("https://localhost:1");
    client->set_request_timeout(60s);
    grow_then_answer_all_but_one(*client, heard, 10000, 70s); // the one left, sent under 10000, is due
    const auto now = std::chrono::steady_clock::now();
    peer::hold(*client, 10001, 20001, now - 30s, heard.by(10001));
    peer::hold(*client, 10002, 20003, now - 10s, heard.by(10002));
    for (int i = 0; i < 500; ++i)
        peer::queue(*client, now - 5s, heard.by(0));
    ASSERT_GE(peer::registry_slots(*client), 10000u) << "the case proves nothing: the registry did not grow";
    heard.answers.clear();

    auto before = peer::firing_reads(*client);
    peer::fire(*client);
    EXPECT_EQ(peer::firing_reads(*client) - before, 3u) << "the oldest in flight, the one sent after it, the queue's first";
    ASSERT_EQ(heard.answers.size(), 1u) << "one request was due";
    EXPECT_EQ(heard.answers.front(), (std::pair<std::uint32_t, int>{10000u, 408}));
    EXPECT_EQ(client->get_active_request_count(), 2u);
    EXPECT_EQ(peer::queued(*client), 500u);
    EXPECT_EQ(peer::indexed(*client), 2u);

    before = peer::firing_reads(*client);
    peer::fire(*client); // none is due
    EXPECT_EQ(peer::firing_reads(*client) - before, 2u) << "the oldest in flight and the queue's first";
    EXPECT_EQ(heard.answers.size(), 1u) << "a request that was not due was answered";
    client.reset();
    qb::io::async::listener::current.clear();
}

// Several requests in flight due at one firing are all answered at it, oldest first -- the order of their pushes,
// whatever the order they were held in and the numbers they were sent under; two pushed at one instant, a batch's, in
// the order they were held in --, then the queue's due ones in the queue's order; what is not due stays. The firing
// reads the due ones and the first that is not, whatever the registry grew to: it walked the registry, and answered
// in the order of that walk.
TEST(Http2ClientStepReads, SeveralRequestsDueAtOneFiringAreAnsweredOldestFirst) {
    using namespace http2_client_validation_test;
    qb::io::async::init();
    Heard heard;
    auto  client = qb::http2::make_client("https://localhost:1");
    client->set_request_timeout(60s);
    grow_then_answer_all_but_one(*client, heard, 10000, 20s); // the one left, sent under 10000, is not due
    ASSERT_GE(peer::registry_slots(*client), 10000u) << "the case proves nothing: the registry did not grow";
    heard.answers.clear();
    const auto now = std::chrono::steady_clock::now();
    // The number the i-th is sent under: neither in a row nor in an order.
    const auto key_of = [](std::uint32_t const i) {
        return 20000u + (i * 7919u) % 4001u;
    };
    // Due, the i-th pushed 120 - i seconds ago, held in another order: 0, 11, 22, 33, 7, 18, ...
    for (std::uint32_t held = 0; held < 37; ++held) {
        const std::uint32_t i = (held * 11u) % 37u;
        peer::hold(*client, key_of(i), 2 * i + 1, now - 120s + std::chrono::seconds(i), heard.by(key_of(i)));
    }
    // Due, pushed at one instant after those: a batch's two requests, sent under 15 then under 12.
    peer::hold(*client, 15, 201, now - 70s, heard.by(15));
    peer::hold(*client, 12, 203, now - 70s, heard.by(12));
    peer::queue(*client, now - 62s, heard.by(0)); // due
    peer::queue(*client, now - 61s, heard.by(0)); // due
    peer::queue(*client, now - 5s, heard.by(0));  // not due
    std::vector<std::uint32_t> expected;
    for (std::uint32_t i = 0; i < 37; ++i)
        expected.push_back(key_of(i));
    expected.push_back(15);
    expected.push_back(12);
    auto walked = peer::keys_in_walk_order(*client);
    walked.erase(std::remove(walked.begin(), walked.end(), 10000u), walked.end());
    ASSERT_EQ(walked.size(), expected.size());
    ASSERT_NE(walked, expected) << "the case proves nothing: a walk of the registry reads them oldest first";

    const auto before = peer::firing_reads(*client);
    peer::fire(*client);
    EXPECT_EQ(peer::firing_reads(*client) - before, 39u + 1u + 2u + 1u)
        << "the 39 in flight that are due and the first that is not, the queue's two that are due and its first that is not";
    ASSERT_EQ(heard.answers.size(), 41u);
    for (std::size_t i = 0; i < expected.size(); ++i)
        EXPECT_EQ(heard.answers[i], (std::pair<std::uint32_t, int>{expected[i], 408})) << "answer " << i;
    EXPECT_EQ(heard.answers[39], (std::pair<std::uint32_t, int>{0u, 408}));
    EXPECT_EQ(heard.answers[40], (std::pair<std::uint32_t, int>{0u, 408}));
    EXPECT_EQ(client->get_active_request_count(), 1u) << "the request that was not due";
    EXPECT_EQ(peer::queued(*client), 1u);
    EXPECT_EQ(peer::indexed(*client), 1u);
    client.reset();
    qb::io::async::listener::current.clear();
}

// A request that fails on its stream -- the server's reset -- is found by that stream, one entry read whatever the
// registry grew to: the registry's key is the number the request was sent under, and the registry was walked. Two
// requests whose keys are each other's streams are not taken for one another.
TEST(Http2ClientStepReads, ARequestFailingOnItsStreamIsFoundByThatStream) {
    using namespace http2_client_validation_test;
    qb::io::async::init();
    Heard heard;
    auto  client = qb::http2::make_client("https://localhost:1");
    grow_then_answer_all_but_one(*client, heard, 10000, 1s); // the one left: sent under 10000, on stream 19999
    const auto now = std::chrono::steady_clock::now();
    peer::hold(*client, 20007, 20009, now, heard.by(20007));
    peer::hold(*client, 20009, 20007, now, heard.by(20009));
    ASSERT_GE(peer::registry_slots(*client), 10000u) << "the case proves nothing: the registry did not grow";
    heard.answers.clear();

    auto before = peer::failing_reads(*client);
    peer::reset_by_the_server(*client, 19999);
    EXPECT_EQ(peer::failing_reads(*client) - before, 1u);
    ASSERT_EQ(heard.answers.size(), 1u);
    EXPECT_EQ(heard.answers.back(), (std::pair<std::uint32_t, int>{10000u, 502}));

    before = peer::failing_reads(*client);
    peer::reset_by_the_server(*client, 20007); // the stream of the request sent under 20009
    EXPECT_EQ(peer::failing_reads(*client) - before, 1u);
    ASSERT_EQ(heard.answers.size(), 2u);
    EXPECT_EQ(heard.answers.back(), (std::pair<std::uint32_t, int>{20009u, 502})) << "taken for the request whose KEY is that stream's number";

    before = peer::failing_reads(*client);
    peer::reset_by_the_server(*client, 20007); // answered already: nothing is on that stream
    peer::reset_by_the_server(*client, 4242);  // never a stream of this client
    EXPECT_EQ(peer::failing_reads(*client) - before, 2u);
    EXPECT_EQ(heard.answers.size(), 2u);
    EXPECT_EQ(client->get_active_request_count(), 1u);
    EXPECT_EQ(peer::indexed(*client), 1u) << "the streams' index kept a request that failed";
    client.reset();
    qb::io::async::listener::current.clear();
}

// Two requests held on streams of one number -- one connection's and the next one's, each numbering its streams from 1 --
// are found as a request on a stream always was: the one sent under that number if it is on that stream, else the
// first a walk of the registry reads; and the one left after it is found in its turn.
TEST(Http2ClientStepReads, TwoRequestsOnStreamsOfOneNumberAreFoundAsTheyAlwaysWere) {
    using namespace http2_client_validation_test;
    qb::io::async::init();
    Heard      heard;
    auto       client = qb::http2::make_client("https://localhost:1");
    const auto now    = std::chrono::steady_clock::now();
    // The request sent under 9 is on stream 9, and so is the one sent under 5: the first is found, then the other.
    peer::hold(*client, 9, 9, now, heard.by(9));
    peer::hold(*client, 5, 9, now, heard.by(5));
    peer::reset_by_the_server(*client, 9);
    ASSERT_EQ(heard.answers.size(), 1u);
    EXPECT_EQ(heard.answers.back().first, 9u);
    peer::reset_by_the_server(*client, 9);
    ASSERT_EQ(heard.answers.size(), 2u);
    EXPECT_EQ(heard.answers.back().first, 5u);
    peer::reset_by_the_server(*client, 9);
    EXPECT_EQ(heard.answers.size(), 2u);
    EXPECT_EQ(peer::indexed(*client), 0u);

    // Neither of two requests on stream 13 was sent under 13: the first a walk reads, then the other -- whichever was
    // held last.
    for (const bool reversed : {false, true}) {
        heard.answers.clear();
        peer::hold(*client, reversed ? 71 : 70, 13, now, heard.by(reversed ? 71 : 70));
        peer::hold(*client, reversed ? 70 : 71, 13, now, heard.by(reversed ? 70 : 71));
        const auto walked = peer::keys_in_walk_order(*client);
        ASSERT_EQ(walked.size(), 2u);
        peer::reset_by_the_server(*client, 13);
        ASSERT_EQ(heard.answers.size(), 1u);
        EXPECT_EQ(heard.answers.back().first, walked.front()) << (reversed ? "held 71 then 70" : "held 70 then 71");
        peer::reset_by_the_server(*client, 13);
        ASSERT_EQ(heard.answers.size(), 2u);
        EXPECT_EQ(heard.answers.back().first, walked.back());
        EXPECT_EQ(client->get_active_request_count(), 0u);
        EXPECT_EQ(peer::indexed(*client), 0u);
    }
    client.reset();
    qb::io::async::listener::current.clear();
}

// A push taken back -- the request, or the batch, an exception leaves its push with -- reads what that push queued, last
// in line, and what was pushed after it: nothing that waited before it, and of the requests in flight those pushed no
// earlier, whatever the queue holds and the registry grew to (Huly QB-1284). The steps run through the suite's door
// with no connection: a request in flight that is taken back then stays in the registry, with a callback that hears
// nothing.
TEST(Http2ClientStepReads, APushTakenBackReadsWhatItQueuedAndNothingPushedBeforeIt) {
    using namespace http2_client_validation_test;
    qb::io::async::init();
    Heard heard;
    bool  batch_heard = false; // before the client
    int   owed_heard = 0, taken_back_heard = 0;
    auto  client = qb::http2::make_client("https://localhost:1");
    client->set_auto_reconnect(false);
    grow_then_answer_all_but_one(*client, heard, 10000, 30s); // one in flight, pushed thirty seconds ago
    ASSERT_GE(peer::registry_slots(*client), 10000u) << "the case proves nothing: the registry did not grow";
    const auto start = std::chrono::steady_clock::now();
    peer::hold(*client, 10001, 20001, start - 20s, heard.by(10001)); // and one pushed twenty seconds ago: two before every push below
    const auto at = [start](int const i) {
        return start + std::chrono::microseconds(i);
    };
    std::vector<std::uint64_t> numbers;
    for (int i = 0; i < 500; ++i) {
        numbers.push_back(peer::next_number(*client));
        peer::queue(*client, at(i), heard.by(0));
    }
    ASSERT_EQ(peer::waiting_numbers(*client), numbers);
    std::uint64_t waiting = 0, in_flight = 0;
    const auto    read_from_here = [&] {
        waiting   = peer::taking_back_waiting_reads(*client);
        in_flight = peer::taking_back_in_flight_reads(*client);
    };
    const auto waiting_read = [&] {
        return peer::taking_back_waiting_reads(*client) - waiting;
    };
    const auto in_flight_read = [&] {
        return peer::taking_back_in_flight_reads(*client) - in_flight;
    };

    // The last in line: it is read, and of those in flight the one pushed before it, which ends the reading.
    read_from_here();
    peer::taken_back(*client, numbers[499], 0, at(499));
    EXPECT_EQ(waiting_read(), 1u) << "the taking back of the last in line read the queue";
    EXPECT_EQ(in_flight_read(), 0u) << "a request found waiting was looked for in flight";
    numbers.pop_back();
    EXPECT_EQ(peer::waiting_numbers(*client), numbers);

    // Taken back again, it waits no more: the last in line, pushed before it, ends the reading.
    read_from_here();
    peer::taken_back(*client, numbers.back() + 1, 0, at(499));
    EXPECT_EQ(waiting_read(), 1u);
    EXPECT_EQ(peer::waiting_numbers(*client), numbers);

    // With three requests pushed after it -- by its own callbacks --: those three and the request.
    read_from_here();
    peer::taken_back(*client, numbers[495], 0, at(495));
    EXPECT_EQ(waiting_read(), 4u) << "the request and the three pushed after it";
    numbers.erase(numbers.begin() + 495);
    EXPECT_EQ(peer::waiting_numbers(*client), numbers);

    // A batch of four, and one request pushed after it: the request, the four members, and the one before them.
    const auto batch = peer::queue_batch(*client, at(1000), 4, [&batch_heard](std::vector<qb::http::Response>) { batch_heard = true; });
    numbers.push_back(peer::next_number(*client));
    peer::queue(*client, at(1001), heard.by(0));
    ASSERT_EQ(peer::queued(*client), numbers.size() + 4);
    read_from_here();
    peer::taken_back(*client, 0, batch);
    EXPECT_EQ(waiting_read(), 6u) << "the request pushed after the batch, its four members, the request before them";
    EXPECT_EQ(in_flight_read(), 1u);
    EXPECT_EQ(peer::waiting_numbers(*client), numbers);

    // A batch pushed by the client's own call, with no connection: its members are numbered, and found by their numbers.
    {
        std::vector<qb::http::Request> requests;
        for (int i = 0; i < 3; ++i)
            requests.emplace_back(qb::io::uri("https://localhost:1/member"));
        ASSERT_TRUE(client->push_requests(std::move(requests), [&batch_heard](std::vector<qb::http::Response>) { batch_heard = true; }));
        ASSERT_EQ(peer::queued(*client), numbers.size() + 3) << "the case proves nothing: the members do not wait";
        read_from_here();
        peer::taken_back(*client, 0, peer::last_batch(*client));
        EXPECT_EQ(waiting_read(), 4u) << "the three members and the request before them";
        EXPECT_EQ(peer::waiting_numbers(*client), numbers) << "a member of a batch taken back still waits";
    }

    // No push named: nothing is read.
    read_from_here();
    peer::taken_back(*client, 0, 0);
    EXPECT_EQ(waiting_read(), 0u);
    EXPECT_EQ(in_flight_read(), 0u);

    // In flight: three requests pushed one after the other. The last pushed is found at once; a request that is not
    // in flight is looked for among those pushed no earlier than it; the first of the three is found behind the two
    // pushed after it. The registry is not walked.
    const auto first  = peer::hold_numbered(*client, 20001, 40001, at(2000), heard.by(20001));
    const auto second = peer::hold_numbered(*client, 20002, 40003, at(2001), heard.by(20002));
    const auto third  = peer::hold_numbered(*client, 20003, 40005, at(2002), heard.by(20003));
    read_from_here();
    peer::taken_back(*client, third, 0, at(2002));
    EXPECT_EQ(in_flight_read(), 1u) << "the taking back of the request pushed last read others in flight";
    EXPECT_EQ(waiting_read(), 1u) << "the last in line, pushed before it";
    read_from_here();
    peer::taken_back(*client, peer::next_number(*client) + 7, 0, at(2001)); // a number no request has
    EXPECT_EQ(in_flight_read(), 3u) << "the two pushed no earlier, and the one before them that ends the reading";
    read_from_here();
    peer::taken_back(*client, first, 0, at(2000));
    EXPECT_EQ(in_flight_read(), 3u) << "the two pushed after it, and the request";
    EXPECT_EQ(peer::waiting_numbers(*client), numbers);

    // The answers owed: a push taken back reads none when its request is found, waiting or in flight -- it was not
    // answered --, and reads them for a request found nowhere, whose answer is then never heard.
    {
        const auto answered = peer::next_number(*client) + 100; // the number of no request that waits or is in flight
        for (int i = 0; i < 50; ++i)
            peer::owe(*client, [&owed_heard] { ++owed_heard; }, 0);
        peer::owe(*client, [&taken_back_heard] { ++taken_back_heard; }, answered);
        const auto told = peer::last_batch(*client) + 7; // a batch that is registered no more: it was told
        peer::owe(*client, [&taken_back_heard] { ++taken_back_heard; }, 0, told);
        auto before = peer::taking_back_owed_reads(*client);
        peer::taken_back(*client, numbers.back(), 0, at(1001)); // the last in line
        numbers.pop_back();
        EXPECT_EQ(peer::waiting_numbers(*client), numbers);
        peer::taken_back(*client, second, 0, at(2001)); // in flight
        EXPECT_EQ(peer::taking_back_owed_reads(*client) - before, 0u) << "the taking back of a request that was found read the answers owed";
        before = peer::taking_back_owed_reads(*client);
        peer::taken_back(*client, answered, 0, at(5000));
        EXPECT_EQ(peer::taking_back_owed_reads(*client) - before, 52u);
        before = peer::taking_back_owed_reads(*client);
        peer::taken_back(*client, 0, told);
        EXPECT_EQ(peer::taking_back_owed_reads(*client) - before, 52u);
        peer::turn(*client);
        EXPECT_EQ(owed_heard, 50);
        EXPECT_EQ(taken_back_heard, 0) << "the answer owed to a request or to a batch taken back was heard";
    }

    // Their answers: a request taken back hears nothing.
    const auto answers_before = heard.answers.size();
    peer::answer(*client, 20001);
    peer::answer(*client, 20002);
    peer::answer(*client, 20003);
    EXPECT_EQ(heard.answers.size(), answers_before) << "a request taken back was answered";
    EXPECT_FALSE(batch_heard) << "a batch taken back was heard";
    client.reset();
    qb::io::async::listener::current.clear();
}

// The client's registry is its own, where it made it: it and its requests are linked to one another by address, in
// the order they come due -- never copied nor moved (Huly QB-1284); it is made by its default constructor.
TEST(Http2ClientRequestHolders, AreNeitherCopiedNorMoved) {
    using in_flight = qb::http2::ClientTestPeer::in_flight_requests_type;
    EXPECT_TRUE(std::is_default_constructible_v<in_flight>) << "the registry";
    EXPECT_FALSE(std::is_copy_constructible_v<in_flight>) << "the registry is copied";
    EXPECT_FALSE(std::is_copy_assignable_v<in_flight>) << "the registry is copied";
    EXPECT_FALSE(std::is_move_constructible_v<in_flight>) << "the registry is moved";
    EXPECT_FALSE(std::is_move_assignable_v<in_flight>) << "the registry is moved";
}

} // namespace
