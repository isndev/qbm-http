/**
 * @file qbm/http/tests/unit/middleware/middleware-rate-limit.cpp
 * @brief Fast, deterministic unit tests for qb::http::RateLimitMiddleware.
 *
 * This is the FAST core of the rate-limit suite. It exercises everything that
 * does NOT require crossing a real wall-clock window boundary: fixed-window
 * counting, `X-RateLimit-*` header emission, the default vs. custom client-id
 * extractor (incl. the throwing-extractor fallback and the type-erased
 * SessionType-mismatch guard), factory/preset configuration, the
 * `reset_client` / `reset_all_clients` admin API, the stale-entry eviction
 * API driven on-demand, and a concurrency / lost-update data-race probe.
 *
 * The window-EXPIRY (clock recovery) scenarios live in the sibling
 * `middleware-rate-limit-window.cpp` (labelled `slow`) because
 * `RateLimitMiddleware` reads `std::chrono::steady_clock::now()` directly and
 * exposes no injectable clock, so those cases must sleep across a real window.
 * See that file's header and this suite's manifest for the framework
 * follow-up (an injectable `now()` source would let the whole family run
 * deterministically without any `sleep_for`).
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
#include <cstdio>
#include <ctime>
#include <memory>
#include <random>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_set>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include <qb/system/parse.h>

#include "../../shared/middleware_test_fixture.h"
#include <qbm/http/middleware/rate_limit.h>

using qb::http::test::MiddlewareTestFixture;
using qb::http::test::MockMiddlewareSession;

namespace {

/// @brief Convenience: read a response header as a std::string for exact compares.
[[nodiscard]] std::string
header_value(const qb::http::Response &resp, const std::string &name) {
    return std::string(resp.header(name));
}

/// @brief A session whose connection has an address, as each of the module's: the client is that address.
struct MockSessionWithIp : qb::http::test::MockMiddlewareSession {
    std::string _ip;
    [[nodiscard]] std::string
    ip() const {
        return _ip;
    }
};

} // namespace

/// @brief The shared fixture, with a request sent from an address: the client the limiter counts.
class RateLimitFastTest : public MiddlewareTestFixture<MockSessionWithIp> {
protected:
    /// @brief A GET request for @p path from the client at @p client_ip.
    qb::http::Request
    request_for(const std::string &path = "/mw_test", const std::string &client_ip = "") {
        _session->_ip = client_ip;
        return create_request(qb::http::method::GET, path);
    }
};

// ---------------------------------------------------------------------------
// Secure default: key on the socket peer IP, not spoofable forwarding headers.
// ---------------------------------------------------------------------------

class RateLimitPeerIpTest : public MiddlewareTestFixture<MockSessionWithIp> {
protected:
    qb::http::Request
    request_with_xff(const std::string &spoofed_ip) {
        qb::http::Request req = create_request(qb::http::method::GET, "/mw_test");
        if (!spoofed_ip.empty()) {
            req.set_header(std::string("X-Forwarded-For"), spoofed_ip);
        }
        return req;
    }
};

TEST_F(RateLimitPeerIpTest, PeerIpIsDefaultKeyAndSpoofedForwardedForIsIgnored) {
    _session->_ip = "10.0.0.1";
    qb::http::RateLimitOptions options;
    options.max_requests(3).window(std::chrono::minutes(5));
    auto mw = qb::http::rate_limit_middleware<MockSessionWithIp>(options);

    // Each request forges a DIFFERENT X-Forwarded-For. With the secure default they all key on the
    // real peer IP (10.0.0.1), so the 4th is limited — forging the header buys no fresh bucket.
    for (int i = 1; i <= 3; ++i) {
        configure_router_and_run(mw, request_with_xff("1.1.1." + std::to_string(i)));
        EXPECT_EQ(_session->_response.status(), qb::http::status::OK) << "request " << i;
    }
    configure_router_and_run(mw, request_with_xff("1.1.1.99"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::TOO_MANY_REQUESTS);
}

TEST_F(RateLimitPeerIpTest, TrustForwardedHeadersOptInKeysOnForwardedForNotPeerIp) {
    _session->_ip = "10.0.0.1";
    qb::http::RateLimitOptions options;
    options.max_requests(1).window(std::chrono::minutes(5)).trust_forwarded_headers(true);
    auto mw = qb::http::rate_limit_middleware<MockSessionWithIp>(options);

    // trust_forwarded_headers(true): each distinct X-Forwarded-For is its own bucket despite the
    // shared peer IP, so two different forwarded IPs each pass their single allowed request.
    configure_router_and_run(mw, request_with_xff("203.0.113.1"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    configure_router_and_run(mw, request_with_xff("203.0.113.2"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    // The first forwarded IP again -> now limited.
    configure_router_and_run(mw, request_with_xff("203.0.113.1"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::TOO_MANY_REQUESTS);
}

// ---------------------------------------------------------------------------
// Fixed-window counting + header emission (no window crossing).
// ---------------------------------------------------------------------------

// Collapses the former BasicRateLimiting / RateLimitHeadersAreAccurate /
// TestSecureConfiguration "allow -> exhaust -> 429" arcs into one exact,
// sleep-free assertion of the counter + header progression. The recovery
// (post-window) half of those arcs now lives in middleware-rate-limit-window.
TEST_F(RateLimitFastTest, CountsRequestsAndEmitsHeadersUntilLimit) {
    qb::http::RateLimitOptions options;
    // Large window so wall-clock never crosses it during the test; pure counting.
    options.max_requests(3).window(std::chrono::minutes(5));
    auto mw = qb::http::rate_limit_middleware<MockSessionWithIp>(options);

    // Request 1 -> OK, Remaining 2.
    configure_router_and_run(mw, request_for("/mw_test", "client_A"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_TRUE(_session->_final_handler_called);
    EXPECT_EQ(header_value(_session->_response, "X-RateLimit-Limit"), "3");
    EXPECT_EQ(header_value(_session->_response, "X-RateLimit-Remaining"), "2");

    // Request 2 -> OK, Remaining 1.
    configure_router_and_run(mw, request_for("/mw_test", "client_A"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(header_value(_session->_response, "X-RateLimit-Remaining"), "1");

    // Request 3 -> OK, Remaining 0 (limit reached but this one still passes).
    configure_router_and_run(mw, request_for("/mw_test", "client_A"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_TRUE(_session->_final_handler_called);
    EXPECT_EQ(header_value(_session->_response, "X-RateLimit-Remaining"), "0");

    // Request 4 -> 429, handler NOT called, Remaining stays 0.
    configure_router_and_run(mw, request_for("/mw_test", "client_A"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::TOO_MANY_REQUESTS);
    EXPECT_FALSE(_session->_final_handler_called);
    EXPECT_EQ(header_value(_session->_response, "X-RateLimit-Limit"), "3");
    EXPECT_EQ(header_value(_session->_response, "X-RateLimit-Remaining"), "0");

    // X-RateLimit-Reset on the limited response is a bounded, non-negative
    // seconds-until-reset within the (5 minute = 300 s) window.
    const long long reset = qb::to_number<long long>(header_value(_session->_response, "X-RateLimit-Reset")).value();
    EXPECT_GE(reset, 0);
    EXPECT_LE(reset, 300);
}

// Two distinct client IDs are tracked independently: exhausting one does not
// affect the other. (Subsumes the old NoRateLimitForDifferentClients arc with
// an exact-header assertion and no sleep.)
TEST_F(RateLimitFastTest, DistinctClientsAreTrackedIndependently) {
    qb::http::RateLimitOptions options;
    options.max_requests(1).window(std::chrono::minutes(5));
    auto mw = qb::http::rate_limit_middleware<MockSessionWithIp>(options);

    // Client 1: first OK, second 429.
    configure_router_and_run(mw, request_for("/mw_test", "client_1"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(header_value(_session->_response, "X-RateLimit-Remaining"), "0");

    // Client 2: independent counter, first request still OK.
    configure_router_and_run(mw, request_for("/mw_test", "client_2"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(header_value(_session->_response, "X-RateLimit-Remaining"), "0");

    // Client 1: now exhausted -> 429.
    configure_router_and_run(mw, request_for("/mw_test", "client_1"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::TOO_MANY_REQUESTS);

    // Client 2: now exhausted -> 429.
    configure_router_and_run(mw, request_for("/mw_test", "client_2"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::TOO_MANY_REQUESTS);
}

TEST_F(RateLimitFastTest, ZeroMaxRequestsBlocksEveryRequest) {
    qb::http::RateLimitOptions options;
    options.max_requests(0).window(std::chrono::minutes(5));
    auto mw = qb::http::rate_limit_middleware<MockSessionWithIp>(options);

    configure_router_and_run(mw, request_for("/mw_test", "zero_max_client"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::TOO_MANY_REQUESTS);
    EXPECT_FALSE(_session->_final_handler_called);
    EXPECT_EQ(header_value(_session->_response, "X-RateLimit-Limit"), "0");
    EXPECT_EQ(header_value(_session->_response, "X-RateLimit-Remaining"), "0");
}

TEST_F(RateLimitFastTest, CustomErrorMessageAndStatusCode) {
    qb::http::RateLimitOptions options;
    options
        .max_requests(0) // Reject immediately.
        .window(std::chrono::minutes(5))
        .status_code(qb::http::status::SERVICE_UNAVAILABLE)
        .message("Custom rate limit message.");
    auto mw = qb::http::rate_limit_middleware<MockSessionWithIp>(options);

    configure_router_and_run(mw, request_for("/mw_test", "client_B"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::SERVICE_UNAVAILABLE);
    EXPECT_EQ(_session->_response.body().as<std::string>(), "Custom rate limit message.");
    EXPECT_EQ(header_value(_session->_response, "Content-Type"), "text/plain; charset=utf-8");
}

// ---------------------------------------------------------------------------
// Client-id extraction.
// ---------------------------------------------------------------------------

TEST_F(RateLimitFastTest, CustomClientIdExtractorKeysOffHeader) {
    qb::http::RateLimitOptions options;
    options.max_requests(1).window(std::chrono::minutes(5));
    options.client_id_extractor<MockSessionWithIp>(
        [](const qb::http::Context<MockSessionWithIp> &ctx) { return std::string(ctx.request().header(std::string("X-Client-ID"))); });
    auto mw = qb::http::rate_limit_middleware<MockSessionWithIp>(options);

    auto req1 = create_request(qb::http::method::GET, "/mw_test");
    req1.set_header(std::string("X-Client-ID"), "custom_client_1");
    configure_router_and_run(mw, std::move(req1));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);

    // Same custom client -> 429.
    auto req2 = create_request(qb::http::method::GET, "/mw_test");
    req2.set_header(std::string("X-Client-ID"), "custom_client_1");
    configure_router_and_run(mw, std::move(req2));
    EXPECT_EQ(_session->_response.status(), qb::http::status::TOO_MANY_REQUESTS);

    // Different custom client -> independent, OK.
    auto req3 = create_request(qb::http::method::GET, "/mw_test");
    req3.set_header(std::string("X-Client-ID"), "custom_client_2");
    configure_router_and_run(mw, std::move(req3));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
}

TEST_F(RateLimitFastTest, ThrowingCustomExtractorFallsBackToDefaultExtraction) {
    qb::http::RateLimitOptions options;
    options.max_requests(1).window(std::chrono::minutes(5));
    options.client_id_extractor<MockSessionWithIp>(
        [](const qb::http::Context<MockSessionWithIp> & /*ctx*/) -> std::string { throw std::runtime_error("extractor crash"); });
    auto mw = qb::http::rate_limit_middleware<MockSessionWithIp>(options);

    // The throw is swallowed: the client is the address of its connection.
    EXPECT_NO_THROW(configure_router_and_run(mw, request_for("/mw_test", "10.0.0.1")));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);

    EXPECT_NO_THROW(configure_router_and_run(mw, request_for("/mw_test", "10.0.0.1")));
    EXPECT_EQ(_session->_response.status(), qb::http::status::TOO_MANY_REQUESTS);
}

// Refused its memory, the extractor has not said who asks: counted under another name, the client got more than its share,
// or used that of another (Huly QB-1284). The request is answered 500 and counted for nobody.
TEST_F(RateLimitFastTest, AnExtractorRefusedItsMemoryCountsNobody) {
    bool                       refused = true;
    qb::http::RateLimitOptions options;
    options.max_requests(1).window(std::chrono::minutes(5));
    options.client_id_extractor<MockSessionWithIp>([&refused](const qb::http::Context<MockSessionWithIp> &) -> std::string {
        if (refused)
            throw std::bad_alloc();
        return "10.0.0.1"; // what the built-in extractor reads too
    });
    auto mw = qb::http::rate_limit_middleware<MockSessionWithIp>(options);

    EXPECT_NO_THROW(configure_router_and_run(mw, request_for("/mw_test", "10.0.0.1")));
    EXPECT_EQ(_session->_response.status(), qb::http::status::INTERNAL_SERVER_ERROR);

    refused = false;
    configure_router_and_run(mw, request_for("/mw_test", "10.0.0.1"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
}

TEST_F(RateLimitFastTest, EmptyClientIdIsASingleTrackedBucket) {
    qb::http::RateLimitOptions options;
    options.max_requests(1).window(std::chrono::minutes(5));
    options.client_id_extractor<MockSessionWithIp>(
        [](const qb::http::Context<MockSessionWithIp> & /*ctx*/) -> std::string { return std::string(); });
    auto mw = qb::http::rate_limit_middleware<MockSessionWithIp>(options);

    // Two requests both resolve to the "" bucket: first OK, second 429.
    configure_router_and_run(mw, create_request(qb::http::method::GET, "/mw_test"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(header_value(_session->_response, "X-RateLimit-Remaining"), "0");

    configure_router_and_run(mw, create_request(qb::http::method::GET, "/mw_test"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::TOO_MANY_REQUESTS);
    EXPECT_EQ(header_value(_session->_response, "X-RateLimit-Remaining"), "0");
}

// ---------------------------------------------------------------------------
// Who the client is (Huly QB-1379): the identifier read from a request, by the options. The limiter's own cases above
// and below count under it.
// ---------------------------------------------------------------------------

namespace rate_limit_client_test {

using qb::http::RateLimitOptions;

/// A session with neither an address nor the id of a connection.
using Unaddressed = qb::http::test::MockMiddlewareSession;

/// A session whose connection has an id, and an address only while `_ip` is not empty: HTTP/3's.
struct Numbered : MockSessionWithIp {
    std::uint64_t _connection = 0;
    [[nodiscard]] std::uint64_t
    connection_id() const noexcept {
        return _connection;
    }
};

/// The identifier @p options reads for @p request, one of @p session.
template <typename Session>
std::string
client_of(RateLimitOptions const &options, std::shared_ptr<Session> session, qb::http::Request request) {
    std::string               id;
    qb::http::Router<Session> router;
    router.get("/r", [&](std::shared_ptr<qb::http::Context<Session>> ctx) {
        id = options.extract_client_id(*ctx);
        ctx->complete();
    });
    router.compile();
    request.method() = qb::http::method::GET;
    request.uri()    = qb::io::uri("/r");
    router.route(session, std::move(request));
    return id;
}

/// The one it reads for a request that carries @p headers, and @p trailer behind its body.
template <typename Session>
std::string
client_of(RateLimitOptions const &options, std::shared_ptr<Session> session,
          std::vector<std::pair<std::string, std::string>> const &headers = {},
          std::vector<std::pair<std::string, std::string>> const &trailer = {}) {
    qb::http::Request request;
    for (auto const &[name, value] : headers)
        request.add_header(name, value);
    for (auto const &[name, value] : trailer)
        qb::http::detail::store_received_trailer(request, name, value);
    return client_of(options, std::move(session), std::move(request));
}

std::string
client_at(RateLimitOptions const &options, std::string ip, std::vector<std::pair<std::string, std::string>> const &headers = {}) {
    auto session = std::make_shared<MockSessionWithIp>();
    session->_ip = std::move(ip);
    return client_of(options, session, headers);
}

const std::string kProxy = "10.0.0.1";

} // namespace rate_limit_client_test

/**
 * @test No header names the client unless trusted, and whatever the session knows of itself
 * @brief A session without an address keyed on `CF-Connecting-IP`, `True-Client-IP` or `X-Forwarded-For` whether or not they
 *        were trusted -- every HTTP/3 session was one --: a client that changed it at each request was never limited.
 */
TEST(RateLimitClient, NoHeaderNamesTheClientUnlessTrusted) {
    using namespace rate_limit_client_test;
    const RateLimitOptions                                 options;
    const std::vector<std::pair<std::string, std::string>> forged{
        {"CF-Connecting-IP", "203.0.113.1"}, {"True-Client-IP", "203.0.113.2"}, {"X-Forwarded-For", "203.0.113.3"}
    };

    EXPECT_EQ(client_at(options, "192.0.2.1", forged), "192.0.2.1");
    auto numbered         = std::make_shared<Numbered>();
    numbered->_connection = 42;
    EXPECT_EQ(client_of(options, numbered, forged), "connection:42") << "no address: the id of its connection";
    numbered->_ip = "192.0.2.7";
    EXPECT_EQ(client_of(options, numbered, forged), "192.0.2.7") << "an address goes before the id of the connection";
    auto unaddressed = std::make_shared<Unaddressed>();
    auto another     = std::make_shared<Unaddressed>();
    EXPECT_EQ(client_of(options, unaddressed, forged), client_of(options, unaddressed));
    EXPECT_NE(client_of(options, unaddressed, forged), client_of(options, another, forged)) << "each session by itself";
    EXPECT_EQ(client_of(options, std::shared_ptr<Unaddressed>{}, forged), "unknown_client");
}

/// @test The trusted header is the one named, no other: a header the proxy does not write is the client's own.
TEST(RateLimitClient, TheTrustedHeaderIsTheOneNamed) {
    using namespace rate_limit_client_test;
    const std::vector<std::pair<std::string, std::string>> headers{
        {"CF-Connecting-IP", "203.0.113.1"}, {"True-Client-IP", "203.0.113.2"}, {"X-Forwarded-For", "203.0.113.3"}
    };
    RateLimitOptions options;
    options.trust_forwarded_headers();
    EXPECT_EQ(options.get_forwarded_header(), "X-Forwarded-For");
    EXPECT_EQ(client_at(options, kProxy, headers), "203.0.113.3");
    options.forwarded_header("cf-connecting-ip");
    EXPECT_EQ(client_at(options, kProxy, headers), "203.0.113.1") << "a header's name has no case";
    options.forwarded_header("X-Real-IP");
    EXPECT_EQ(client_at(options, kProxy, headers), kProxy) << "absent: the address of the connection";
    options.trust_forwarded_headers(false).forwarded_header("X-Forwarded-For");
    EXPECT_EQ(client_at(options, kProxy, headers), kProxy) << "named and not trusted";
}

/// @test The client is `trusted_hops()` from the right of the list, its lines read as one, and never further than it goes.
TEST(RateLimitClient, TheClientIsTheTrustedHopFromTheRight) {
    using namespace rate_limit_client_test;
    RateLimitOptions options;
    options.trust_forwarded_headers();
    const auto told = [&](std::vector<std::string> const &lines) {
        std::vector<std::pair<std::string, std::string>> headers;
        for (auto const &line : lines)
            headers.emplace_back("X-Forwarded-For", line);
        return client_at(options, kProxy, headers);
    };
    EXPECT_EQ(told({"6.6.6.6, 203.0.113.7"}), "203.0.113.7") << "what the client wrote stands on the left";
    EXPECT_EQ(told({"6.6.6.6", "203.0.113.7"}), "203.0.113.7") << "a proxy may add a line of its own";
    EXPECT_EQ(told({"6.6.6.6,\t203.0.113.7 , ,"}), "203.0.113.7") << "an empty element is none";
    EXPECT_EQ(told({"203.0.113.7", " , "}), "203.0.113.7");

    options.trusted_hops(2);
    EXPECT_EQ(told({"6.6.6.6, 203.0.113.7, 10.0.0.9"}), "203.0.113.7");
    EXPECT_EQ(told({"6.6.6.6, 203.0.113.7", "10.0.0.9"}), "203.0.113.7");
    EXPECT_EQ(told({"10.0.0.9"}), kProxy) << "it did not come through both proxies";
    EXPECT_EQ(told({""}), kProxy);
}

/// @test A port is left out, and a value that is no address leaves the client at the address of its connection.
TEST(RateLimitClient, AValueThatIsNoAddressTellsNone) {
    using namespace rate_limit_client_test;
    RateLimitOptions options;
    options.trust_forwarded_headers().ipv6_prefix(128);
    const auto told = [&](std::string const &value) {
        return client_at(options, kProxy, {{"X-Forwarded-For", value}});
    };
    EXPECT_EQ(told("203.0.113.7:51234"), "203.0.113.7");
    EXPECT_EQ(told("[2001:db8::7]:51234"), "2001:db8::7");
    EXPECT_EQ(told("[2001:db8::7]"), "2001:db8::7");
    EXPECT_EQ(told("203.0.113.7:65535"), "203.0.113.7");
    EXPECT_EQ(told("2001:DB8:0:0::7"), "2001:db8::7") << "one address, one identifier";
    for (const char *value :
         {"unknown", "_hidden", "203.0.113", "203.0.113.7:", "203.0.113.7:x", "203.0.113.7:123456", "[2001:db8::7", "[2001:db8::7]x", "[]", ":",
          "[2001:db8::7]x80", "[2001:db8::7]:", "[2001:db8::7]:+80", "203.0.113.7:65536", "203.0.113.7:-1", "2001:db8::7::1",
          "6.6.6.6 203.0.113.7", "fe80::1%en0"})
        EXPECT_EQ(told(value), kProxy) << value;
    EXPECT_EQ(told(std::string(300, '1')), kProxy) << "no value is refused for its length: it is no address";
    EXPECT_EQ(told(std::string("203.0.113.7\0.6", 14)), kProxy);
}

/// @test The address is the header section's: a field of the same name the client sent behind its body tells nothing.
/// @brief Huly QB-1436: a trailer field stands behind the header section's lines, and the rightmost line is the one read.
TEST(RateLimitClient, ATrailerFieldTellsNoClient) {
    using namespace rate_limit_client_test;
    RateLimitOptions options;
    options.trust_forwarded_headers();
    const auto told = [&](std::vector<std::string> const &lines, std::vector<std::string> const &trailer) {
        std::vector<std::pair<std::string, std::string>> headers, behind;
        for (auto const &line : lines)
            headers.emplace_back("X-Forwarded-For", line);
        for (auto const &line : trailer)
            behind.emplace_back("x-forwarded-for", line);
        auto session = std::make_shared<MockSessionWithIp>();
        session->_ip = kProxy;
        return client_of(options, session, headers, behind);
    };
    EXPECT_EQ(told({"203.0.113.7"}, {"6.6.6.6"}), "203.0.113.7");
    EXPECT_EQ(told({"6.6.6.6", "203.0.113.7"}, {"7.7.7.7", "8.8.8.8"}), "203.0.113.7");
    EXPECT_EQ(told({}, {"6.6.6.6"}), kProxy) << "the proxy wrote none";
    EXPECT_EQ(told({"203.0.113.7"}, {}), "203.0.113.7");
}

/// @test A line the program wrote over the ones received is the header's, whatever trailer section came with them.
/// @brief Huly QB-1436: as many lines as the trailer section has were taken off, the program's own with them.
TEST(RateLimitClient, ALineTheProgramWroteIsNoTrailers) {
    using namespace rate_limit_client_test;
    RateLimitOptions options;
    options.trust_forwarded_headers();
    qb::http::Request request;
    request.add_header("X-Forwarded-For", "203.0.113.7");
    qb::http::detail::store_received_trailer(request, "x-forwarded-for", "6.6.6.6");
    request.set_header("X-Forwarded-For", "203.0.113.9");
    auto session = std::make_shared<MockSessionWithIp>();
    session->_ip = kProxy;
    EXPECT_EQ(client_of(options, session, request), "203.0.113.9");
}

/// @test A trailer section's line stays one whatever the program writes beside it, in the trailers or behind it.
/// @brief Huly QB-1436: it was told by the texts of `trailers()`. Once the program had written there, or added a line of its own,
///        the client's trailer field was read as the proxy's.
TEST(RateLimitClient, ATrailersLineStaysOneWhateverTheProgramWrites) {
    using namespace rate_limit_client_test;
    RateLimitOptions options;
    options.trust_forwarded_headers();
    enum class writes { nothing, over_the_trailer, no_trailers, a_line_of_its_own };
    for (const auto what : {writes::nothing, writes::over_the_trailer, writes::no_trailers, writes::a_line_of_its_own}) {
        SCOPED_TRACE(static_cast<int>(what));
        qb::http::Request received;
        received.add_header("X-Forwarded-For", "203.0.113.7");
        qb::http::detail::store_received_trailer(received, "x-forwarded-for", "6.6.6.6");
        qb::http::detail::store_received_trailer(received, "x-forwarded-for", "7.7.7.7");
        qb::http::Request request = received; // a copy tells the same
        if (what == writes::over_the_trailer)
            request.trailers().set_header("X-Forwarded-For", "checked");
        if (what == writes::no_trailers)
            request.trailers() = {};
        if (what == writes::a_line_of_its_own)
            request.add_header("X-Forwarded-For", "203.0.113.9");
        auto session = std::make_shared<MockSessionWithIp>();
        session->_ip = kProxy;
        options.trusted_hops(1);
        EXPECT_EQ(client_of(options, session, request), what == writes::a_line_of_its_own ? "203.0.113.9" : "203.0.113.7");
        options.trusted_hops(2);
        EXPECT_EQ(client_of(options, session, request), what == writes::a_line_of_its_own ? "203.0.113.7" : kProxy);
    }
}

/// @test A trailer section's line stays one wherever the program's own edits move it.
/// @brief Huly QB-1436: it was known by its place. A line taken off before it, or put in, and the client's own was the proxy's.
TEST(RateLimitClient, ATrailersLineStaysOneWhereverItIsMoved) {
    using namespace rate_limit_client_test;
    RateLimitOptions options;
    options.trust_forwarded_headers();
    const auto told = [&](auto const &edit) {
        qb::http::Request request;
        request.add_header("X-Forwarded-For", "198.51.100.4");
        request.add_header("X-Forwarded-For", "203.0.113.7");
        qb::http::detail::store_received_trailer(request, "x-forwarded-for", "6.6.6.6");
        qb::http::detail::store_received_trailer(request, "x-forwarded-for", "203.0.113.7"); // what the proxy wrote, once more
        qb::http::detail::store_received_trailer(request, "x-forwarded-for", "6.6.6.6");
        edit(request.headers().find("X-Forwarded-For")->second);
        auto session = std::make_shared<MockSessionWithIp>();
        session->_ip = kProxy;
        return client_of(options, session, request);
    };
    using lines = std::vector<std::string>;
    EXPECT_EQ(told([](lines &) {}), "203.0.113.7");
    EXPECT_EQ(told([](lines &all) { all.erase(all.begin()); }), "203.0.113.7");
    EXPECT_EQ(told([](lines &all) { all.erase(all.begin(), all.begin() + 2); }), kProxy) << "the trailer section's alone are left";
    EXPECT_EQ(told([](lines &all) { all.insert(all.begin(), "192.0.2.1"); }), "203.0.113.7");
    EXPECT_EQ(told([](lines &all) { all.erase(all.begin() + 1); }), "198.51.100.4");
    EXPECT_EQ(told([](lines &all) { std::reverse(all.begin(), all.begin() + 2); }), "198.51.100.4");
    EXPECT_EQ(told([](lines &all) { all.insert(all.end(), "192.0.2.1"); }), "192.0.2.1");
    EXPECT_EQ(told([](lines &all) { all.assign(1, "192.0.2.1"); }), "192.0.2.1");
}

/// @test What a request costs to read grows as its lines do, whoever moved them: the client writes as many as the limits let it.
/// @brief Huly QB-1436: each line's answer read all the lines behind it. A hundred trailer lines of 8 KiB took 28 ms a request.
TEST(RateLimitClient, ATrailerSectionOfManyLinesIsReadOnce) {
    using namespace rate_limit_client_test;
    RateLimitOptions options;
    options.trust_forwarded_headers();
    for (const bool edited : {false, true}) {
        SCOPED_TRACE(edited);
        qb::http::Request request;
        request.add_header("X-Forwarded-For", "198.51.100.4");
        request.add_header("X-Forwarded-For", "203.0.113.7");
        for (int line = 0; line < 20000; ++line)
            qb::http::detail::store_received_trailer(request, "x-forwarded-for", "6.6.6.6");
        auto &lines = request.headers().find("X-Forwarded-For")->second;
        if (edited)
            std::rotate(lines.begin(), lines.begin() + 2, lines.end()); // the proxies' two are the last ones now
        auto session = std::make_shared<MockSessionWithIp>();
        session->_ip = kProxy;
        // Processor time, to which a stop of the machine adds nothing; real time on Windows, whose clock() counts that. Read twice at
        // most, 20 000 lines take 0.15 s in the slowest build; read again for each, 400 million texts, seconds in the fastest.
        const auto began = std::clock();
        EXPECT_EQ(client_of(options, session, request), "203.0.113.7");
        EXPECT_LT(static_cast<double>(std::clock() - began) / CLOCKS_PER_SEC, 1.0);
    }
}

/// @test An IPv6 client is the subnet of its address, one carried in IPv6 the IPv4 address it carries.
TEST(RateLimitClient, AnIpv6ClientIsItsSubnet) {
    using namespace rate_limit_client_test;
    RateLimitOptions options;
    EXPECT_EQ(client_at(options, "2001:db8:0:1::5"), "2001:db8:0:1::/64");
    EXPECT_EQ(client_at(options, "2001:db8:0:1:ffff:ffff:ffff:ffff"), "2001:db8:0:1::/64");
    EXPECT_NE(client_at(options, "2001:db8:0:2::5"), client_at(options, "2001:db8:0:1::5"));
    EXPECT_EQ(client_at(options, "::ffff:192.0.2.1"), "192.0.2.1") << "a listener of both families tells IPv4 clients so";
    EXPECT_EQ(options.client_id_of("192.0.2.1"), "192.0.2.1");
    EXPECT_EQ(options.client_id_of("not an address: kept"), "not an address: kept");
    EXPECT_EQ(options.client_id_of(""), "");

    options.ipv6_prefix(56);
    EXPECT_EQ(client_at(options, "2001:db8:0:1ff::5"), "2001:db8:0:100::/56");
    options.ipv6_prefix(60);
    EXPECT_EQ(client_at(options, "2001:db8:0:1ff::5"), "2001:db8:0:1f0::/60") << "bits, not bytes";
    options.ipv6_prefix(1);
    EXPECT_EQ(client_at(options, "ffff:db8::5"), "8000::/1");
    options.ipv6_prefix(128);
    EXPECT_EQ(client_at(options, "2001:db8:0:1::5"), "2001:db8:0:1::5");

    options.ipv6_prefix(64).trust_forwarded_headers();
    EXPECT_EQ(client_at(options, kProxy, {{"X-Forwarded-For", "2001:db8:0:1::5"}}), "2001:db8:0:1::/64");
    EXPECT_EQ(client_at(options, kProxy, {{"X-Forwarded-For", "::ffff:203.0.113.7"}}), "203.0.113.7");
}

/// @test What names no header, no hop or no prefix is refused where it is set, and changes nothing.
TEST(RateLimitClient, AnOptionThatNamesNothingIsRefused) {
    qb::http::RateLimitOptions options;
    EXPECT_THROW(options.forwarded_header(""), std::invalid_argument);
    EXPECT_THROW(options.forwarded_header("forwarded"), std::invalid_argument) << "RFC 7239: its values are not addresses";
    EXPECT_THROW(options.trusted_hops(0), std::invalid_argument);
    EXPECT_THROW(options.ipv6_prefix(0), std::invalid_argument);
    EXPECT_THROW(options.ipv6_prefix(129), std::invalid_argument);
    EXPECT_EQ(options.get_forwarded_header(), "X-Forwarded-For");
    EXPECT_EQ(options.get_trusted_hops(), 1u);
    EXPECT_EQ(options.get_ipv6_prefix(), 64u);
    EXPECT_FALSE(options.get_trust_forwarded_headers());
}

// A client id longer than MAX_CLIENT_ID_LENGTH (256) is rejected with 400 before
// any counting, via a custom extractor that returns a 300-char string.
TEST_F(RateLimitFastTest, OverlongClientIdIsRejectedWithBadRequest) {
    qb::http::RateLimitOptions options;
    options.max_requests(100).window(std::chrono::minutes(5));
    options.client_id_extractor<MockSessionWithIp>(
        [](const qb::http::Context<MockSessionWithIp> & /*ctx*/) -> std::string { return std::string(300, 'x'); });
    auto mw = qb::http::rate_limit_middleware<MockSessionWithIp>(options);

    configure_router_and_run(mw, request_for("/mw_test"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::BAD_REQUEST);
    EXPECT_FALSE(_session->_final_handler_called);
    EXPECT_EQ(_session->_response.body().as<std::string>(), "Invalid client identifier");
    EXPECT_EQ(header_value(_session->_response, "Content-Type"), "text/plain; charset=utf-8");
}

// ---------------------------------------------------------------------------
// Admin reset API.
// ---------------------------------------------------------------------------

TEST_F(RateLimitFastTest, ResetClientClearsASingleClient) {
    qb::http::RateLimitOptions options;
    options.max_requests(1).window(std::chrono::minutes(5));
    auto mw = qb::http::rate_limit_middleware<MockSessionWithIp>(options);

    configure_router_and_run(mw, request_for("/mw_test", "client_to_reset"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    configure_router_and_run(mw, request_for("/mw_test", "client_to_reset"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::TOO_MANY_REQUESTS);

    mw->reset_client("another_client");
    configure_router_and_run(mw, request_for("/mw_test", "client_to_reset"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::TOO_MANY_REQUESTS);
    mw->reset_client("client_to_reset");

    configure_router_and_run(mw, request_for("/mw_test", "client_to_reset"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(header_value(_session->_response, "X-RateLimit-Remaining"), "0");
}

// A client is reset by its address too, whatever identifier the limiter counts it under.
TEST_F(RateLimitFastTest, ResetClientTakesAnAddress) {
    qb::http::RateLimitOptions options;
    options.max_requests(1).window(std::chrono::minutes(5));
    auto mw = qb::http::rate_limit_middleware<MockSessionWithIp>(options);

    configure_router_and_run(mw, request_for("/mw_test", "2001:db8:0:1::5"));
    configure_router_and_run(mw, request_for("/mw_test", "2001:db8:0:1::6"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::TOO_MANY_REQUESTS) << "one subnet, one client";
    mw->reset_client("2001:db8:0:1::7");
    EXPECT_EQ(mw->tracked_client_count(), 0u);
    configure_router_and_run(mw, request_for("/mw_test", "2001:db8:0:1::6"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
}

TEST_F(RateLimitFastTest, ResetAllClientsClearsEveryClient) {
    qb::http::RateLimitOptions options;
    options.max_requests(1).window(std::chrono::minutes(5));
    auto mw = qb::http::rate_limit_middleware<MockSessionWithIp>(options);

    for (const auto *client : {"clientA", "clientB"}) {
        configure_router_and_run(mw, request_for("/mw_test", client));
        EXPECT_EQ(_session->_response.status(), qb::http::status::OK) << client;
        configure_router_and_run(mw, request_for("/mw_test", client));
        EXPECT_EQ(_session->_response.status(), qb::http::status::TOO_MANY_REQUESTS) << client;
    }

    mw->reset_all_clients();
    EXPECT_EQ(mw->tracked_client_count(), 0U);

    for (const auto *client : {"clientA", "clientB"}) {
        configure_router_and_run(mw, request_for("/mw_test", client));
        EXPECT_EQ(_session->_response.status(), qb::http::status::OK) << client;
        EXPECT_EQ(header_value(_session->_response, "X-RateLimit-Remaining"), "0");
    }
}

// ---------------------------------------------------------------------------
// Factory presets + option getters.
// ---------------------------------------------------------------------------

TEST_F(RateLimitFastTest, FactoryPresetsNameAndConfigureMiddleware) {
    auto default_mw = qb::http::rate_limit_middleware<MockSessionWithIp>();
    ASSERT_NE(default_mw, nullptr);
    EXPECT_EQ(default_mw->name(), "RateLimitMiddleware");
    EXPECT_EQ(default_mw->get_options().get_max_requests(), 100U);
    EXPECT_EQ(default_mw->get_options().get_window(), std::chrono::minutes(1));
    EXPECT_EQ(default_mw->get_options().get_status_code(), qb::http::status::TOO_MANY_REQUESTS);

    auto dev_mw = qb::http::rate_limit_dev_middleware<MockSessionWithIp>("MyDevRateLimiter");
    ASSERT_NE(dev_mw, nullptr);
    EXPECT_EQ(dev_mw->name(), "MyDevRateLimiter");
    const auto &dev_opts = dev_mw->get_options();
    EXPECT_EQ(dev_opts.get_max_requests(), 1000U);
    EXPECT_EQ(dev_opts.get_window(), std::chrono::minutes(1));
    EXPECT_EQ(dev_opts.get_status_code(), qb::http::status::TOO_MANY_REQUESTS);
    EXPECT_EQ(dev_opts.get_message(), "You have reached the rate limit. Please try again later.");

    auto secure_mw = qb::http::rate_limit_secure_middleware<MockSessionWithIp>();
    ASSERT_NE(secure_mw, nullptr);
    EXPECT_EQ(secure_mw->name(), "SecureRateLimitMiddleware");
    const auto &sec_opts = secure_mw->get_options();
    EXPECT_EQ(sec_opts.get_max_requests(), 60U);
    EXPECT_EQ(sec_opts.get_window(), std::chrono::minutes(1));
    EXPECT_EQ(sec_opts.get_status_code(), qb::http::status::TOO_MANY_REQUESTS);
    EXPECT_EQ(sec_opts.get_message(), "Rate limit exceeded. Please try again later.");
}

TEST_F(RateLimitFastTest, PermissivePresetEmitsExpectedHeadersOnFirstRequest) {
    auto mw = qb::http::rate_limit_dev_middleware<MockSessionWithIp>();
    configure_router_and_run(mw, request_for("/mw_test", "client_perm"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_TRUE(_session->_final_handler_called);
    EXPECT_EQ(header_value(_session->_response, "X-RateLimit-Limit"), "1000");
    EXPECT_EQ(header_value(_session->_response, "X-RateLimit-Remaining"), "999");
}

TEST_F(RateLimitFastTest, SecurePresetEmitsExpectedHeadersOnFirstRequest) {
    auto mw = qb::http::rate_limit_secure_middleware<MockSessionWithIp>();
    configure_router_and_run(mw, request_for("/mw_test", "client_sec"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_TRUE(_session->_final_handler_called);
    EXPECT_EQ(header_value(_session->_response, "X-RateLimit-Limit"), "60");
    EXPECT_EQ(header_value(_session->_response, "X-RateLimit-Remaining"), "59");
}

// ---------------------------------------------------------------------------
// Stale-entry eviction (driven on-demand, no window crossing needed when
// the window is zero-length: a 0 ms window makes every prior entry instantly
// stale, so the sweep is deterministic without any sleep).
// ---------------------------------------------------------------------------

TEST_F(RateLimitFastTest, StaleEntriesEvictedOnDemand) {
    qb::http::RateLimitOptions options;
    // Zero-length window: each entry is "stale" the instant after it is written,
    // because (now - last_reset_time) >= 0 == window for any later `now`.
    options.max_requests(5).window(std::chrono::milliseconds(0));
    auto mw = qb::http::rate_limit_middleware<MockSessionWithIp>(options);

    for (const auto *client : {"c_one", "c_two", "c_three"}) {
        configure_router_and_run(mw, request_for("/mw_test", client));
        EXPECT_EQ(_session->_response.status(), qb::http::status::OK) << client;
    }
    EXPECT_EQ(mw->tracked_client_count(), 3U);

    const auto evicted = mw->evict_stale_entries_now();
    EXPECT_EQ(evicted, 3U);
    EXPECT_EQ(mw->tracked_client_count(), 0U);

    // A fresh request after eviction re-creates the entry from scratch.
    configure_router_and_run(mw, request_for("/mw_test", "c_one"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(header_value(_session->_response, "X-RateLimit-Remaining"), "4");
    EXPECT_EQ(mw->tracked_client_count(), 1U);
}

TEST_F(RateLimitFastTest, ActiveEntriesSurviveEviction) {
    // A huge window keeps every entry "active" (never stale), so the sweep is a
    // deterministic no-op: this proves the eviction is surgical, no sleep needed.
    qb::http::RateLimitOptions options;
    options.max_requests(3).window(std::chrono::hours(1));
    auto mw = qb::http::rate_limit_middleware<MockSessionWithIp>(options);

    configure_router_and_run(mw, request_for("/mw_test", "active_one"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    configure_router_and_run(mw, request_for("/mw_test", "active_two"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(mw->tracked_client_count(), 2U);

    const auto evicted = mw->evict_stale_entries_now();
    EXPECT_EQ(evicted, 0U); // nothing stale
    EXPECT_EQ(mw->tracked_client_count(), 2U);

    // Surviving counter is preserved: active_one already spent 1 of 3.
    configure_router_and_run(mw, request_for("/mw_test", "active_one"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(header_value(_session->_response, "X-RateLimit-Remaining"), "1");
}

// ---------------------------------------------------------------------------
// Type-safety: a SessionType-mismatched custom extractor must NOT be invoked
// (its static_cast<Context<A>*> on a Context<B>* would be UB). The recorded
// type tag forces a fall-through to the built-in extractor.
// ---------------------------------------------------------------------------

namespace {
/// @brief A second, distinct session type to mismatch the extractor's SessionType.
struct OtherRateLimitSession {
    qb::http::Response _response;
    std::string        _ip;

    [[nodiscard]] std::string
    ip() const {
        return _ip;
    }

    [[nodiscard]] qb::http::Response &
    get_response_ref() {
        return _response;
    }
    OtherRateLimitSession &
    operator<<(const qb::http::Response &resp) {
        _response = resp;
        return *this;
    }
    void
    reset() {
        _response = qb::http::Response();
    }
};
} // namespace

TEST(RateLimitMiddlewareTypeSafety, MismatchedExtractorSessionTypeFallsBackToDefault) {
    qb::http::RateLimitOptions options;
    options.max_requests(1).window(std::chrono::minutes(5));
    // Extractor configured for MockSessionWithIp, used by a middleware
    // instantiated for OtherRateLimitSession: it must NOT fire.
    options.client_id_extractor<MockSessionWithIp>([](const qb::http::Context<MockSessionWithIp> &) -> std::string { return "FIXED"; });

    auto mw = qb::http::rate_limit_middleware<OtherRateLimitSession>(options);

    auto run = [&](const std::string &ip) {
        auto                                    session = std::make_shared<OtherRateLimitSession>();
        qb::http::Router<OtherRateLimitSession> router;
        router.use(mw);
        router.get("/r", [](std::shared_ptr<qb::http::Context<OtherRateLimitSession>> ctx) {
            ctx->response().status() = qb::http::status::OK;
            ctx->complete();
        });
        router.compile();
        qb::http::Request req;
        req.method() = qb::http::method::GET;
        req.uri()    = qb::io::uri("/r");
        session->_ip = ip;
        router.route(session, std::move(req));
        return session->_response.status();
    };

    // Two distinct IPs keyed by the built-in extractor are independent clients;
    // both pass the limit-of-1. Had the mismatched extractor been (mis)used,
    // both would share the "FIXED" bucket and the second would 429 — or worse,
    // be UB.
    EXPECT_EQ(run("10.0.0.1"), qb::http::status::OK);
    EXPECT_EQ(run("10.0.0.2"), qb::http::status::OK);
}

// ---------------------------------------------------------------------------
// Concurrency / data-race probe: one middleware instance and one router a thread.
//
// The middleware documents a strict mono-thread-per-listener model: its client
// map is intentionally lock-free and MUST be driven from a single thread per
// instance. This test honours that contract by giving each thread its OWN
// middleware instance + router (the supported multi-listener topology), then
// hammering each from its own thread. The assertion is that, with no shared
// mutable state across threads, counting stays exact per instance — i.e. the
// per-listener design is sound under real thread pressure (run under TSan/ASan
// this is the data-race tripwire).
// ---------------------------------------------------------------------------

TEST(RateLimitMiddlewareConcurrency, PerListenerInstancesCountExactlyUnderThreads) {
    constexpr int         kThreads           = 8;
    constexpr int         kRequestsPerThread = 50; // > limit, so a deterministic # are 429.
    constexpr std::size_t kLimit             = 20;

    std::vector<std::thread> threads;
    std::vector<int>         allowed(kThreads, 0);
    std::vector<int>         limited(kThreads, 0);
    threads.reserve(kThreads);

    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([t, &allowed, &limited]() {
            // Each thread owns its own instance + router + session: the
            // supported per-listener topology. No shared mutable state.
            qb::http::RateLimitOptions options;
            options.max_requests(kLimit).window(std::chrono::minutes(5));
            auto mw = qb::http::rate_limit_middleware<MockSessionWithIp>(options);

            qb::http::Router<MockSessionWithIp> router;
            router.use(mw);
            router.get("/r", [](std::shared_ptr<qb::http::Context<MockSessionWithIp>> ctx) {
                ctx->response().status() = qb::http::status::OK;
                ctx->complete();
            });
            router.compile();

            for (int i = 0; i < kRequestsPerThread; ++i) {
                auto              session = std::make_shared<MockSessionWithIp>();
                qb::http::Request req;
                req.method() = qb::http::method::GET;
                req.uri()    = qb::io::uri("/r");
                session->_ip = "192.168.0." + std::to_string(t);
                router.route(session, std::move(req));
                if (session->_response.status() == qb::http::status::TOO_MANY_REQUESTS) {
                    ++limited[t];
                } else if (session->_response.status() == qb::http::status::OK) {
                    ++allowed[t];
                }
            }
        });
    }
    for (auto &th : threads) {
        th.join();
    }

    // Each independent instance must have allowed exactly `kLimit` and limited
    // the rest — no lost updates, no over/under-count.
    for (int t = 0; t < kThreads; ++t) {
        EXPECT_EQ(allowed[t], static_cast<int>(kLimit)) << "thread " << t;
        EXPECT_EQ(limited[t], kRequestsPerThread - static_cast<int>(kLimit)) << "thread " << t;
    }
}

// ---------------------------------------------------------------------------
// What one request reads of the table, and the order the table keeps (Huly QB-1288). No sleep: a window of an hour,
// and the tests' door moves an entry's window start into the past where a case needs one to have elapsed -- every
// entry by the same amount, or the oldest alone, which keeps the order of the windows' starts. A large table is
// filled through the door too, each entry as a request of a new client adds it (a request through the router costs
// a hundred times more under TSan, and four tables of 100 000 passed the unit tier's minute); the requests whose cost
// a case reads go through process().
// ---------------------------------------------------------------------------

template <>
struct qb::http::RateLimitTestPeer<qb::http::RateLimitMiddleware<MockSessionWithIp>> {
    using Limiter = qb::http::RateLimitMiddleware<MockSessionWithIp>;
    /// Every entry the limiter's sweeps have read so far.
    [[nodiscard]] static std::size_t
    examined(Limiter const &limiter) {
        return limiter._entries_examined;
    }
    /// Every entry's window started @p by earlier: the time that passed with no request.
    static void
    age_all(Limiter &limiter, qb::duration by) {
        for (auto &[id, data] : limiter._client_data)
            data.last_reset_time -= by;
    }
    /// @p id's window started @p by earlier (the case ages the entry whose window started first).
    static void
    age(Limiter &limiter, std::string const &id, qb::duration by) {
        limiter._client_data.find(id)->second.last_reset_time -= by;
    }
    /// A new client's entry, added as process() adds one -- its window starting now, at the newest end -- without a
    /// request: what fills a large table at once (no sweep runs).
    template <typename L = Limiter>
    static void
    track(L &limiter, std::string const &id) {
        auto it = limiter._client_data.emplace(id, typename L::ClientData{}).first;
        if constexpr (requires { limiter._oldest; }) { // the order, where the limiter keeps one
            it->second.id = &it->first;
            limiter.link_newest(it->second);
        }
    }
    /// The order's invariant, read whole -- empty when it holds, else what breaks it: every entry of the table is on the
    /// list exactly once and the list holds no other; each entry's `id` is the address of its own key in THIS table;
    /// `last_reset_time` does not decrease from the oldest to the newest; the oldest has no older, the newest no newer;
    /// an empty table has neither end.
    [[nodiscard]] static std::string
    invariant(Limiter const &limiter) {
        using Entry = typename Limiter::ClientData;
        if (limiter._client_data.empty())
            return limiter._oldest == nullptr && limiter._newest == nullptr ? std::string{} : "an empty table has an end";
        if (limiter._oldest == nullptr || limiter._newest == nullptr)
            return "a table that holds entries has no end";
        if (limiter._oldest->older != nullptr)
            return "the oldest has an older";
        if (limiter._newest->newer != nullptr)
            return "the newest has a newer";
        std::unordered_set<Entry const *> seen;
        Entry const                      *before = nullptr;
        for (Entry const *entry = limiter._oldest; entry != nullptr; entry = entry->newer) {
            if (seen.size() == limiter._client_data.size())
                return "the list holds more entries than the table";
            if (!seen.insert(entry).second)
                return "an entry is on the list twice";
            if (entry->older != before)
                return "an entry's older is not the entry before it on the list";
            const auto it = limiter._client_data.find(*entry->id);
            if (it == limiter._client_data.end() || &it->second != entry)
                return "an entry on the list is not an entry of the table";
            if (entry->id != &it->first)
                return "an entry's id is not the address of its own key in its table";
            if (before != nullptr && entry->last_reset_time < before->last_reset_time)
                return "last_reset_time decreases from the oldest to the newest";
            before = entry;
        }
        if (before != limiter._newest)
            return "the walk from the oldest does not end at the newest";
        if (seen.size() != limiter._client_data.size())
            return "an entry of the table is not on the list";
        return {};
    }
    /// The tracked entries whose window has elapsed now.
    [[nodiscard]] static std::size_t
    stale(Limiter const &limiter) {
        const auto  now    = std::chrono::steady_clock::now();
        std::size_t count  = 0;
        const auto  window = limiter.get_options().get_window();
        for (auto const &[id, data] : limiter._client_data)
            count += now - data.last_reset_time >= window ? 1 : 0;
        return count;
    }
};

namespace rate_limit_order_test {

using Peer                 = qb::http::RateLimitTestPeer<qb::http::RateLimitMiddleware<MockSessionWithIp>>;
constexpr std::size_t kCap = qb::http::rate_limit_security::MAX_TRACKED_CLIENTS;

/// A limiter behind a router built once, its requests keyed by their session's address: a request, its status and headers.
struct Table {
    std::shared_ptr<qb::http::RateLimitMiddleware<MockSessionWithIp>> limiter;
    qb::http::Router<MockSessionWithIp>                               router;
    qb::http::Response                                                last;

    explicit Table(std::shared_ptr<qb::http::RateLimitMiddleware<MockSessionWithIp>> l)
        : limiter(std::move(l)) {
        router.use(limiter);
        router.get("/r", [](std::shared_ptr<qb::http::Context<MockSessionWithIp>> ctx) {
            ctx->response().status() = qb::http::status::OK;
            ctx->complete();
        });
        router.compile();
    }
    Table()
        : Table(qb::http::rate_limit_middleware<MockSessionWithIp>(
              qb::http::RateLimitOptions().max_requests(1000000).window(std::chrono::hours(1)))) {}

    int
    request(std::string const &client) {
        auto              session = std::make_shared<MockSessionWithIp>();
        qb::http::Request req;
        req.method() = qb::http::method::GET;
        req.uri()    = qb::io::uri("/r");
        session->_ip = client;
        router.route(session, std::move(req));
        last = session->_response;
        return last.status().code();
    }
    /// Tracked clients c<from> .. c<to - 1>, each added as a new client's request adds it (through the door).
    void
    fill(std::size_t from, std::size_t to) {
        for (std::size_t i = from; i < to; ++i)
            Peer::track(*limiter, "c" + std::to_string(i));
    }
    /// The entries one request of @p client read.
    std::size_t
    examined_by(std::string const &client, int *status = nullptr) {
        const auto before = Peer::examined(*limiter);
        const int  code   = request(client);
        if (status)
            *status = code;
        return Peer::examined(*limiter) - before;
    }
};

} // namespace rate_limit_order_test

// One request reads at most a constant number of entries whatever the number tracked: below the 90 % mark, at it, and
// at the cap -- where a new client is refused after as few. It read every tracked entry from the mark on (Huly QB-1288).
TEST(RateLimitOrder, OneRequestReadsAtMostAConstantNumberOfEntriesWhateverTheNumberTracked) {
    using namespace rate_limit_order_test;
    Table       table;
    std::size_t tracked = 0;
    for (std::size_t n : {kCap * 89 / 100, kCap * 9 / 10, kCap}) {
        table.fill(tracked, n);
        tracked = n;
        ASSERT_EQ(table.limiter->tracked_client_count(), n);
        int        status   = 0;
        const auto examined = table.examined_by("c0", &status);
        EXPECT_EQ(status, 200) << n;
        EXPECT_LE(examined, 2u) << n << " tracked: one request of a tracked client read " << examined << " entries";
    }
    int        status   = 0;
    const auto examined = table.examined_by("newcomer", &status);
    EXPECT_EQ(status, 503) << "a new client at the cap, no window elapsed";
    EXPECT_LE(examined, 2u) << "the refusal read " << examined << " entries";
}

// The capacity guarantee: at the cap a new client is refused only when no tracked entry's window has elapsed. With
// none elapsed it is refused; with the oldest window elapsed -- wherever the table's own iteration puts that entry -- it
// is admitted; and after a window restarted, the oldest is the one that did not restart.
TEST(RateLimitOrder, AtTheCapANewClientIsRefusedOnlyWhenNoTrackedEntrysWindowHasElapsed) {
    using namespace rate_limit_order_test;
    {
        Table table;
        table.request("oldest"); // the first window: the oldest
        table.fill(0, kCap - 1);
        ASSERT_EQ(table.limiter->tracked_client_count(), kCap);
        EXPECT_EQ(table.request("newcomer"), 503) << "no window elapsed";
        EXPECT_EQ(Peer::stale(*table.limiter), 0u);
        EXPECT_NE(table.limiter->tracked_client_count(), 0u);
        Peer::age(*table.limiter, "oldest", std::chrono::hours(2)); // its window, and only its, has elapsed
        ASSERT_EQ(Peer::stale(*table.limiter), 1u);
        EXPECT_EQ(table.request("newcomer"), 200) << "an entry's window had elapsed: the new client is admitted";
        EXPECT_EQ(Peer::stale(*table.limiter), 0u);
    }
    {
        // a and b start their windows; both elapse; a restarts its own. b is now the oldest, behind which every other
        // entry is fresh: at the cap a new client is admitted -- b's place given -- and never refused with b still
        // tracked and stale.
        Table table;
        table.request("a");
        table.request("b");
        Peer::age_all(*table.limiter, std::chrono::hours(2));
        ASSERT_EQ(table.request("a"), 200);
        table.fill(0, kCap - 2);
        ASSERT_EQ(table.limiter->tracked_client_count(), kCap);
        ASSERT_EQ(Peer::stale(*table.limiter), 1u);
        const int status = table.request("newcomer");
        if (status == 503)
            ADD_FAILURE() << "refused at the cap while " << Peer::stale(*table.limiter) << " tracked entry's window had elapsed";
        EXPECT_EQ(status, 200);
        EXPECT_EQ(Peer::stale(*table.limiter), 0u);
    }
}

// A window that restarts moves its entry to the newest end: the oldest windows are the stale ones, and the explicit
// sweep removes exactly them.
TEST(RateLimitOrder, ARestartedWindowMovesItsEntryToTheNewestEnd) {
    using namespace rate_limit_order_test;
    Table table;
    for (int i = 0; i < 10; ++i)
        table.request("k" + std::to_string(i));
    Peer::age_all(*table.limiter, std::chrono::hours(2));
    for (int i = 0; i < 9; ++i)
        ASSERT_EQ(table.request("k" + std::to_string(i)), 200); // windows restart: k9 alone stays elapsed
    EXPECT_EQ(table.limiter->evict_stale_entries_now(), 1u);
    EXPECT_EQ(table.limiter->tracked_client_count(), 9u);
    EXPECT_EQ(Peer::stale(*table.limiter), 0u);
}

// A sweep that could not finish in its bound goes on at the next request, below the 90 % mark too: 100 000 tracked, all
// elapsed, then request after request -- the table loses the bound at each, and no request reads more.
TEST(RateLimitOrder, ASweepThatCouldNotFinishGoesOnAtTheNextRequest) {
    using namespace rate_limit_order_test;
    Table table;
    table.fill(0, kCap);
    Peer::age_all(*table.limiter, std::chrono::hours(2));
    ASSERT_EQ(Peer::stale(*table.limiter), kCap);
    std::size_t before = table.limiter->tracked_client_count();
    // the first request: its client is new, and admitted once the sweep made room
    EXPECT_LE(table.examined_by("fresh"), 2u);
    EXPECT_EQ(table.limiter->tracked_client_count(), before - 2 + 1);
    before                           = table.limiter->tracked_client_count();
    const std::size_t mark           = kCap * 9 / 10;
    std::size_t       below_the_mark = 0;
    for (int k = 0; k < 5100; ++k) {
        const auto examined = table.examined_by("fresh");
        ASSERT_LE(examined, 2u) << "request " << k;
        const auto now_tracked = table.limiter->tracked_client_count();
        ASSERT_EQ(now_tracked, before - 2) << "request " << k << ": the sweep removes its bound";
        before = now_tracked;
        below_the_mark += now_tracked < mark ? 1 : 0;
    }
    EXPECT_GT(below_the_mark, 50u) << "the sweep went on under the mark";
    EXPECT_EQ(table.limiter->evict_stale_entries_now(), before - 1) << "the explicit sweep removes every elapsed entry left";
    EXPECT_EQ(table.limiter->tracked_client_count(), 1u);
}

// A copy is a limiter of its own: the same tracked entries, an order of its own -- its sweep reads its own entries,
// never the source's -- and it outlives its source.
TEST(RateLimitOrder, ACopyIsALimiterOfItsOwn) {
    using namespace rate_limit_order_test;
    Table source;
    for (const auto *c : {"a", "b", "c"})
        source.request(c);
    Peer::age_all(*source.limiter, std::chrono::hours(2));
    source.request("a"); // a restarts: b is the oldest
    auto copy = std::make_shared<qb::http::RateLimitMiddleware<MockSessionWithIp>>(*source.limiter);
    EXPECT_EQ(copy->tracked_client_count(), 3u);
    Peer::age_all(*copy, std::chrono::hours(4)); // the copy's entries alone
    EXPECT_EQ(copy->evict_stale_entries_now(), 3u) << "the copy's sweep read its own entries";
    EXPECT_EQ(source.limiter->tracked_client_count(), 3u);
    EXPECT_EQ(source.limiter->evict_stale_entries_now(), 2u) << "the source's order is its own: b and c";
    for (const auto *c : {"x", "y"})
        Table(copy).request(c);
    const auto kept = std::make_shared<qb::http::RateLimitMiddleware<MockSessionWithIp>>(*copy);
    copy.reset(); // the source of the second copy is gone
    Table second(kept);
    EXPECT_EQ(second.request("z"), 200);
    Peer::age_all(*kept, std::chrono::hours(2));
    EXPECT_EQ(kept->evict_stale_entries_now(), 3u);
    EXPECT_EQ(kept->tracked_client_count(), 0u);
}

// A moved-from limiter is empty and usable; the one moved to keeps the entries and their order.
TEST(RateLimitOrder, AMovedFromLimiterIsEmptyAndUsable) {
    using namespace rate_limit_order_test;
    Table source;
    for (const auto *c : {"a", "b", "c"})
        source.request(c);
    auto moved = std::make_shared<qb::http::RateLimitMiddleware<MockSessionWithIp>>(std::move(*source.limiter));
    EXPECT_EQ(source.limiter->tracked_client_count(), 0u);
    EXPECT_EQ(source.request("d"), 200) << "the moved-from limiter serves a request";
    EXPECT_EQ(source.limiter->tracked_client_count(), 1u);
    EXPECT_EQ(moved->tracked_client_count(), 3u);
    Peer::age_all(*moved, std::chrono::hours(2));
    EXPECT_EQ(moved->evict_stale_entries_now(), 3u);
    auto assigned = std::make_shared<qb::http::RateLimitMiddleware<MockSessionWithIp>>();
    Table(assigned).request("e");
    *assigned = std::move(*source.limiter);
    EXPECT_EQ(assigned->tracked_client_count(), 1u) << "d alone: what the limiter held is released";
    EXPECT_EQ(source.limiter->tracked_client_count(), 0u);
    EXPECT_EQ(source.request("f"), 200);
}

// Assigning a copy over a limiter that held entries releases them; the copy's order is its own.
TEST(RateLimitOrder, AssigningOverALimiterReleasesWhatItHeld) {
    using namespace rate_limit_order_test;
    Table source;
    for (const auto *c : {"a", "b"})
        source.request(c);
    auto target = std::make_shared<qb::http::RateLimitMiddleware<MockSessionWithIp>>();
    for (const auto *c : {"x", "y", "z"})
        Table(target).request(c);
    *target = *source.limiter;
    EXPECT_EQ(target->tracked_client_count(), 2u);
    Peer::age_all(*target, std::chrono::hours(2));
    EXPECT_EQ(target->evict_stale_entries_now(), 2u) << "the assigned copy's sweep reads its own entries";
    EXPECT_EQ(source.limiter->tracked_client_count(), 2u);
    EXPECT_EQ(source.limiter->evict_stale_entries_now(), 0u);
    Table again(target);
    EXPECT_EQ(again.request("x"), 200);
    EXPECT_EQ(std::string(again.last.header("X-RateLimit-Remaining")), std::to_string(1000000 - 1)) << "x was released: a new window";
}

// The order's invariant, after EACH of a few thousand operations drawn from a fixed seed over a small set of clients,
// under a window short enough that real time makes entries stale during the run: requests of new and tracked clients,
// reset_client, reset_all_clients, evict_stale_entries_now, a copy that replaces the limiter under test, a move, a copy
// assignment and a move assignment -- read on the limiter under test and on the one a copy, a move or an assignment
// left. The verdict is the invariant alone, never a count the timing decides (Huly QB-1288).
TEST(RateLimitOrder, TheOrderHoldsItsInvariantAfterEachOperation) {
    using namespace rate_limit_order_test;
    using Limiter                      = qb::http::RateLimitMiddleware<MockSessionWithIp>;
    constexpr std::uint32_t kSeed      = 20261215;
    constexpr int           kOps       = 4000;
    constexpr int           kClients   = 24;
    const auto              options    = qb::http::RateLimitOptions().max_requests(3).window(std::chrono::microseconds(500));
    auto                    under_test = std::make_shared<Limiter>(options);
    auto                    other      = std::make_shared<Limiter>(options);
    auto                    table      = std::make_unique<Table>(under_test);
    std::mt19937            rng(kSeed);
    const auto              client = [&rng] {
        return "k" + std::to_string(std::uniform_int_distribution<int>(0, kClients - 1)(rng));
    };
    const auto feed_other = [&] {
        Table side(other);
        for (int n = std::uniform_int_distribution<int>(0, 3)(rng); n > 0; --n)
            (void) side.request(client());
    };
    const auto check = [](Limiter const &limiter, int op, char const *what, char const *which) {
        const auto broken = Peer::invariant(limiter);
        EXPECT_EQ(broken, "") << "after operation " << op << " (" << what << "), on " << which;
        return broken.empty();
    };
    std::size_t done[9] = {}, evicted = 0; // evicted: printed only, real time decides it
    for (int op = 0; op < kOps; ++op) {
        const int pick = std::uniform_int_distribution<int>(0, 99)(rng);
        bool      ok   = true;
        if (pick < 50) {
            (void) table->request(client()); // a new client's request, or a tracked one's
            ok = check(*under_test, op, "request", "the limiter under test");
            ++done[0];
        } else if (pick < 60) {
            under_test->reset_client(client());
            ok = check(*under_test, op, "reset_client", "the limiter under test");
            ++done[1];
        } else if (pick < 62) {
            under_test->reset_all_clients();
            ok = check(*under_test, op, "reset_all_clients", "the limiter under test");
            ++done[2];
        } else if (pick < 70) {
            evicted += under_test->evict_stale_entries_now();
            ok = check(*under_test, op, "evict_stale_entries_now", "the limiter under test");
            ++done[3];
        } else if (pick < 78) {
            auto copy  = std::make_shared<Limiter>(*under_test);
            ok         = check(*copy, op, "copy", "the copy") && check(*under_test, op, "copy", "its source");
            under_test = std::move(copy); // the copy replaces the limiter under test; its source goes
            table      = std::make_unique<Table>(under_test);
            ++done[4];
        } else if (pick < 85) {
            auto moved = std::make_shared<Limiter>(std::move(*under_test));
            ok         = check(*moved, op, "move", "the limiter moved to") && check(*under_test, op, "move", "the moved-from limiter");
            under_test = std::move(moved);
            table      = std::make_unique<Table>(under_test);
            ++done[5];
        } else if (pick < 93) {
            feed_other();
            *other = *under_test;
            ok     = check(*other, op, "copy assignment", "the limiter assigned to") && check(*under_test, op, "copy assignment", "its source");
            std::swap(under_test, other);
            table = std::make_unique<Table>(under_test);
            ++done[6];
        } else {
            feed_other();
            *other = std::move(*under_test);
            ok     = check(*other, op, "move assignment", "the limiter assigned to")
                     && check(*under_test, op, "move assignment", "the moved-from limiter");
            std::swap(under_test, other);
            table = std::make_unique<Table>(under_test);
            ++done[7];
        }
        if (!ok)
            return; // the first break is the verdict: what follows would read through it
        ++done[8];
    }
    EXPECT_EQ(done[8], static_cast<std::size_t>(kOps));
    std::printf("[order] seed %u, %d operations: %zu requests, %zu reset_client, %zu reset_all_clients, %zu evict_stale_entries_now, "
                "%zu copies, %zu moves, %zu copy assignments, %zu move assignments; %zu stale entries evicted\n",
                kSeed, kOps, done[0], done[1], done[2], done[3], done[4], done[5], done[6], done[7], evicted);
}
