/**
 * @file qbm/http/tests/unit/middleware/middleware-rate-limit-window.cpp
 * @brief Wall-clock window-EXPIRY tests for qb::http::RateLimitMiddleware (SLOW).
 *
 * This is the SLOW half of the rate-limit unit suite (the integrator tags it
 * with the `slow` label). It holds exactly the scenarios that require crossing
 * a *real* time window because `RateLimitMiddleware` reads
 * `std::chrono::steady_clock::now()` directly and exposes no injectable clock:
 *
 *   - window recovery: an exhausted client is allowed again after the window
 *     elapses (the post-429 "recover" arc collapsed out of the fast core);
 *   - same-window counting, separated from real-time expiry so no request is
 *     required to arrive before a short scheduler deadline;
 *   - the opportunistic periodic cleanup recovering capacity once short
 *     windows have genuinely elapsed;
 *   - a sub-millisecond window ending at its own length, in the sweep and in
 *     the reset (Huly QB-536).
 *
 * Expiry cases use short windows only with lower-bound sleeps: extra scheduler
 * delay can never make them fail, and a burst that must fit in one is made again
 * when it did not. Same-window cases use a 24-hour window and never sleep.
 *
 * FRAMEWORK FOLLOW-UP: if `RateLimitMiddleware` gained an injectable `now()`
 * source (e.g. a `Clock` template param or a settable time function), every
 * test in THIS file could move back into the deterministic fast core and this
 * `slow` file could be retired entirely. See this suite's manifest.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <chrono>
#include <string>
#include <thread>
#include <vector>

#include <gtest/gtest.h>

#include <qb/system/parse.h>

#include "../../shared/middleware_test_fixture.h"
#include <qbm/http/middleware/rate_limit.h>

using qb::http::test::MiddlewareTestFixture;

namespace {

[[nodiscard]] std::string
header_value(const qb::http::Response &resp, const std::string &name) {
    return std::string(resp.header(name));
}

} // namespace

namespace rate_limit_window_test {

/// A session whose connection has an address: the client the limiter counts.
struct Session : qb::http::test::MockMiddlewareSession {
    std::string _ip;
    [[nodiscard]] std::string
    ip() const {
        return _ip;
    }
};

} // namespace rate_limit_window_test

/**
 * @brief Slow rate-limit fixture: the shared one, with a request sent from an address.
 */
class RateLimitWindowTest : public MiddlewareTestFixture<rate_limit_window_test::Session> {
protected:
    qb::http::Request
    request_for(const std::string &path = "/mw_test", const std::string &client_ip = "") {
        _session->_ip = client_ip;
        return create_request(qb::http::method::GET, path);
    }
};

// The canonical allow -> exhaust -> 429 -> (window elapses) -> allow-again arc.
// This is the single consolidation of the four redundant recovery arcs that
// previously lived in the monolithic file.
TEST_F(RateLimitWindowTest, ClientIsAllowedAgainAfterWindowElapses) {
    constexpr auto             kWindow = std::chrono::milliseconds(80);
    qb::http::RateLimitOptions options;
    options.max_requests(2).window(kWindow);
    auto mw = qb::http::rate_limit_middleware<rate_limit_window_test::Session>(options);

    // Exhaust the window: 2 OK then 1 429. The window is a real one, opened by the first request: a burst that a loaded
    // host stretched past it says nothing, and another client makes the next.
    struct Answer {
        qb::http::Status status;
        std::string      remaining;
    };
    std::string         client;
    std::vector<Answer> burst;
    bool                inside_the_window = false;
    for (int attempt = 0; attempt < 100 && !inside_the_window; ++attempt) {
        client = "client_W" + std::to_string(attempt);
        burst.clear();
        const auto before = std::chrono::steady_clock::now();
        for (int i = 0; i < 3; ++i) {
            configure_router_and_run(mw, request_for("/mw_test", client));
            burst.push_back({_session->_response.status(), header_value(_session->_response, "X-RateLimit-Remaining")});
        }
        inside_the_window = std::chrono::steady_clock::now() - before < kWindow;
    }
    ASSERT_TRUE(inside_the_window) << "no burst of three requests fitted in the window";
    EXPECT_EQ(burst[0].status, qb::http::status::OK);
    EXPECT_EQ(burst[0].remaining, "1");
    EXPECT_EQ(burst[1].status, qb::http::status::OK);
    EXPECT_EQ(burst[1].remaining, "0");
    EXPECT_EQ(burst[2].status, qb::http::status::TOO_MANY_REQUESTS);

    // Let the window fully elapse (generous 2x margin), then the next request
    // starts a fresh window and is allowed again.
    std::this_thread::sleep_for(kWindow * 2);

    configure_router_and_run(mw, request_for("/mw_test", client));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_TRUE(_session->_final_handler_called);
    EXPECT_EQ(header_value(_session->_response, "X-RateLimit-Remaining"), "1");

    // Reset seconds on a fresh window is bounded by the (sub-second) window.
    const long long reset = qb::to_number<long long>(header_value(_session->_response, "X-RateLimit-Reset")).value();
    EXPECT_GE(reset, 0);
    EXPECT_LE(reset, 1);
}

// Requests within the same window share the counter. Expiry is proved by the
// preceding lower-bound-only test, so this case has no short upper deadline.
TEST_F(RateLimitWindowTest, RequestsWithinOneWindowShareCounter) {
    constexpr auto             kWindow = std::chrono::hours(24);
    qb::http::RateLimitOptions options;
    options.max_requests(2).window(kWindow);
    auto mw = qb::http::rate_limit_middleware<rate_limit_window_test::Session>(options);

    // Request 1 (start of window) -> OK, Remaining 1.
    configure_router_and_run(mw, request_for("/mw_test", "straddle"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(header_value(_session->_response, "X-RateLimit-Remaining"), "1");

    // Request 2 -> still in the deliberately long window.
    configure_router_and_run(mw, request_for("/mw_test", "straddle"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(header_value(_session->_response, "X-RateLimit-Remaining"), "0");

    // Request 3 within the same window -> 429.
    configure_router_and_run(mw, request_for("/mw_test", "straddle"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::TOO_MANY_REQUESTS);
}

// A flood of short-lived clients must not permanently consume tracking
// slots. After their (short) windows elapse, an on-demand sweep reclaims every
// slot. This requires a real elapsed window, hence it lives here.
TEST_F(RateLimitWindowTest, OpportunisticCleanupRecoversCapacityAfterWindowElapses) {
    constexpr auto             kWindow = std::chrono::milliseconds(60);
    qb::http::RateLimitOptions options;
    options.max_requests(1).window(kWindow);
    auto mw = qb::http::rate_limit_middleware<rate_limit_window_test::Session>(options);

    constexpr int kBurst = 20;
    for (int i = 0; i < kBurst; ++i) {
        configure_router_and_run(mw, request_for("/mw_test", "burst_" + std::to_string(i)));
        EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    }
    EXPECT_EQ(mw->tracked_client_count(), static_cast<std::size_t>(kBurst));

    // Every window has now elapsed (generous margin); the sweep reclaims all.
    std::this_thread::sleep_for(kWindow * 2);
    const auto evicted = mw->evict_stale_entries_now();
    EXPECT_EQ(evicted, static_cast<std::size_t>(kBurst));
    EXPECT_EQ(mw->tracked_client_count(), 0U);
}

// A window shorter than a millisecond is a window of its own length (Huly QB-536): the elapsed
// time is compared in the clock's units, never truncated to whole milliseconds first. Each
// phase waits past 1.5 windows on the steady clock itself, a LOWER bound only; a truncating
// comparison reads every elapsed time under 1 ms as 0 ms and so never sees such a window end,
// neither in the sweep nor in the reset. Spinning on the clock, not sleep_for: a sleep rounds up
// to the platform tick (about a millisecond on Windows) and would hide exactly that truncation.
TEST_F(RateLimitWindowTest, SubMillisecondWindowElapsesAtItsOwnLength) {
    using clock               = std::chrono::steady_clock;
    constexpr auto kWindow    = std::chrono::microseconds(100);
    const auto     spin_until = [](clock::time_point deadline) {
        while (clock::now() < deadline) {
        }
    };
    qb::http::RateLimitOptions options;
    options.max_requests(1).window(kWindow);
    auto mw = qb::http::rate_limit_middleware<rate_limit_window_test::Session>(options);

    // Eviction: an entry whose sub-millisecond window has passed is stale.
    configure_router_and_run(mw, request_for("/mw_test", "sub_ms"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    spin_until(clock::now() + kWindow * 3 / 2);
    EXPECT_EQ(mw->evict_stale_entries_now(), 1U) << "a 100 us window that has elapsed must make its entry stale";
    EXPECT_EQ(mw->tracked_client_count(), 0U);

    // Reset: the exhausted client starts a fresh window once its sub-millisecond window has passed.
    configure_router_and_run(mw, request_for("/mw_test", "sub_ms"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    spin_until(clock::now() + kWindow * 3 / 2);
    configure_router_and_run(mw, request_for("/mw_test", "sub_ms"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK) << "a 100 us window that has elapsed must reset the counter";
    EXPECT_EQ(header_value(_session->_response, "X-RateLimit-Remaining"), "0");
}

// An immediate sweep keeps a fresh client and its counter. Stale eviction is
// covered above with only a lower-bound sleep; separating the two removes the
// former requirement that a fresh request beat an 80 ms scheduler deadline.
TEST_F(RateLimitWindowTest, ImmediateSweepKeepsFreshClientAndCounter) {
    constexpr auto             kWindow = std::chrono::hours(24);
    qb::http::RateLimitOptions options;
    options.max_requests(3).window(kWindow);
    auto mw = qb::http::rate_limit_middleware<rate_limit_window_test::Session>(options);

    // Active client: hit immediately before the sweep.
    configure_router_and_run(mw, request_for("/mw_test", "active"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);

    const auto evicted = mw->evict_stale_entries_now();
    EXPECT_EQ(evicted, 0U);
    EXPECT_EQ(mw->tracked_client_count(), 1U);

    // The survivor keeps its counter: next request sees remaining = 1 (3 - 2).
    configure_router_and_run(mw, request_for("/mw_test", "active"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(header_value(_session->_response, "X-RateLimit-Remaining"), "1");
}
