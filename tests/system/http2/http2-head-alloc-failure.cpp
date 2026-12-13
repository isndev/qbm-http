/**
 * @file qbm/http/tests/system/http2/http2-head-alloc-failure.cpp
 * @brief A streamed response's head whose own work fails to allocate is answered: completed, or reset and cancelled.
 *
 * `Context::begin_stream()` writes the response's head now (the HTTP/2 session's `stream_head()`): HEADERS, without
 * END_STREAM -- with it for a HEAD. Its own work allocates (the context's adoption, the HPACK block, the frame, the
 * stream's entry), and an allocation that failed there left the exception going on with the stream neither reset nor
 * the request cancelled -- the session knew no live stream yet, so nothing it cancelled later reset the stream: the
 * peer waited (Huly QB-1283, review 9, m-5). The session resets the stream (RST_STREAM CANCEL) and cancels the request
 * before the exception goes on; a request that is not cancelled went whole. An allocation that fails before the head --
 * the context's own preparation of it -- left the request with nothing that would ever complete it: it is cancelled
 * there, answered 503 (found by this sweep, review 10).
 *
 * This binary replaces the global operator new with one that can be told to fail the N-th allocation of the thread that
 * arms it, once. The server's handler arms it around `begin_stream()` alone, on the server's own thread, for each N in
 * turn until `begin_stream()` makes no N-th allocation: every allocation of the head fails once. For each, the raw
 * HTTP/2 client on the test thread must be answered -- the response whole when the request was not cancelled, never
 * whole when it was (reset, or its 503) -- and at least one failure must have reached the handler as an
 * exception, or the sweep proves nothing (Huly QB-1283, review 10, E250). GET and HEAD.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <new>
#include <string>

#include <gtest/gtest.h>

#include "../../shared/http2_raw_client.h"
#include "../../shared/loopback_server.h"
#include "../../shared/no_case_ran.h"
#include "../../shared/ssl_test_resource.h"

#include <qbm/http/http.h>

using namespace std::chrono_literals;

namespace http2_head_alloc_failure_test {

/// 0: every allocation of this thread succeeds. k > 0: its k-th allocation from now throws std::bad_alloc, and the next
/// ones succeed. Per thread: the test thread's client never fails.
thread_local std::size_t t_fail_in = 0;
/// The armed allocation was reached, and failed.
thread_local bool t_fired = false;

void
arm(std::size_t const nth) noexcept {
    t_fired   = false;
    t_fail_in = nth;
}

/// Disarms, and tells whether the armed allocation failed.
bool
disarm() noexcept {
    t_fail_in = 0;
    return t_fired;
}

void *
allocate(std::size_t const size) {
    if (t_fail_in != 0 && --t_fail_in == 0) {
        t_fired = true;
        throw std::bad_alloc{};
    }
    if (void *const memory = std::malloc(size == 0 ? 1 : size))
        return memory;
    throw std::bad_alloc{};
}

} // namespace http2_head_alloc_failure_test

// The replaceable allocation functions of the whole program, the nothrow forms included, all over malloc and free (the
// pairing qbm/http/tests/unit/http1/http1-parse-alloc-failure.cpp gives its reasons for). The aligned forms keep the
// runtime's own pair.
void *
operator new(std::size_t size) {
    return http2_head_alloc_failure_test::allocate(size);
}
void *
operator new[](std::size_t size) {
    return http2_head_alloc_failure_test::allocate(size);
}
void *
operator new(std::size_t size, std::nothrow_t const &) noexcept {
    try {
        return http2_head_alloc_failure_test::allocate(size);
    } catch (...) {
        return nullptr;
    }
}
void *
operator new[](std::size_t size, std::nothrow_t const &) noexcept {
    try {
        return http2_head_alloc_failure_test::allocate(size);
    } catch (...) {
        return nullptr;
    }
}
void
operator delete(void *memory, std::nothrow_t const &) noexcept {
    std::free(memory);
}
void
operator delete[](void *memory, std::nothrow_t const &) noexcept {
    std::free(memory);
}
void
operator delete(void *memory) noexcept {
    std::free(memory);
}
void
operator delete[](void *memory) noexcept {
    std::free(memory);
}
void
operator delete(void *memory, std::size_t) noexcept {
    std::free(memory);
}
void
operator delete[](void *memory, std::size_t) noexcept {
    std::free(memory);
}

namespace http2_head_alloc_failure_test {

class HeadServer;

class HeadSession : public qb::http2::use<HeadSession>::session<HeadServer> {
public:
    explicit HeadSession(HeadServer &server)
        : session(server) {}
};

using Ctx    = qb::http::Context<HeadSession>;
using Stream = qb::http::ResponseStream<HeadSession>;

/// What the handler read of its one armed begin_stream(), published to the test thread.
struct Seen {
    std::atomic<std::size_t> armed_at{0}; ///< the allocation of begin_stream() made to fail
    std::atomic<int>         done{0};     ///< the handler ran to its end
    std::atomic<bool>        fired{false};
    std::atomic<bool>        threw{false};
    std::atomic<bool>        cancelled{false};
};
inline Seen g;

class HeadServer : public qb::http2::use<HeadServer>::server<HeadSession> {
public:
    HeadServer() {
        const auto head = [](std::shared_ptr<Ctx> ctx) {
            ctx->response().status() = qb::http::status::OK;
            std::shared_ptr<Stream> stream;
            bool                    threw = false;
            arm(g.armed_at.load());
            try {
                stream = ctx->begin_stream();
            } catch (...) {
                threw = true;
            }
            g.fired     = disarm();
            g.threw     = threw;
            g.cancelled = ctx->is_cancelled();
            if (stream && !stream->cancelled()) { // the head left: the response goes on, whole
                static_cast<void>(stream->write("body"));
                stream->end();
            }
            ++g.done;
        };
        router().get("/head", head);
        router().head("/head", head);
    }
};

class Http2HeadAllocFailureTest : public ::testing::Test {
protected:
    std::uint16_t                                             port{0};
    std::unique_ptr<qb::http::test::ServerThread<HeadServer>> server;

    void
    SetUp() override {
        ASSERT_TRUE(qb::http::test::certs_available()) << "Missing TLS test certificates (" << qb::http::test::ssl_cert_path() << ")";
        const std::string cert = qb::http::test::ssl_cert_path().string();
        const std::string key  = qb::http::test::ssl_key_path().string();
        server                 = std::make_unique<qb::http::test::ServerThread<HeadServer>>([cert, key](HeadServer &srv) -> bool {
            srv.transport().init(qb::io::ssl::Context::server(cert, key).alpn({"h2", "http/1.1"}));
            if (srv.transport().listen_v4(0, "127.0.0.1") != 0)
                return false;
            srv.start();
            return true;
        });
        ASSERT_TRUE(server->ready());
        port = server->port();
        ASSERT_NE(port, 0);
    }

    void
    TearDown() override {
        server.reset();
    }
};

} // namespace http2_head_alloc_failure_test

using http2_head_alloc_failure_test::g;
using http2_head_alloc_failure_test::Http2HeadAllocFailureTest;

/// MSVC's debug STL (`_ITERATOR_DEBUG_LEVEL` above 0) allocates a container proxy in operations the standard makes
/// noexcept -- a std::string's move among them --: a failure injected there terminates inside the library, before any
/// code of the session could answer it (qbm-http-test-unit-http1-parse-alloc-failure skips there for the same reason).
/// MSVC's release and relwithdebinfo builds, and every g++ and clang build, run the sweep.
constexpr bool kStlAllocatesInNoexcept =
#if defined(_ITERATOR_DEBUG_LEVEL) && _ITERATOR_DEBUG_LEVEL > 0
    true;
#else
    false;
#endif

/**
 * @test Every allocation of a streamed response's head that fails leaves the client answered
 * @brief Huly QB-1283, reviews 9 (m-5) and 10 (E250): see the file's header. A request the failure cancelled is reset
 *        (or its connection ended); one it did not cancel goes whole. The sweep runs past the head's last allocation.
 */
TEST_F(Http2HeadAllocFailureTest, EveryAllocationOfAStreamedHeadThatFailsLeavesTheClientAnswered) {
    if (kStlAllocatesInNoexcept)
        GTEST_SKIP() << "MSVC's debug STL allocates a container proxy in noexcept moves: an injected failure there terminates in the library";
    for (const std::string method : {"GET", "HEAD"}) {
        SCOPED_TRACE(method);
        constexpr std::size_t kBound        = 4096;
        std::size_t           thrown        = 0;
        bool                  past_the_head = false;
        for (std::size_t n = 1; n < kBound && !past_the_head; ++n) {
            SCOPED_TRACE("the allocation " + std::to_string(n) + " of begin_stream() fails");
            qb::http::test::Http2RawClient c;
            ASSERT_TRUE(c.connect(port));
            g.armed_at    = n;
            g.done        = 0;
            const auto id = c.request("/head", method);
            ASSERT_NE(id, 0u);
            const auto answered = [&] {
                auto const &s = c.stream(id);
                return s.reset || s.end_stream || c.eof;
            };
            ASSERT_TRUE(c.read_until([&] { return g.done.load() == 1 && answered(); }, 5s))
                << "the client was never answered (fired " << g.fired.load() << ", threw " << g.threw.load() << ", cancelled "
                << g.cancelled.load() << ")";
            past_the_head = !g.fired.load();
            thrown += g.threw.load() ? 1 : 0;
            auto const &s     = c.stream(id);
            const bool  whole = s.end_stream && !s.reset && s.header(":status") == "200";
            if (g.cancelled.load()) // reset, or its 503 when nothing of the response had left
                EXPECT_FALSE(whole) << "a cancelled request was answered whole";
            else
                EXPECT_TRUE(whole && s.body() == (method == "HEAD" ? "" : "body")) << "a request the failure did not cancel did not go whole";
        }
        EXPECT_TRUE(past_the_head) << "the sweep never ran past the head's allocations";
        EXPECT_GT(thrown, 0u) << "no allocation of the head failed into an exception: the sweep proves nothing";
    }
}

// Its own main: a run of which no case ran exits with the code ctest reads as Skipped (tests/shared/no_case_ran.h).
int
main(int argc, char **argv) {
    ::testing::InitGoogleTest(&argc, argv);
    return qb::http::test::no_case_ran_or(RUN_ALL_TESTS());
}
