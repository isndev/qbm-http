/**
 * @file qbm/http/tests/system/http1/http1-extraction.cpp
 * @brief An HTTP/1.1 session extracted from its server runs its extraction handler (Huly QB-1182).
 *
 * `extractSession()` hands a session's socket to another owner -- a WebSocket upgrade, an ownership transfer -- and the
 * HTTP/1.1 session's `on(event::extracted)` is what makes that safe: it stops the session's watcher, so the event loop no
 * longer reports the socket to a session that gave it away, and cancels the context it was answering (a no-op after
 * `suppress_response()`). io_handler runs that handler only when its probe, `qb::has_on<Session, event::extracted>`,
 * sees it on the CONCRETE session type -- and the handler was private, befriended only for the internal base: no
 * extraction of any HTTP/1.1 session ran it. A session class that declares an `on()` of its own hides the base's
 * handler from the probe as well (C++ name hiding); the server's extractSession() runs it for that one.
 *
 * Both shapes are driven here on one thread: a server and a raw client socket on the test's own event loop, a request
 * whose handler holds its context, then `extractSession()`. Each case asserts the behaviour, not the trait: the context
 * is cancelled, the session's watcher is stopped -- and, for the session with a disconnection hook, that bytes the peer
 * sends afterwards reach no handler of the stale session (with its watcher still on the socket, the session reads its
 * moved-out transport, fails, and is torn down: its hook counts the disconnection).
 *
 * `Http1CancelReentry` (Huly QB-1246): a lifecycle hook extracts its session while that session is calling into its
 * context -- a response's POST_RESPONSE_SEND, a cancellation on a disconnection, during a streamed response, under an
 * extraction, under a producer's abort. The context is destroyed after its own call, never under it.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <chrono>
#include <deque>
#include <memory>
#include <string>
#include <string_view>
#include <thread>
#include <utility>

#include <gtest/gtest.h>

#include <qbm/http/http.h>

#include <qb/io/tcp/socket.h>

using namespace std::chrono_literals;

namespace http1_extraction_test {

/// The context of the request the server holds, and what the stale session saw.
inline std::shared_ptr<void> g_held;
inline int                   g_hook_disconnects = 0;

template <typename Session>
class ExtractServer;

/// A user session that declares no `on()`: the base's handlers are what the probes find.
class PlainSession : public qb::http::use<PlainSession>::session<ExtractServer<PlainSession>> {
public:
    explicit PlainSession(ExtractServer<PlainSession> &server)
        : session(server) {}

    /// Whether the session's I/O watcher is still registered with the event loop (the io base's: the inactivity timer
    /// has a watcher of its own).
    [[nodiscard]] bool
    watching() const noexcept {
        return this->base_io_t::_async_event.is_active();
    }
};

/// A user session with the disconnection hook the HTTP/1.1 session forwards: an `on()` of its own, which hides every
/// `on()` of the base from a probe on this type.
class HookedSession : public qb::http::use<HookedSession>::session<ExtractServer<HookedSession>> {
public:
    explicit HookedSession(ExtractServer<HookedSession> &server)
        : session(server) {}

    void
    on(qb::http::event::disconnected &&) {
        ++g_hook_disconnects;
    }

    [[nodiscard]] bool
    watching() const noexcept {
        return this->base_io_t::_async_event.is_active();
    }
};

template <typename Session>
class ExtractServer : public qb::http::use<ExtractServer<Session>>::template server<Session> {
public:
    ExtractServer() {
        this->router().get("/hold", [](std::shared_ptr<qb::http::Context<Session>> ctx) { g_held = ctx; }); // never answered
        this->router().compile();
    }
};

template <typename Pred>
bool
pump_until(Pred &&pred, std::chrono::milliseconds budget = 30s) {
    const auto deadline = std::chrono::steady_clock::now() + budget;
    while (!pred()) {
        if (std::chrono::steady_clock::now() >= deadline)
            return false;
        qb::io::async::run(EVRUN_NOWAIT);
        std::this_thread::sleep_for(1ms);
    }
    return true;
}

template <typename Session>
void
expect_extraction_runs_the_handler(bool expect_hook_silent) {
    using Ctx = qb::http::Context<Session>;
    qb::io::async::init();
    g_held.reset();
    g_hook_disconnects = 0;
    {
        ExtractServer<Session> server;
        ASSERT_EQ(server.transport().listen_v4(0, "127.0.0.1"), 0);
        server.start();
        const auto port = server.transport().local_endpoint().port();

        qb::io::tcp::socket client;
        ASSERT_EQ(client.connect_v4("127.0.0.1", port), 0); // the kernel completes it from the listen backlog
        constexpr std::string_view request = "GET /hold HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        ASSERT_EQ(client.write(request.data(), request.size()), static_cast<int>(request.size()));
        ASSERT_TRUE(pump_until([] { return g_held != nullptr; })) << "the request never reached its handler";

        auto ctx     = std::static_pointer_cast<Ctx>(g_held);
        auto session = ctx->session();
        ASSERT_NE(session, nullptr);
        ASSERT_TRUE(session->watching());
        ASSERT_FALSE(ctx->is_cancelled());

        auto [io, ok] = server.extractSession(session->id());
        ASSERT_TRUE(ok);
        EXPECT_TRUE(server.sessions().empty());
        EXPECT_TRUE(ctx->is_cancelled()) << "the extraction did not cancel the context its session was answering";
        EXPECT_EQ(ctx->cancellation_reason(), "Session extracted");
        EXPECT_FALSE(session->watching()) << "the session still watches a socket it gave away";

        // The peer writes on: the bytes are the new owner's. Once they are readable, the loop runs before anyone reads
        // them -- a watcher still on the socket would report them to the old session, which reads its moved-out
        // transport, fails and is torn down.
        constexpr std::string_view more = "GET /hold HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        ASSERT_EQ(client.write(more.data(), more.size()), static_cast<int>(more.size()));
        ASSERT_GT(qb::io::socket::handle_read_ready(io.native_handle(), std::chrono::seconds(30)), 0)
            << "the extracted socket never became readable";
        for (int pass = 0; pass < 20; ++pass)
            qb::io::async::run(EVRUN_NOWAIT);
        char buffer[256];
        int  got = 0;
        ASSERT_TRUE(pump_until([&] {
            const int n = io.read(buffer + got, sizeof(buffer) - static_cast<std::size_t>(got));
            if (n > 0)
                got += n;
            return got >= static_cast<int>(more.size());
        })) << "what the peer sent did not reach the extracted socket whole";
        if (expect_hook_silent) {
            EXPECT_EQ(g_hook_disconnects, 0) << "the stale session handled an event on the socket it gave away";
        }

        io.close();
        client.close();
        g_held.reset();
    }
    qb::io::async::listener::current.clear();
}

} // namespace http1_extraction_test

TEST(Http1Extraction, AnExtractedSessionCancelsItsContextAndStopsWatching) {
    http1_extraction_test::expect_extraction_runs_the_handler<http1_extraction_test::PlainSession>(false);
}

TEST(Http1Extraction, ASessionDeclaringItsOwnOnIsExtractedTheSameWay) {
    http1_extraction_test::expect_extraction_runs_the_handler<http1_extraction_test::HookedSession>(true);
}

// A hook that extracts its session while that session is calling into its context (Huly QB-1246; the HTTP/2 server's
// shape, found by the fail-wait battery, looked for here). The context's cancellation and its response's
// POST_RESPONSE_SEND run the application's hooks; an ownership transfer from such a hook runs the session's
// on(extracted), which resets the session's reference to that context. The session was calling the context through
// that same reference: when it was the context's only owner -- a handler that kept nothing, a streamed response, whose
// producer holds the stream and not the context -- the context was destroyed under its own cancel() or hook. Each case
// reads that from the context's REQUEST_COMPLETE, which its destructor runs: it must not run while the hook that
// extracted the session is still running. (AddressSanitizer sees the response's case alone: a weak reference -- the
// stream's, a test's -- keeps the storage of a make_shared object after its destruction.) One case per caller: the
// context is cancelled once and destroyed after its own call, the session is handed out once, and the server goes on
// serving on the same loop.
namespace http1_reentry_test {

using http1_extraction_test::pump_until;

/// What a run observes: the run's own (every case starts afresh).
struct Seen {
    int cancelled = 0; ///< contexts whose cancellation ran the hook
    int answered  = 0; ///< responses whose POST_RESPONSE_SEND ran the hook
    int routed    = 0; ///< requests for /answer that reached their handler
    int handed    = 0; ///< extractions that found the session
    int missed    = 0; ///< extractions that did not
    int destroyed = 0; ///< contexts whose destructor ran REQUEST_COMPLETE
    int under     = 0; ///< ...while the hook that extracted their session was still running
    int held      = 0; ///< /weak requests that reached their handler
};
inline Seen                  g_seen;
inline qb::uuid              g_held_session; ///< the /weak request's session: its handler keeps nothing of the context
inline std::shared_ptr<void> g_stream;       ///< the streamed response's producer handle: the stream, not the context

/// The call into the context under which the hook extracts the session.
enum class Under { cancellation, response };

class ReentryServer;
class ReentrySession : public qb::http::use<ReentrySession>::session<ReentryServer> {
public:
    explicit ReentrySession(ReentryServer &server)
        : session(server) {}
};
class ReentryServer : public qb::http::use<ReentryServer>::server<ReentrySession> {
public:
    using Ctx    = qb::http::Context<ReentrySession>;
    using Stream = qb::http::ResponseStream<ReentrySession>;
    std::deque<ReentrySession::transport_io_type> taken;
    Under                                         under        = Under::cancellation;
    bool                                          extract_once = true;
    ReentryServer() {
        router().get("/weak", [](std::shared_ptr<Ctx> ctx) { // never answered: the session is the context's only owner
            g_held_session = ctx->session()->id();
            ++g_seen.held;
        });
        router().get("/answer", [](std::shared_ptr<Ctx> ctx) {
            ++g_seen.routed;
            ctx->text("answered");
        });
        router().get("/stream", [](std::shared_ptr<Ctx> ctx) { // a head and one piece, then the producer holds on
            ctx->response().status() = qb::http::status::OK;
            auto stream              = ctx->begin_stream();
            ASSERT_NE(stream, nullptr);
            (void) stream->write("piece");
            g_stream = std::move(stream);
        });
        router().add_lifecycle_hook([this](Ctx &context, qb::http::HookPoint point) {
            if (point == qb::http::HookPoint::REQUEST_COMPLETE) { // run by the context's destructor
                ++g_seen.destroyed;
                return;
            }
            if (under == Under::cancellation) {
                if (point != qb::http::HookPoint::POST_HANDLER_EXECUTION || !context.is_cancelled())
                    return;
                context.suppress_response();
                ++g_seen.cancelled;
            } else {
                if (point != qb::http::HookPoint::POST_RESPONSE_SEND)
                    return;
                ++g_seen.answered;
            }
            if (!std::exchange(extract_once, false))
                return;
            const auto session   = context.session();
            const int  destroyed = g_seen.destroyed;
            if (session)
                extract(session->id());
            if (g_seen.destroyed != destroyed) // the context this hook runs for is gone: nothing here may touch it
                ++g_seen.under;
        });
        router().compile();
    }
    void
    extract(qb::uuid const &id) {
        auto transfer = extractSession(id);
        if (!transfer.second) {
            ++g_seen.missed;
            return;
        }
        ++g_seen.handed;
        taken.push_back(std::move(transfer.first));
    }
};

/// A server and a raw client on the test's own loop, the client's request written.
struct Rig {
    ReentryServer       server;
    qb::io::tcp::socket client;

    explicit Rig(Under under) {
        g_seen         = {};
        g_held_session = qb::uuid{};
        g_stream.reset();
        server.under = under;
    }
    ~Rig() {
        client.close();
        g_stream.reset();
    }
    [[nodiscard]] bool
    request(std::string_view path) {
        if (server.transport().listen_v4(0, "127.0.0.1") != 0)
            return false;
        server.start();
        if (client.connect_v4("127.0.0.1", server.transport().local_endpoint().port()) != 0)
            return false;
        const std::string bytes = "GET " + std::string(path) + " HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        return client.write(bytes.data(), bytes.size()) == static_cast<int>(bytes.size());
    }
    /// The server answers a new connection on the same loop: what the extraction left behind did not wedge it.
    void
    expect_serving() {
        qb::io::tcp::socket next;
        ASSERT_EQ(next.connect_v4("127.0.0.1", server.transport().local_endpoint().port()), 0);
        constexpr std::string_view bytes = "GET /answer HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        ASSERT_EQ(next.write(bytes.data(), bytes.size()), static_cast<int>(bytes.size()));
        ASSERT_EQ(next.set_nonblocking(true), 0);
        std::string got;
        EXPECT_TRUE(pump_until([&] {
            char      buffer[512];
            const int n = next.read(buffer, sizeof(buffer));
            if (n > 0)
                got.append(buffer, static_cast<std::size_t>(n));
            return got.find("answered") != std::string::npos;
        })) << "the server did not answer a new connection: "
            << got;
        next.close();
    }
};

/// Every case runs on a fresh loop and leaves none of its state behind.
template <typename Body>
void
on_a_fresh_loop(Body &&body) {
    qb::io::async::init();
    body();
    g_stream.reset();
    qb::io::async::listener::current.clear();
}

} // namespace http1_reentry_test

TEST(Http1CancelReentry, ASessionExtractedByItsResponsesPostSendHookIsHandedOutOnce) {
    using namespace http1_reentry_test;
    on_a_fresh_loop([] {
        Rig rig(Under::response);
        ASSERT_TRUE(rig.request("/answer"));
        // The response delivered, on(eos) runs its POST_RESPONSE_SEND hook, which extracts the session: the session
        // held the context only through the reference its on(extracted) resets.
        ASSERT_TRUE(pump_until([] { return g_seen.handed + g_seen.missed == 1; }));
        EXPECT_EQ(g_seen.answered, 1);
        EXPECT_EQ(g_seen.handed, 1);
        EXPECT_EQ(g_seen.under, 0) << "the context was destroyed under the hook its own call ran";
        rig.expect_serving();
    });
}

TEST(Http1CancelReentry, ASessionExtractedAgainByAHookUnderItsExtractionIsHandedOutOnce) {
    using namespace http1_reentry_test;
    on_a_fresh_loop([] {
        Rig rig(Under::cancellation);
        ASSERT_TRUE(rig.request("/weak"));
        ASSERT_TRUE(pump_until([] { return g_seen.held == 1; })) << "the request never reached its handler";
        ASSERT_FALSE(g_held_session.is_nil());
        // The extraction cancels the context; its hook extracts the session again, and the inner extraction takes it.
        rig.server.extract(g_held_session);
        EXPECT_EQ(g_seen.cancelled, 1);
        EXPECT_EQ(g_seen.handed, 1);
        EXPECT_EQ(g_seen.under, 0) << "the context was destroyed under the hook its own call ran";
        EXPECT_EQ(g_seen.missed, 1);
        EXPECT_EQ(g_seen.destroyed, 1) << "the extracted session kept its context";
        rig.expect_serving();
    });
}

TEST(Http1CancelReentry, ASessionExtractedByAHookUnderItsDisconnectionIsHandedOutOnce) {
    using namespace http1_reentry_test;
    on_a_fresh_loop([] {
        Rig rig(Under::cancellation);
        ASSERT_TRUE(rig.request("/weak"));
        ASSERT_TRUE(pump_until([] { return g_seen.held == 1; })) << "the request never reached its handler";
        rig.client.close(); // the peer leaves under an unanswered request: on(disconnected) cancels its context
        ASSERT_TRUE(pump_until([] { return g_seen.cancelled == 1 && g_seen.handed + g_seen.missed == 1; }));
        EXPECT_EQ(g_seen.handed, 1);
        EXPECT_EQ(g_seen.under, 0) << "the context was destroyed under the hook its own call ran";
        rig.expect_serving();
        EXPECT_EQ(g_seen.cancelled, 1);
    });
}

TEST(Http1CancelReentry, ASessionExtractedByAHookUnderItsDisconnectionDuringAStreamIsHandedOutOnce) {
    using namespace http1_reentry_test;
    on_a_fresh_loop([] {
        Rig rig(Under::cancellation);
        ASSERT_TRUE(rig.request("/stream"));
        ASSERT_TRUE(pump_until([] { return g_stream != nullptr; })) << "the stream never began";
        rig.client.close(); // the peer leaves during the streamed response: on(disconnected) cancels its context
        ASSERT_TRUE(pump_until([] { return g_seen.cancelled == 1 && g_seen.handed + g_seen.missed == 1; }));
        EXPECT_EQ(g_seen.handed, 1);
        EXPECT_EQ(g_seen.under, 0) << "the context was destroyed under the hook its own call ran";
        rig.expect_serving();
        EXPECT_EQ(g_seen.cancelled, 1);
    });
}

TEST(Http1CancelReentry, ASessionExtractedByAHookUnderItsStreamsAbortIsHandedOutOnce) {
    using namespace http1_reentry_test;
    on_a_fresh_loop([] {
        Rig rig(Under::cancellation);
        ASSERT_TRUE(rig.request("/stream"));
        ASSERT_TRUE(pump_until([] { return g_stream != nullptr; })) << "the stream never began";
        // The producer aborts: the session cancels the context, whose hook extracts the session.
        std::static_pointer_cast<ReentryServer::Stream>(g_stream)->abort();
        ASSERT_TRUE(pump_until([] { return g_seen.cancelled == 1 && g_seen.handed + g_seen.missed == 1; }));
        EXPECT_EQ(g_seen.handed, 1);
        EXPECT_EQ(g_seen.under, 0) << "the context was destroyed under the hook its own call ran";
        // The connection is the new owner's: the session that gave it away does not end it. Two hundred passes of the
        // loop, a millisecond apart, read what the peer sees -- the stale session ends it within a pass or two.
        ASSERT_EQ(rig.client.set_nonblocking(true), 0);
        char buffer[512];
        int  passes = 0;
        bool ended  = false;
        ASSERT_TRUE(pump_until([&] {
            const int n = rig.client.read(buffer, sizeof(buffer));
            ended       = ended || n == 0;
            return ended || ++passes == 200;
        }));
        EXPECT_FALSE(ended) << "the connection the session had handed out was ended";
        rig.expect_serving();
    });
}
