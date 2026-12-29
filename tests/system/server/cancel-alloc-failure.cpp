/**
 * @file qbm/http/tests/system/server/cancel-alloc-failure.cpp
 * @brief A cancellation cancels when there is no memory for its reason, on the module's own servers (Huly QB-1284).
 *
 * `cancel()` and what the sessions end a context by are noexcept: an allocation refused there ended the process. Each of
 * the allocations of such a call is refused in turn: the request ends cancelled, its hooks and its observers are told once,
 * and its reason reads whole, or present and empty. The binary replaces the global operator new, so it shares its binary
 * with no other test.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "../../shared/context_server.h"
#include "qb_test_global_allocation.h" // qb's tests/shared: the twenty global allocation forms, replaced

// MSVC's debug STL allocates a container proxy in noexcept moves: an injected failure there terminates in the library.
#if defined(_ITERATOR_DEBUG_LEVEL) && _ITERATOR_DEBUG_LEVEL > 0
#define QBM_CANCEL_ALLOC_SKIP_IN_MSVC_DEBUG() GTEST_SKIP() << "MSVC's debug STL allocates in its noexcept moves"
#else
#define QBM_CANCEL_ALLOC_SKIP_IN_MSVC_DEBUG() static_cast<void>(0)
#endif

namespace cancel_alloc_failure_test {

using namespace qb::http::test::context_server;
using qb::http::HookPoint;

/// 0: every allocation of this thread succeeds. k > 0: the k-th from now throws std::bad_alloc, and the next ones succeed.
thread_local std::size_t t_fail_in = 0;
thread_local bool        t_fired   = false;

template <typename Call>
[[nodiscard]] bool
fired_in(std::size_t const nth, Call const &call) {
    t_fired   = false;
    t_fail_in = nth;
    call();
    t_fail_in = 0;
    return t_fired;
}

/// @p Protocol, met by a client that asks in HTTP/1.1 and resets its connection as it ends: an end told with its error.
template <typename Protocol, typename Socket>
struct ResetBy : Protocol {
    class Client {
        Socket _socket;

    public:
        explicit Client(std::string const &origin) {
            if constexpr (requires { _socket.set_insecure(); })
                _socket.set_insecure();
            static_cast<void>(_socket.n_connect_v4("127.0.0.1", qb::io::uri(origin).u_port()));
            static_cast<void>(_socket.set_nonblocking(true));
        }
        ~Client() {
            struct linger hard{};
            hard.l_onoff  = 1;
            hard.l_linger = 0;
            static_cast<void>(_socket.set_optval(SOL_SOCKET, SO_LINGER, hard));
            _socket.close(QB_SD_NONE);
        }
        template <typename Heard>
        [[nodiscard]] bool
        push_request(qb::http::Request const &request, Heard const &) {
            const auto asked = "GET " + std::string(request.uri().path()) + " HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
            return pump([&] {
                if constexpr (requires { _socket.handshake_complete(); })
                    if (!_socket.handshake_complete()) {
                        static_cast<void>(_socket.handshake_status());
                        return false;
                    }
                return _socket.write(asked.data(), asked.size()) == static_cast<int>(asked.size());
            });
        }
    };
};

#if defined(QBM_HTTP_HAS_HTTP3)
/// An HTTP/3 server whose own handling of what QUIC tells of a peer's end is refused its allocations: the event was told.
struct TellsItsEnds : Http3 {
    struct Server;
    struct Session : qb::http3::use<Session>::session<Server> {
        explicit Session(Server &server)
            : session(server) {}
    };
    struct Server : qb::http3::use<Server>::server<Session> {
        std::size_t refused = 0;     ///< the allocation to refuse, of the next of these events that finds the request
        bool        deaf    = false; ///< hears no STOP_SENDING at its receipt, as where the transport does not tell it

    protected:
        using Base = qb::http3::use<Server>::server<Session>;
        using Base::dispatch;
        void
        dispatch(qb::io::async::quic::event::peer_stop_sending const &ev) override {
            if (!deaf)
                told(ev);
        }
        void
        dispatch(qb::io::async::quic::event::stream_closed const &ev) override {
            told(ev);
        }
        void
        dispatch(qb::io::async::quic::event::connection_closed const &ev) override {
            told(ev);
        }

    private:
        template <typename Event>
        void
        told(Event const &ev) {
            t_fail_in = std::exchange(refused, 0);
            Base::dispatch(ev);
            t_fail_in = 0;
        }
    };
    static std::string
    listen(Server &server) {
        const auto origin = "https://127.0.0.1:" + std::to_string(qb::http::test::ephemeral_udp_port());
        EXPECT_TRUE(server.listen(qb::io::uri(origin), qb::http::test::ssl_cert_path(), qb::http::test::ssl_key_path()));
        return origin;
    }
};
#endif

template <typename Protocol>
class CancelAllocFailure : public ::testing::Test {
protected:
    using Session = typename Protocol::Session;
    using Ctx     = qb::http::Context<Session>;

    int                                        ends = 0, told = 0;
    std::uint64_t                              request = 0; ///< its id in the client, of one that names its requests
    std::unique_ptr<typename Protocol::Server> server;
    std::shared_ptr<typename Protocol::Client> client;
    std::shared_ptr<Ctx>                       kept;

    struct Observer : qb::http::IRequestObserver<Session> {
        int &told;
        explicit Observer(int &count)
            : told(count) {}
        void
        on_request(Ctx const &) noexcept override {}
        void
        on_response(Ctx const &, qb::http::RequestEnd const &) noexcept override {
            ++told;
        }
    };

    void
    SetUp() override {
        qb::io::async::init();
        ASSERT_TRUE(qb::http::test::certs_available());
    }
    void
    TearDown() override {
        kept.reset();
        client.reset();
        server.reset();
        for (int turn = 0; turn < 20; ++turn)
            qb::io::async::run(EVRUN_NOWAIT);
    }

    /// Runs @p call on the context of a request in flight, once for each allocation it makes, that one refused. The reason
    /// then read is @p words: the program's own text is a copy, empty where its memory was refused; the library's never is.
    template <typename Call>
    void
    each_allocation_refused(std::string_view const words, Call const &call, bool const copied = false) {
        int unread = 0;
        for (std::size_t nth = 1;; ++nth) {
            ASSERT_LT(nth, 500u) << "no end to the allocations of one call";
            SCOPED_TRACE("allocation " + std::to_string(nth));
            ends = told = 0;
            server      = std::make_unique<typename Protocol::Server>();
            server->router().get("/hold", [this](std::shared_ptr<Ctx> ctx) {
                ctx->add_lifecycle_hook([this](Ctx &, HookPoint const point) { ends += point == HookPoint::REQUEST_COMPLETE; });
                kept = std::move(ctx);
            });
            server->router().add_observer(std::make_shared<Observer>(told));
            server->router().compile();
            const auto origin = Protocol::listen(*server);
            client            = std::make_shared<typename Protocol::Client>(origin);
            if constexpr (requires { client->set_verify_peer(false); })
                client->set_verify_peer(false);
            qb::http::Request hold{qb::http::method::GET, qb::io::uri(origin + "/hold")};
            if constexpr (requires { client->push_request_with_id(std::move(hold), [](qb::http::Response const &) {}); }) {
                request = client->push_request_with_id(std::move(hold), [](qb::http::Response const &) {});
                ASSERT_NE(request, 0u);
            } else {
                ASSERT_TRUE(client->push_request(std::move(hold), [](qb::http::Response const &) {}));
            }
            ASSERT_TRUE(pump([this] { return kept != nullptr; }));
            for (int turn = 0; turn < 20; ++turn)
                qb::io::async::run(EVRUN_NOWAIT); // the route has returned: the session holds its context

            const auto ctx   = kept;
            const bool fired = fired_in(nth, [&] { call(*ctx); });
            EXPECT_TRUE(ctx->is_cancelled());
            EXPECT_TRUE(ctx->is_completed());
            EXPECT_EQ(told, 1);
            ASSERT_TRUE(ctx->cancellation_reason().has_value());
            const bool empty = ctx->cancellation_reason()->empty();
            unread += empty;
            if (!(copied && fired && empty)) {
                EXPECT_EQ(*ctx->cancellation_reason(), words);
            }
            if (!fired && copied) {
                EXPECT_GT(unread, 0) << "no allocation refused was the reason's";
            }
            TearDown();
            if (!fired)
                return;
        }
    }
};
TYPED_TEST_SUITE(CancelAllocFailure, Protocols, Names);

} // namespace cancel_alloc_failure_test

bool
qb::test::global_allocation::admit(std::size_t) noexcept {
    using namespace cancel_alloc_failure_test;
    return t_fail_in == 0 || --t_fail_in != 0 || (t_fired = true, false);
}

using namespace cancel_alloc_failure_test;

TYPED_TEST(CancelAllocFailure, ByTheProgram) {
    QBM_CANCEL_ALLOC_SKIP_IN_MSVC_DEBUG();
    const std::string reason(200, 'r');
    this->each_allocation_refused(reason, [&](auto &ctx) { ctx.cancel(reason); }, true);
}

TYPED_TEST(CancelAllocFailure, ByTheAbortOfItsStream) {
    QBM_CANCEL_ALLOC_SKIP_IN_MSVC_DEBUG();
    std::shared_ptr<qb::http::ResponseStream<typename TypeParam::Session>> stream;
    this->each_allocation_refused("Streamed response aborted", [&](auto &ctx) {
        const auto nth = std::exchange(t_fail_in, 0);
        stream         = ctx.begin_stream();
        t_fail_in      = nth;
        stream->abort();
    });
}

// The client leaves, or resets its connection: what the loop makes of the end is refused each of its allocations, to the
// context's end.
using CutShort = ::testing::Types<Http1, Http2, ResetBy<Http1, qb::io::tcp::socket>, ResetBy<Http1OnHttp2, qb::io::tcp::ssl::socket>>;
struct CutShortNames {
    template <typename Protocol>
    static std::string
    GetName(int const which) {
        return std::array<const char *, 4>{"Http1", "Http2", "Http1Reset", "Http1OnHttp2Reset"}[static_cast<std::size_t>(which)];
    }
};
template <typename Protocol>
class CancelAllocFailureAtTheEnd : public CancelAllocFailure<Protocol> {};
TYPED_TEST_SUITE(CancelAllocFailureAtTheEnd, CutShort, CutShortNames);
TYPED_TEST(CancelAllocFailureAtTheEnd, OfItsConnection) {
    QBM_CANCEL_ALLOC_SKIP_IN_MSVC_DEBUG();
    this->each_allocation_refused("Session disconnected", [&](auto &ctx) {
        const auto nth = std::exchange(t_fail_in, 0);
        this->client.reset();
        t_fail_in = nth;
        static_cast<void>(pump([&] { return ctx.is_completed(); }));
    });
}

#if defined(QBM_HTTP_HAS_HTTP3)
// The same of an HTTP/3 connection, and of a request the client gives up: STOP_SENDING and a reset. 3.3.0 allocated nothing
// at the second.
using CancelAllocFailureHttp3 = CancelAllocFailure<TellsItsEnds>;
TEST_F(CancelAllocFailureHttp3, ByTheEndOfItsConnection) {
    QBM_CANCEL_ALLOC_SKIP_IN_MSVC_DEBUG();
    each_allocation_refused("Session disconnected", [&](auto &ctx) {
        server->refused = std::exchange(t_fail_in, 0);
        client.reset();
        static_cast<void>(pump([&] { return ctx.is_completed(); }));
    });
}
TEST_F(CancelAllocFailureHttp3, ByTheEndOfItsStream) {
    QBM_CANCEL_ALLOC_SKIP_IN_MSVC_DEBUG();
    each_allocation_refused("HTTP/3 request stopped by the client", [&](auto &ctx) {
        server->refused = std::exchange(t_fail_in, 0);
        ASSERT_TRUE(client->cancel_request(request));
        static_cast<void>(pump([&] { return ctx.is_completed(); }));
    });
}
// The same where the stream's close is what tells it -- the client's reset read before its stop, or a transport that does
// not tell the stop at its receipt --: one act of the client's, one reason (Huly QB-1367).
TEST_F(CancelAllocFailureHttp3, ByTheEndOfItsStreamWhoseStopIsNotHeard) {
    QBM_CANCEL_ALLOC_SKIP_IN_MSVC_DEBUG();
    each_allocation_refused("HTTP/3 request stopped by the client", [&](auto &ctx) {
        server->refused = std::exchange(t_fail_in, 0);
        server->deaf    = true;
        ASSERT_TRUE(client->cancel_request(request));
        static_cast<void>(pump([&] { return ctx.is_completed(); }));
    });
}
// The program cancels a streamed response by its session: whatever was refused, the stream ends for its client too, at once
// or on a turn that follows (Huly QB-1338).
TEST_F(CancelAllocFailureHttp3, OfAStreamedResponseByItsSession) {
    QBM_CANCEL_ALLOC_SKIP_IN_MSVC_DEBUG();
    constexpr std::size_t                              own = 3; // the client's control and QPACK streams
    const std::string                                  reason(200, 'r');
    std::shared_ptr<qb::http::ResponseStream<Session>> stream;
    each_allocation_refused(
        reason,
        [&](auto &ctx) {
            const auto nth     = std::exchange(t_fail_in, 0);
            const auto session = ctx.session();
            stream             = ctx.begin_stream();
            ASSERT_NE(stream, nullptr);
            static_cast<void>(stream->write("a piece"));
            ASSERT_GT(server->http3_stream_state_count(), own);
            t_fail_in = nth;
            session->cancel_context(reason);
            t_fail_in = 0;
            EXPECT_TRUE(stream->cancelled());
            EXPECT_TRUE(pump([&] { return server->http3_stream_state_count() <= own; })) << "its stream is left open";
        },
        true);
}
#endif
