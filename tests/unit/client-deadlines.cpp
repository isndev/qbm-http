// Client deadlines on a stepped loop. The peers deliver a timer event that was already due.
#include <chrono>
#include <memory>
#include <utility>
#include <vector>
#include <gtest/gtest.h>
#include <qbm/http/1.1/client.h>
#include <qbm/http/2/client.h>
#if defined(QBM_HTTP_HAS_HTTP3)
#include <qbm/http/3/client.h>
#endif

using namespace std::chrono_literals;

namespace qb::http1 {
struct ClientTestPeer {
    struct Connection final : Client::connection_base {
        int          sent = 0;
        qb::duration armed{};
        void
        connect(qb::io::uri const &, qb::duration, bool) override {}
        void
        disconnect() override {}
        void
        stop_request_timer() noexcept override {
            armed = 0s;
        }
        void
        send(qb::http::Request, qb::duration limit) override {
            ++sent;
            armed = limit;
        }
        bool
        is_open() const noexcept override {
            return true;
        }
    };

    static void
    count_responses(Client &client) {
        client._connection   = std::make_unique<Connection>();
        client._is_connected = true;
        int answers          = 0;
        for (bool local : {false, true}) {
            ASSERT_TRUE(client.push_request(qb::http::Request{qb::io::uri("/one")}, [&, local](auto result) {
                ++answers;
                EXPECT_EQ(result.status().code(), 502);
                const auto [total, success, failed] = client.get_stats();
                EXPECT_EQ(total, local ? 2u : 1u);
                EXPECT_EQ(success, 1u);
                EXPECT_EQ(failed, local ? 1u : 0u);
            }));
            qb::http::Response response;
            response.keep_alive = true;
            response.status()   = qb::http::status::BAD_GATEWAY;
            if (local)
                response.failure = make_error_code(qb::http::client_errc::protocol);
            client.handle_response(std::move(response));
        }
        EXPECT_EQ(answers, 2);
        client.disconnect();
    }

    static void
    queued(Client &client, qb::duration waited) {
        client.set_request_timeout(10s);
        client._is_connecting = true;
        int status            = 0;
        ASSERT_TRUE(client.push_request(qb::http::Request{qb::io::uri("/one")}, [&](auto response) { status = response.status().code(); }));
        client._pending_requests.first()->created_at -= waited;
        auto  connection   = std::make_unique<Connection>();
        auto *wire         = connection.get();
        client._connection = std::move(connection);
        client.handle_connection_success();
        if (waited >= 10s) {
            EXPECT_EQ(status, 408);
            EXPECT_EQ(wire->sent, 0);
        } else {
            ASSERT_EQ(wire->sent, 1);
            EXPECT_GT(wire->armed, 0s);
            EXPECT_LE(wire->armed, 10s - waited);
            client._active_request->created_at -= 10s;
            client.handle_response(qb::http::Response{});
            EXPECT_EQ(status, 504);
        }
        client.disconnect();
    }

    static void
    during_close(Client &client) {
        client._deferred_connection_reset = true;
        client.set_connect_timeout(1ns);
        int                failed  = 0;
        ConnectionCallback closing = [&](bool, const std::string &) {
            auto heard = [&](bool ok, auto const &) {
                if (!ok)
                    ++failed;
            };
            EXPECT_TRUE(client.connect(heard));
            EXPECT_TRUE(client.connect(heard));
            for (int i = 0; i < 32 && failed != 2; ++i)
                qb::io::async::run(EVRUN_NOWAIT);
            EXPECT_EQ(failed, 2);
            EXPECT_FALSE(client._is_connecting);
            if (client._is_connecting)
                client.disconnect();
        };
        client.tell_connect(closing, false, "closing", Client::from::the_loop);
        for (int i = 0; i < 8; ++i)
            qb::io::async::run(EVRUN_NOWAIT);
        EXPECT_EQ(failed, 2);
        EXPECT_FALSE(client._connection);
    }

    static void
    disable(Client &client, qb::duration limit) {
        client._is_connecting = true;
        ASSERT_TRUE(client.push_request(qb::http::Request{qb::io::uri("/one")}, [](auto) {}));
        const auto id = client._pending_requests.first()->request_id;
        ASSERT_TRUE(client._pending_requests.first()->timer);
        client.set_request_timeout(limit);
        EXPECT_FALSE(client._pending_requests.first()->timer);
        client.pending_timed_out(id);
        EXPECT_FALSE(client._pending_requests.empty());

        client._is_connecting            = false;
        client._active_request           = std::make_unique<RequestContext>();
        client._active_request->callback = [](auto) {
        };
        client.handle_timeout();
        EXPECT_TRUE(client._active_request);
    }
};
TEST(Http1Stats, ALocalFailureCountsAsFailedAndAPeerErrorStatusCountsAsSuccessful) {
    qb::io::async::init();
    ClientTestPeer::count_responses(*make_client("http://127.0.0.1:9"));
}
TEST(Http1Deadlines, TimeSpentQueuedReducesTheTimeForTheFinalResponse) {
    qb::io::async::init();
    for (auto waited : {7s, 11s})
        ClientTestPeer::queued(*make_client("http://127.0.0.1:9"), waited);
}
TEST(Http1Deadlines, AConnectAcceptedDuringCloseCanExpireBeforeTheCallbackReturns) {
    qb::io::async::init();
    ClientTestPeer::during_close(*make_client("http://127.0.0.1:9"));
}
TEST(Http1Deadlines, DisablingTheTimeoutProtectsQueuedAndActiveRequestsAtAnOldWake) {
    qb::io::async::init();
    for (const auto limit : {0s, -1s})
        ClientTestPeer::disable(*make_client("http://127.0.0.1:9"), limit);
}
} // namespace qb::http1

namespace qb::http2 {
struct ClientTestPeer {
    static void
    closing(Client &client) {
        client._is_connecting = true;
        int called            = 0;
        client._connection_callbacks.push_back([&](bool, auto const &) {
            ++called;
            throw 1;
        });
        auto request      = std::make_unique<RequestContext>();
        request->callback = [&](auto) {
            ++called;
            throw 2;
        };
        client._pending_requests.push_back(std::move(request));
        EXPECT_NO_THROW(client.disconnect());
        EXPECT_EQ(called, 2);
    }

    static void
    attempt(Client &client, qb::duration policy_limit, bool retry) {
        qb::http::RetryPolicy policy;
        policy.connect_timeout = policy_limit;
        client.enable_auto_reconnect(std::move(policy));
        client.set_connect_timeout(10s);
        client._transport_closing = true;
        if (retry) {
            auto request        = std::make_unique<RequestContext>();
            request->created_at = std::chrono::steady_clock::now();
            request->callback   = [](auto) {
            };
            client._pending_requests.push_back(std::move(request));
            client.fire_scheduled_reconnection();
        } else {
            ASSERT_TRUE(client.connect(nullptr));
        }
        ASSERT_TRUE(client._connect_after_close);
        const auto limit = retry && policy_limit > 0s ? policy_limit : 10s;
        EXPECT_GT(client.getTimeout(), 0s);
        EXPECT_LE(client.getTimeout(), limit);
        const auto start = client._connect_started_at;
        EXPECT_FALSE(client.connect_deadline_expired(start + limit - 1ms));
        EXPECT_TRUE(client.connect_deadline_expired(start + limit));
        client._connect_started_at -= limit;
        client.handle_connection_success();
        EXPECT_FALSE(client.is_connected());
    }

    static void
    disable(Client &client, qb::duration limit) {
        auto request        = std::make_unique<RequestContext>();
        request->created_at = std::chrono::steady_clock::now();
        request->callback   = [](auto) {
        };
        client._pending_requests.push_back(std::move(request));
        client.arm_request_timeout();
        ASSERT_GT(client.getTimeout(), 0s);
        client.set_request_timeout(limit);
        EXPECT_EQ(client.getTimeout(), 0s);
        client.check_request_timeouts();
        EXPECT_FALSE(client._pending_requests.empty());
    }
};
TEST(Http2ClientConnect, AClientWithoutASharedOwnerRefusesAndAnswersOnce) {
    qb::io::async::init();
    int calls = 0;
    {
        Client client(std::string("https://127.0.0.1:9"));
        EXPECT_FALSE(client.connect([&](bool ok, auto const &message) {
            EXPECT_FALSE(ok);
            EXPECT_FALSE(message.empty());
            ++calls;
        }));
        EXPECT_EQ(calls, 1);
        EXPECT_FALSE(client.is_connecting());
        EXPECT_FALSE(client.connect(nullptr));
    }
    EXPECT_EQ(calls, 1);
}
TEST(Http2ClientConnect, TheRefusalCallbackCanDeleteTheClient) {
    qb::io::async::init();
    auto client = std::make_unique<Client>(std::string("https://127.0.0.1:9"));
    EXPECT_FALSE(client->connect([&](bool, auto const &) { client.reset(); }));
    EXPECT_FALSE(client);
}
TEST(Http2ClientPush, AClientWithoutASharedOwnerAnswersARequestAndABatchInsideThePush) {
    qb::io::async::init();
    int  answers = 0;
    auto refused = [&](qb::http::Response const &response) {
        EXPECT_EQ(response.status().code(), 503);
        EXPECT_EQ(response.failure, qb::http::client_errc::unavailable);
        ++answers;
    };
    Client client(std::string("https://127.0.0.1:9"));
    EXPECT_TRUE(client.push_request(qb::http::Request{qb::io::uri("/one")}, refused));
    EXPECT_EQ(answers, 1) << "the request waits for a connection this client never starts";
    std::vector<qb::http::Request> requests;
    requests.emplace_back(qb::io::uri("/two"));
    requests.emplace_back(qb::io::uri("/three"));
    int batches = 0;
    EXPECT_TRUE(client.push_requests(std::move(requests), [&](std::vector<qb::http::Response> responses) {
        ++batches;
        ASSERT_EQ(responses.size(), 2u);
        for (auto const &response : responses)
            refused(response);
    }));
    EXPECT_EQ(batches, 1);
    EXPECT_EQ(answers, 3);
    const auto [total, success, failed] = client.get_stats();
    EXPECT_EQ(total, 3u);
    EXPECT_EQ(success, 0u);
    EXPECT_EQ(failed, 3u);
}
TEST(Http2ClientPush, TheAnswerOfARefusedPushCanDeleteTheClient) {
    qb::io::async::init();
    auto client = std::make_unique<Client>(std::string("https://127.0.0.1:9"));
    EXPECT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/")}, [&](auto) { client.reset(); }));
    EXPECT_FALSE(client);
    client = std::make_unique<Client>(std::string("https://127.0.0.1:9"));
    std::vector<qb::http::Request> requests;
    requests.emplace_back(qb::io::uri("/"));
    EXPECT_TRUE(client->push_requests(std::move(requests), [&](auto) { client.reset(); }));
    EXPECT_FALSE(client);
}
TEST(Http2Deadlines, APositivePolicyLimitBoundsOnlyTheRetryThroughReadiness) {
    qb::io::async::init();
    for (auto limit : {2s, 0s, -1s}) {
        for (bool retry : {true, false})
            ClientTestPeer::attempt(*make_client("https://127.0.0.1:9"), limit, retry);
    }
}
TEST(Http2ClientClose, DisconnectContainsBothConnectAndRequestExceptions) {
    qb::io::async::init();
    ClientTestPeer::closing(*make_client("https://127.0.0.1:9"));
}
TEST(Http2Deadlines, DisablingTheTimeoutRemovesTheRequestDeadline) {
    qb::io::async::init();
    for (const auto limit : {0s, -1s})
        ClientTestPeer::disable(*make_client("https://127.0.0.1:9"), limit);
}
} // namespace qb::http2

#if defined(QBM_HTTP_HAS_HTTP3)
namespace qb::http3 {
struct ClientTestPeer {
    static void
    closing(Client &client) {
        client._is_connecting = true;
        int called            = 0;
        client._connection_callbacks.push_back([&](bool, auto const &) {
            ++called;
            throw 1;
        });
        auto request      = std::make_unique<RequestContext>();
        request->callback = [&](auto) {
            ++called;
            throw 2;
        };
        client._pending_requests.push_back(std::move(request));
        EXPECT_NO_THROW(client.disconnect());
        EXPECT_EQ(called, 2);
    }

    static void
    disable(Client &client, qb::duration limit) {
        auto request        = std::make_unique<RequestContext>();
        request->request_id = 1;
        request->created_at = std::chrono::steady_clock::now();
        request->callback   = [](auto) {
        };
        client.time(*request);
        client._pending_requests.push_back(std::move(request));
        ASSERT_TRUE(client._pending_requests.first()->timer);
        client.set_request_timeout(limit);
        EXPECT_FALSE(client._pending_requests.first()->timer);
        client.request_timed_out(1);
        EXPECT_FALSE(client._pending_requests.empty());
    }
};
TEST(Http3BodyLimit, BothReadersReturnTheSameLimitIncludingZero) {
    qb::io::async::init();
    const auto client = make_client("https://127.0.0.1:9");
    static_assert(noexcept(client->max_body_size()));
    EXPECT_EQ(client->max_body_size(), 64u * 1024 * 1024);
    for (auto bytes : {17u, 0u}) {
        client->set_max_body_size(bytes);
        EXPECT_EQ(client->max_body_size(), bytes);
        EXPECT_EQ(client->max_http3_body_size(), bytes);
    }
}
TEST(Http3ClientClose, DisconnectContainsBothConnectAndRequestExceptions) {
    qb::io::async::init();
    ClientTestPeer::closing(*make_client("https://127.0.0.1:9"));
}
TEST(Http3Deadlines, DisablingTheTimeoutProtectsARequestAtAnOldWake) {
    qb::io::async::init();
    for (const auto limit : {0s, -1s})
        ClientTestPeer::disable(*make_client("https://127.0.0.1:9"), limit);
}
} // namespace qb::http3
#endif

namespace client_deadlines_test {
template <typename Client>
void
an_empty_batch_is_done(std::shared_ptr<Client> const client) {
    int heard = 0;
    EXPECT_TRUE(client->push_requests({}, [&](std::vector<qb::http::Response> responses) {
        EXPECT_TRUE(responses.empty());
        ++heard;
    }));
    EXPECT_EQ(heard, 1);
    EXPECT_TRUE(client->push_requests({}, nullptr)) << "nothing to send and nobody to tell is no refusal";
    std::vector<qb::http::Request> requests;
    requests.emplace_back(qb::io::uri("/"));
    EXPECT_FALSE(client->push_requests(std::move(requests), nullptr));
}
} // namespace client_deadlines_test

TEST(ClientBatches, AnEmptyBatchIsDoneOnTheThreeClients) {
    qb::io::async::init();
    client_deadlines_test::an_empty_batch_is_done(qb::http1::make_client("http://127.0.0.1:9"));
    client_deadlines_test::an_empty_batch_is_done(qb::http2::make_client("https://127.0.0.1:9"));
#if defined(QBM_HTTP_HAS_HTTP3)
    client_deadlines_test::an_empty_batch_is_done(qb::http3::make_client("https://127.0.0.1:9"));
#endif
}
