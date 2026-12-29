// Client deadlines on a stepped loop. The peers deliver a timer event that was already due.
#include <algorithm>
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

namespace client_deadlines_test {
template <class Client>
constexpr bool setters_are_nothrow = noexcept(std::declval<Client &>().set_connect_timeout(qb::duration{}))
                                     && noexcept(std::declval<Client &>().set_request_timeout(qb::duration{}));

static_assert(setters_are_nothrow<qb::http1::Client>);
static_assert(setters_are_nothrow<qb::http2::Client>);
#if defined(QBM_HTTP_HAS_HTTP3)
static_assert(setters_are_nothrow<qb::http3::Client>);
#endif

// Drive the real timer while the connection stays pending. The other cases
// advance the recorded pushes to exercise specific orders without waiting.
template <class Client>
void
real_timer(Client &client) {
    using clock         = std::chrono::steady_clock;
    int               a = 0, b = 0;
    clock::time_point answered{};
    client.set_request_timeout(250ms);
    const auto before = clock::now();
    EXPECT_TRUE(client.push_request(qb::http::Request{qb::io::uri("/a")}, [&](auto r) {
        answered = clock::now();
        a        = r.status().code();
    }));
    client.set_request_timeout(0ms);
    EXPECT_TRUE(client.push_request(qb::http::Request{qb::io::uri("/b")}, [&](auto r) { b = r.status().code(); }));
    while (!a && clock::now() - before < 3s)
        qb::io::async::listener::current.run_once_for(20ms);
    EXPECT_EQ(a, 408);
    EXPECT_EQ(b, 0);
    if (a) {
        EXPECT_GE(answered - before, 250ms);
        EXPECT_LT(answered - before, 3s);
    }
    client.disconnect();
}

// Move the recorded pushes back by eleven seconds. Only the ten-second request is due.
template <class Client, class Step>
void
pair(Client &client, qb::duration first, qb::duration second, Step step) {
    SCOPED_TRACE(::testing::Message() << "first " << first.count() << ", second " << second.count());
    int a = 0, b = 0;
    client.set_request_timeout(first);
    EXPECT_TRUE(client.push_request(qb::http::Request{qb::io::uri("/a")}, [&](auto r) { a = r.status().code(); }));
    client.set_request_timeout(second);
    EXPECT_TRUE(client.push_request(qb::http::Request{qb::io::uri("/b")}, [&](auto r) { b = r.status().code(); }));
    step();
    EXPECT_EQ(a, first == 10s ? 408 : 0);
    EXPECT_EQ(b, second == 10s ? 408 : 0);
    client.disconnect();
}

template <class Client, class Connect, class Expire>
void
awaited(Client &client, Connect connect, Expire expire) {
    client.set_request_timeout(0s);
    // The operation runs at the first await. Change the limit on both sides
    // of that instant. Disconnect also completes the await if the timer fails.
    auto finish = [&] {
        client.set_request_timeout(0s);
        expire();
        client.disconnect();
    };
    auto response = qb::io::async::run_sync([&]() -> qb::io::async::task<qb::http::Response> {
        auto one = client.push_request(qb::http::Request{qb::io::uri("/one")});
        client.set_request_timeout(10s);
        connect();
        qb::io::async::defer(finish);
        co_return co_await one;
    }());
    EXPECT_EQ(response.status().code(), 408);

    auto responses = qb::io::async::run_sync([&]() -> qb::io::async::task<std::vector<qb::http::Response>> {
        std::vector<qb::http::Request> requests;
        requests.emplace_back(qb::io::uri("/two"));
        requests.emplace_back(qb::io::uri("/three"));
        auto batch = client.push_requests(std::move(requests));
        client.set_request_timeout(10s);
        connect();
        qb::io::async::defer(finish);
        co_return co_await batch;
    }());
    ASSERT_EQ(responses.size(), 2u);
    for (auto const &r : responses)
        EXPECT_EQ(r.status().code(), 408);
}
} // namespace client_deadlines_test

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
        client.set_request_timeout(60s);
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
    real_timer(Client &client) {
        client._is_connecting = true;
        client_deadlines_test::real_timer(client);
    }

    static void
    pair(Client &client, qb::duration first, qb::duration second) {
        client._is_connecting = true;
        client_deadlines_test::pair(client, first, second, [&] {
            ASSERT_EQ(client._pending_requests.size(), 2u);
            auto *a = client._pending_requests.first();
            auto *b = client._pending_requests.last();
            EXPECT_EQ(a->timer.has_value(), first > 0s);
            EXPECT_EQ(b->timer.has_value(), second > 0s);
            a->created_at -= 11s;
            b->created_at -= 11s;
            client._connection = std::make_unique<Connection>();
            client.handle_connection_success();
            if (second == 10s && !client._pending_requests.empty())
                client.pending_timed_out(client._pending_requests.first()->request_id);
            ASSERT_TRUE(client._active_request);
            EXPECT_EQ(static_cast<Connection *>(client._connection.get())->armed > 0s, first == 60s);
        });
    }

    static void
    retry(Client &client) {
        int a = 0, b = 0;
        client._is_connected = true;
        client._connection   = std::make_unique<Connection>();
        client.set_request_timeout(10s);
        EXPECT_TRUE(client.push_request(qb::http::Request{qb::io::uri("/a")}, [&](auto r) { a = r.status().code(); }));
        client.set_request_timeout(30s);
        EXPECT_TRUE(client.push_request(qb::http::Request{qb::io::uri("/b")}, [&](auto r) { b = r.status().code(); }));
        client.set_request_timeout(0s);
        client._active_request->created_at -= 11s;
        client.handle_timeout();
        EXPECT_EQ(a, 504);
        EXPECT_TRUE(client._is_connecting);
        EXPECT_EQ(b, 0);
        if (auto *waiting = client._pending_requests.first()) {
            waiting->created_at -= 31s;
            client.pending_timed_out(waiting->request_id);
        }
        EXPECT_EQ(b, 408);
        client.disconnect();
    }

    // Every waiting request is past its limit when the queue is released, and the callback of each pushes another: none runs
    // inside the callback of the one before.
    static void
    released_all_due(Client &client, bool by_a_response) {
        constexpr int queue = 50;
        int           depth = 0, deepest = 0, timed_out = 0;
        const auto    push_again = [&](qb::http::Response const &response) {
            deepest = std::max(deepest, ++depth);
            timed_out += response.status().code() == 408;
            client.set_request_timeout(0s);
            EXPECT_TRUE(client.push_request(qb::http::Request{qb::io::uri("/again")}, [](auto) {}));
            --depth;
        };
        client._connection = std::make_unique<Connection>();
        if (by_a_response) {
            client._is_connected = true;
            client.set_request_timeout(0s);
            ASSERT_TRUE(client.push_request(qb::http::Request{qb::io::uri("/active")}, push_again));
        } else {
            client._is_connecting = true;
        }
        client.set_request_timeout(10s);
        for (int i = 0; i < queue; ++i)
            ASSERT_TRUE(client.push_request(qb::http::Request{qb::io::uri("/waits")}, push_again));
        for (auto *waits = client._pending_requests.first(); waits; waits = waits->waits_behind)
            waits->created_at -= 11s;
        if (by_a_response) {
            qb::http::Response response;
            response.keep_alive = true;
            client.handle_response(std::move(response));
        } else {
            client.handle_connection_success();
        }
        for (int i = 0; i < 8 && timed_out != queue; ++i)
            qb::io::async::run(EVRUN_NOWAIT);
        EXPECT_EQ(timed_out, queue);
        EXPECT_EQ(deepest, 1);
        client.disconnect();
    }

    static void
    awaited(Client &client) {
        client_deadlines_test::awaited(
            client, [&] { client._is_connecting = true; },
            [&] {
                while (auto *ctx = client._pending_requests.first()) {
                    ctx->created_at -= 11s;
                    const auto count = client._pending_requests.size();
                    client.pending_timed_out(ctx->request_id);
                    if (count == client._pending_requests.size())
                        break;
                }
            });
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
TEST(Http1Deadlines, TheLoopStillExpiresTheFirstPushAfterZeroWhileConnecting) {
    qb::io::async::init();
    ClientTestPeer::real_timer(*make_client("http://127.0.0.1:9"));
}
TEST(Http1Deadlines, ALaterUnlimitedPushKeepsTheFirstDeadline) {
    qb::io::async::init();
    for (auto unlimited : {0s, -1s})
        ClientTestPeer::pair(*make_client("http://127.0.0.1:9"), 10s, unlimited);
}
TEST(Http1Deadlines, APositiveLimitLeavesAnUnlimitedRequestAlone) {
    qb::io::async::init();
    for (auto unlimited : {0s, -1s})
        ClientTestPeer::pair(*make_client("http://127.0.0.1:9"), unlimited, 10s);
}
TEST(Http1Deadlines, AShorterLimitExpiresTheSecondRequestFirst) {
    qb::io::async::init();
    ClientTestPeer::pair(*make_client("http://127.0.0.1:9"), 60s, 10s);
}
TEST(Http1Deadlines, TheActiveRequestAndTheQueueKeptForReconnectionKeepTheirLimits) {
    qb::io::async::init();
    ClientTestPeer::retry(*make_client("http://127.0.0.1:9"));
}
TEST(Http1Deadlines, TheSingleAndBatchAwaitersTakeTheirLimitAtTheFirstAwait) {
    qb::io::async::init();
    ClientTestPeer::awaited(*make_client("http://127.0.0.1:9"));
}
TEST(Http1Deadlines, TheCallbacksOfAQueueAllDueDoNotRunInsideOneAnother) {
    qb::io::async::init();
    for (bool by_a_response : {false, true})
        ClientTestPeer::released_all_due(*make_client("http://127.0.0.1:9"), by_a_response);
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
    real_timer(Client &client) {
        client._is_connecting = true;
        client_deadlines_test::real_timer(client);
    }

    static void
    pair(Client &client, qb::duration first, qb::duration second, bool sent) {
        SCOPED_TRACE(sent ? "in flight" : "waiting for retry");
        client._reconnect_scheduled  = true;
        client._reconnect_started_at = std::chrono::steady_clock::now();
        client._reconnect_delay      = 120s;
        const auto before            = std::chrono::steady_clock::now();
        client_deadlines_test::pair(client, first, second, [&] {
            ASSERT_EQ(client._pending_requests.size(), 2u);
            // Give the earlier push a head start so an arm for its instant
            // under the later limit is observably wrong.
            client._pending_requests.first()->created_at -= 5s;
            if (sent) {
                for (auto key : {1u, 3u}) {
                    auto ctx       = client._pending_requests.take_first();
                    ctx->stream_id = key;
                    client._active_requests.hold(key, std::move(ctx));
                }
            }
            client.arm_request_timeout();
            const auto elapsed = std::chrono::steady_clock::now() - before;
            EXPECT_GE(client.getTimeout(), (first == 10s ? 5s : 10s) - elapsed - 1us);
            EXPECT_LE(client.getTimeout(), first == 10s ? 5s : 10s);
            for (auto *p = client._pending_requests.first(); p; p = p->waits_behind)
                p->created_at -= 11s;
            for (auto &entry : client._active_requests)
                entry.second->created_at -= 11s;
            client.check_request_timeouts();
            const auto minimum = (first == 60s ? 44s : 120s);
            EXPECT_GE(client.getTimeout(), minimum - (std::chrono::steady_clock::now() - client._reconnect_started_at) - 1us);
        });
    }

    static void
    mixed(Client &client) {
        client._is_connecting = true;
        int  answers          = 0;
        auto push             = [&](qb::duration timeout) {
            client.set_request_timeout(timeout);
            EXPECT_TRUE(client.push_request(qb::http::Request{qb::io::uri("/")}, [&](auto r) {
                if (r.status().code() == 408)
                    ++answers;
            }));
        };
        auto send = [&](unsigned key) {
            auto ctx       = client._pending_requests.take_first();
            ctx->stream_id = key;
            client._active_requests.hold(key, std::move(ctx));
        };
        auto reads = [&](unsigned expected) {
            auto before = client._step_reads;
            client.arm_request_timeout();
            EXPECT_EQ(client._step_reads.arming - before.arming, expected);
            before = client._step_reads;
            client.check_request_timeouts();
            EXPECT_EQ(client._step_reads.firing - before.firing, expected);
        };
        for (auto timeout : {60s, 10s, 60s, 10s})
            push(timeout);
        send(1);
        send(3);
        reads(4);
        for (auto *p = client._pending_requests.first(); p; p = p->waits_behind)
            p->created_at -= 61s;
        for (auto &entry : client._active_requests)
            entry.second->created_at -= 61s;
        client.check_request_timeouts();
        EXPECT_EQ(answers, 4);
        EXPECT_FALSE(client.has_pending_or_active_work());
        for (int i = 0; i < 32; ++i)
            push(60s);
        send(5);
        send(7);
        reads(2);
        client.disconnect();
    }

    // The limit changes on a client that is never empty (Huly QB-1372): what it reads, once the last request of the other
    // limit has ended, and what a batch reads while two limits are mixed.
    static void
    common_again(Client &client) {
        client._is_connecting = true;
        const auto push       = [&](qb::duration timeout) {
            client.set_request_timeout(timeout);
            EXPECT_TRUE(client.push_request(qb::http::Request{qb::io::uri("/")}, [](auto) {}));
        };
        const auto arming = [&](auto &&step) {
            const auto before = client._step_reads.arming;
            step();
            return client._step_reads.arming - before;
        };
        push(10s);
        push(60s);
        std::vector<qb::http::Request> members(8, qb::http::Request{qb::io::uri("/")});
        EXPECT_EQ(arming([&] { EXPECT_TRUE(client.push_requests(std::move(members), [](auto) {})); }), 10u)
            << "a batch reads the requests once, not once a member";
        for (int i = 0; i < 22; ++i)
            push(60s);
        for (auto *p = client._pending_requests.first(); p; p = p->waits_behind)
            p->created_at -= 11s;
        client.check_request_timeouts(); // the one with ten seconds has ended
        EXPECT_EQ(client._pending_requests.size(), 31u);
        EXPECT_EQ(arming([&] { push(60s); }), 1u) << "one limit is common to all again";
        EXPECT_EQ(arming([&] { push(5s); }), 33u) << "and mixed again with another";
        client.disconnect();
    }

    static void
    callback(Client &client) {
        client._is_connecting = true;
        int expired = 0, fresh = 0;
        client.set_request_timeout(10s);
        for (auto key : {1u, 3u, 5u}) {
            EXPECT_TRUE(client.push_request(qb::http::Request{qb::io::uri("/")}, [&, key](auto r) {
                EXPECT_EQ(r.status().code(), 408);
                ++expired;
                if (key == 1) {
                    client.set_request_timeout(0s);
                    EXPECT_TRUE(client.push_request(qb::http::Request{qb::io::uri("/new")}, [&](auto) { ++fresh; }));
                }
            }));
            client._pending_requests.first()->created_at -= 11s;
            if (key != 5) {
                auto ctx       = client._pending_requests.take_first();
                ctx->stream_id = key;
                client._active_requests.hold(key, std::move(ctx));
            }
        }
        client.check_request_timeouts();
        EXPECT_EQ(expired, 3);
        EXPECT_EQ(fresh, 0);
        EXPECT_EQ(client.getTimeout(), 0s);
        client.disconnect();
    }

    static void
    close_during_timeout() {
        int  sent = 0, queued = 0, closed = 0;
        auto client            = make_client("https://127.0.0.1:9");
        client->_is_connecting = true;
        client->set_request_timeout(10s);
        EXPECT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/sent")}, [&](auto r) {
            sent = r.status().code();
            if (sent == 408) {
                client->disconnect();
                client.reset();
            }
        }));
        auto ctx = client->_pending_requests.take_first();
        ctx->created_at -= 11s;
        ctx->stream_id = 1;
        client->_active_requests.hold(1, std::move(ctx));
        EXPECT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/due")}, [&](auto r) { queued = r.status().code(); }));
        client->_pending_requests.first()->created_at -= 11s;
        client->set_request_timeout(0s);
        EXPECT_TRUE(client->push_request(qb::http::Request{qb::io::uri("/later")}, [&](auto r) { closed = r.status().code(); }));
        // The loop holds the client while it finishes the requests already set aside.
        client->on(qb::io::async::event::timeout{qb::io::async::listener::current.loop()});
        EXPECT_FALSE(client);
        EXPECT_EQ(sent, 408);
        EXPECT_EQ(queued, 408);
        EXPECT_EQ(closed, 503);
    }

    static void
    awaited(Client &client) {
        client_deadlines_test::awaited(
            client, [&] { client._is_connecting = true; },
            [&] {
                for (auto *p = client._pending_requests.first(); p; p = p->waits_behind)
                    p->created_at -= 11s;
                client.check_request_timeouts();
            });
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
TEST(Http2Deadlines, TheLoopStillExpiresTheFirstPushAfterZeroWhileConnecting) {
    qb::io::async::init();
    ClientTestPeer::real_timer(*make_client("https://127.0.0.1:9"));
}
TEST(Http2Deadlines, ALaterUnlimitedPushKeepsTheFirstDeadline) {
    qb::io::async::init();
    for (bool sent : {false, true})
        for (auto unlimited : {0s, -1s})
            ClientTestPeer::pair(*make_client("https://127.0.0.1:9"), 10s, unlimited, sent);
}
TEST(Http2Deadlines, APositiveLimitLeavesAnUnlimitedRequestAlone) {
    qb::io::async::init();
    for (bool sent : {false, true})
        for (auto unlimited : {0s, -1s})
            ClientTestPeer::pair(*make_client("https://127.0.0.1:9"), unlimited, 10s, sent);
}
TEST(Http2Deadlines, AShorterLimitExpiresTheSecondRequestFirst) {
    qb::io::async::init();
    for (bool sent : {false, true})
        ClientTestPeer::pair(*make_client("https://127.0.0.1:9"), 60s, 10s, sent);
}
TEST(Http2Deadlines, MixedLimitsThenAnEmptyClientRestoreTheTwoReads) {
    qb::io::async::init();
    ClientTestPeer::mixed(*make_client("https://127.0.0.1:9"));
}
TEST(Http2Deadlines, TheLastRequestOfAnotherLimitEndsAndOneReadIsEnoughAgain) {
    qb::io::async::init();
    ClientTestPeer::common_again(*make_client("https://127.0.0.1:9"));
}
TEST(Http2Deadlines, AChangeFromTheFirstTimeoutCallbackDoesNotStopTheSweep) {
    qb::io::async::init();
    ClientTestPeer::callback(*make_client("https://127.0.0.1:9"));
}
TEST(Http2Deadlines, ATimeoutCanCloseTheClientAndReleaseItsLastOwnerWhileAnotherRequestIsSetAside) {
    qb::io::async::init();
    ClientTestPeer::close_during_timeout();
}
TEST(Http2Deadlines, TheSingleAndBatchAwaitersTakeTheirLimitAtTheFirstAwait) {
    qb::io::async::init();
    ClientTestPeer::awaited(*make_client("https://127.0.0.1:9"));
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
    real_timer(Client &client) {
        client._is_connecting = true;
        client_deadlines_test::real_timer(client);
    }

    static void
    pair(Client &client, qb::duration first, qb::duration second, bool sent) {
        SCOPED_TRACE(sent ? "in flight" : "waiting for connection");
        client._is_connecting = true;
        client_deadlines_test::pair(client, first, second, [&] {
            ASSERT_EQ(client._pending_requests.size(), 2u);
            auto *a = client._pending_requests.first();
            auto *b = client._pending_requests.last();
            EXPECT_EQ(a->timer.has_value(), first > 0s);
            EXPECT_EQ(b->timer.has_value(), second > 0s);
            const auto aid = a->request_id, bid = b->request_id;
            a->created_at -= 11s;
            b->created_at -= 11s;
            if (sent) {
                for (auto stream : {0u, 4u}) {
                    auto ctx       = client._pending_requests.take(*client._pending_requests.first());
                    ctx->stream_id = stream;
                    client._active_requests.hold(stream, ctx);
                }
            }
            client.request_timed_out(aid);
            client.request_timed_out(bid);
        });
    }

    static void
    retry(Client &client) {
        client._is_connecting = true;
        int answer            = 0;
        client.set_request_timeout(10s);
        EXPECT_TRUE(client.push_request(qb::http::Request{qb::io::uri("/")}, [&](auto r) { answer = r.status().code(); }));
        // next_attempt() retires the first address before it dials the next.
        client.close_failed_transport("HTTP/3 address did not answer");
        client.set_request_timeout(60s);
        auto &ctx = *client._pending_requests.first();
        ctx.created_at -= 11s;
        client.request_timed_out(ctx.request_id);
        EXPECT_EQ(answer, 408);
        client.disconnect();
    }

    static void
    cancel_during_timeout() {
        int        expired = 0, cancelled = 0;
        request_id other       = 0;
        auto       client      = make_client("https://127.0.0.1:9");
        client->_is_connecting = true;
        client->set_request_timeout(10s);
        const auto first = client->push_request_with_id(qb::http::Request{qb::io::uri("/a")}, [&](auto r) {
            expired = r.status().code();
            if (expired == 408) {
                EXPECT_TRUE(client->cancel_request(other));
                client.reset();
            }
        });
        client->set_request_timeout(0s);
        other = client->push_request_with_id(qb::http::Request{qb::io::uri("/b")}, [&](auto r) { cancelled = r.status().code(); });
        client->_pending_requests.first()->created_at -= 11s;
        client->request_timed_out(first);
        EXPECT_FALSE(client);
        EXPECT_EQ(expired, 408);
        EXPECT_EQ(cancelled, 499);
    }

    static void
    late_arm(Client &client) {
        client._is_connecting = true;
        int answer            = 0;
        client.set_request_timeout(10s);
        EXPECT_TRUE(client.push_request(qb::http::Request{qb::io::uri("/")}, [&](auto r) { answer = r.status().code(); }));
        auto &ctx = *client._pending_requests.first();
        ctx.timer.reset();
        ctx.timed = false;
        ctx.created_at -= 7s;
        client.set_request_timeout(60s);
        client.time(ctx);
        EXPECT_TRUE(ctx.timer.has_value());
        if (ctx.timer) {
            EXPECT_GT(ctx.timer->getTimeout(), 0s);
            EXPECT_LE(ctx.timer->getTimeout(), 3s);
        }
        ctx.created_at -= 4s;
        client.request_timed_out(ctx.request_id);
        EXPECT_EQ(answer, 408);
        client.disconnect();
    }

    static void
    awaited(Client &client) {
        client_deadlines_test::awaited(
            client, [&] { client._is_connecting = true; },
            [&] {
                while (auto *ctx = client._pending_requests.first()) {
                    ctx->created_at -= 11s;
                    const auto count = client._pending_requests.size();
                    client.request_timed_out(ctx->request_id);
                    if (count == client._pending_requests.size())
                        break;
                }
            });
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
TEST(Http3Deadlines, TheLoopStillExpiresTheFirstPushAfterZeroWhileConnecting) {
    qb::io::async::init();
    ClientTestPeer::real_timer(*make_client("https://127.0.0.1:9"));
}
TEST(Http3Deadlines, ALaterUnlimitedPushKeepsTheFirstDeadline) {
    qb::io::async::init();
    for (bool sent : {false, true})
        for (auto unlimited : {0s, -1s})
            ClientTestPeer::pair(*make_client("https://127.0.0.1:9"), 10s, unlimited, sent);
}
TEST(Http3Deadlines, APositiveLimitLeavesAnUnlimitedRequestAlone) {
    qb::io::async::init();
    for (bool sent : {false, true})
        for (auto unlimited : {0s, -1s})
            ClientTestPeer::pair(*make_client("https://127.0.0.1:9"), unlimited, 10s, sent);
}
TEST(Http3Deadlines, AShorterLimitExpiresTheSecondRequestFirst) {
    qb::io::async::init();
    for (bool sent : {false, true})
        ClientTestPeer::pair(*make_client("https://127.0.0.1:9"), 60s, 10s, sent);
}
TEST(Http3Deadlines, ARequestWaitingForAnotherAddressKeepsItsDeadline) {
    qb::io::async::init();
    ClientTestPeer::retry(*make_client("https://127.0.0.1:9"));
}
TEST(Http3Deadlines, ATimeoutCanCancelAnUnlimitedRequestAndReleaseTheClient) {
    qb::io::async::init();
    ClientTestPeer::cancel_during_timeout();
}
TEST(Http3Deadlines, ALongerLimitCannotProlongAnEarlierRequest) {
    qb::io::async::init();
    for (bool sent : {false, true})
        ClientTestPeer::pair(*make_client("https://127.0.0.1:9"), 10s, 60s, sent);
}
TEST(Http3Deadlines, ALateTimerCountsFromAdmissionEvenAfterALongerSetting) {
    qb::io::async::init();
    ClientTestPeer::late_arm(*make_client("https://127.0.0.1:9"));
}
TEST(Http3Deadlines, TheSingleAndBatchAwaitersTakeTheirLimitAtTheFirstAwait) {
    qb::io::async::init();
    ClientTestPeer::awaited(*make_client("https://127.0.0.1:9"));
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
