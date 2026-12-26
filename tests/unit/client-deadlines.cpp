// Client deadlines on a stepped loop. The peers deliver a timer event that was already due.
#include <chrono>
#include <memory>
#include <utility>
#include <gtest/gtest.h>
#include <qbm/http/1.1/client.h>
#include <qbm/http/2/client.h>
#if defined(QBM_HTTP_HAS_HTTP3)
#include <qbm/http/3/client.h>
#endif

using namespace std::chrono_literals;

namespace qb::http1 {
struct ClientTestPeer {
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
TEST(Http1Deadlines, DisablingTheTimeoutProtectsQueuedAndActiveRequestsAtAnOldWake) {
    qb::io::async::init();
    for (const auto limit : {0s, -1s})
        ClientTestPeer::disable(*make_client("http://127.0.0.1:9"), limit);
}
} // namespace qb::http1

namespace qb::http2 {
struct ClientTestPeer {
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
TEST(Http3Deadlines, DisablingTheTimeoutProtectsARequestAtAnOldWake) {
    qb::io::async::init();
    for (const auto limit : {0s, -1s})
        ClientTestPeer::disable(*make_client("https://127.0.0.1:9"), limit);
}
} // namespace qb::http3
#endif
