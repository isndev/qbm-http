/**
 * @file qbm/http/tests/system/http3/http3-client-alloc-failure.cpp
 * @brief An HTTP/3 client whose backend is replaced under its connection while the end of that connection cannot be
 *        scheduled -- an allocation fails --: the end is owed, and the first entry into the client pays it (Huly
 *        QB-1284).
 *
 * `dispatch(backend_replaced)` schedules the end of the connection a replaced backend ended, for the client's next turn. When
 * an allocation fails there, the end is OWED -- recording that allocates nothing -- and paid by the first of: a call
 * of the program's on the client (a push, connect(), disconnect()), a request's timeout, an event the loop delivers to
 * it, its destruction; each schedules it again. With none of them a request in flight waits. Marked with no end to come
 * and nothing to pay it, the client held every later connect() for ever; left unmarked, it went on "connected" on a
 * backend no start returned on, a request pushed waiting in its queue for its timeout, or for ever with none.
 *
 * This binary replaces the global allocation functions -- every form, qb's qb_test_global_allocation.h -- with ones
 * that can be told to fail the next allocations of the thread
 * that arms it; a client derived for the cases arms it around that hook alone, and a case arms it again around the
 * call it reads. The hook's allocation is the deferred call's, or the slot it takes in the loop's queue: the queue is
 * first filled with calls that do nothing, each pushed with the next allocation armed to fail, until one fails -- a
 * block, or the map of blocks, whatever the standard library keeps in place --: a push that failed leaves the queue as
 * it was, so the next push needs that allocation. One reading per payer: a push, connect(), disconnect(), a batch, a
 * request's timeout, an event the loop delivers, the destruction; the scheduling failing a second time in a row at a
 * push and at a batch -- answered `unavailable` at once, never queued behind an owed end -- and at a connect() -- false,
 * its callback never called --, then a third call, once memory is back: the end scheduled, run once. And the last
 * release of the client a dispatch's guard cannot defer: owed, the client kept, paid by the next entry.
 *
 * Platforms: compiled wherever the module builds HTTP/3 (`QBM_HTTP_HAS_HTTP3`: Linux, macOS, Windows), registered
 * `REQUIRES quic ssl live`, and, as the module's other allocation-failure binaries, off clang's sanitizer runtimes that
 * define every new/delete form strong. MSVC's debug STL allocates a container proxy in operations the standard makes
 * noexcept: a failure injected there terminates in the library, so the cases skip there; MSVC's release builds run
 * them.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <functional>
#include <iostream>
#include <memory>
#include <new>
#include <optional>
#include <string>
#include <system_error>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include "../../shared/loopback_server.h"
#include "../../shared/ssl_test_resource.h"
#include "loop_budget.h"
#include "qb_test_global_allocation.h" // qb's tests/shared: the twenty global allocation forms, replaced

#include <qbm/http/3/client.h>
#include <qbm/http/3/http3.h>

using namespace std::chrono_literals;

namespace qb::http3 {
/// The client's own record of a replaced connection's end: owed, and under way.
struct ClientTestPeer {
    static bool
    owes_an_end(Client const &client) {
        return client._end_owed;
    }
    static bool
    ending(Client const &client) {
        return client._ended_by_replacement;
    }
    /// A dispatch's lifetime guard, as each dispatch override takes it, for the scope of @p body: the guard's release of the
    /// client is the last one when @p body drops the program's last reference.
    template <typename Body>
    static void
    under_a_dispatch_guard(Client &client, Body &&body) {
        Client::EventLifetime guard{client};
        body();
    }
    /// The client's tables of requests: those that wait to be sent, those in flight, the batches.
    static std::size_t
    queued(Client const &client) {
        return client._pending_requests.size();
    }
    static std::size_t
    in_flight(Client const &client) {
        return client._active_requests.size();
    }
    static std::size_t
    batches(Client const &client) {
        return client._active_batches.size();
    }
};
} // namespace qb::http3

using qb::http3::ClientTestPeer;

namespace http3_client_alloc_failure_test {

/// 0: every allocation of this thread succeeds. k > 0: its next k allocations throw std::bad_alloc.
thread_local std::size_t t_fail_in = 0;
/// The armed allocation was reached, and failed.
thread_local bool t_fired = false;

void
arm(std::size_t const count) noexcept {
    t_fired   = false;
    t_fail_in = count;
}

/// Disarms, and tells whether the armed allocation failed.
bool
disarm() noexcept {
    t_fail_in = 0;
    return t_fired;
}

/// Whether the allocation this thread is about to make is made: false while armed.
bool
admits() noexcept {
    if (t_fail_in != 0) {
        --t_fail_in;
        t_fired = true;
        return false;
    }
    return true;
}

/// Fills this thread's loop queue, with calls that do nothing, up to the point where its next push needs an allocation:
/// each push is made with the next allocation armed to fail, and the first that fails -- a block, or the map of blocks --
/// leaves the queue as it was (std::deque's push_back gives the strong guarantee), so the next defer() allocates. False
/// when the bound came first.
bool
fill_the_queue_to_its_block_end(std::size_t const bound = 65536) {
    for (std::size_t pushes = 0; pushes < bound; ++pushes) {
        arm(1);
        try {
            qb::io::async::defer([] {});
        } catch (std::bad_alloc const &) {
            disarm();
            return true;
        }
        disarm();
    }
    return false;
}

struct Answer {
    int             count  = 0;
    int             status = 0;
    std::string     body;
    std::error_code failure;
    void
    take(qb::http::Response &&response) {
        ++count;
        status  = response.status().code();
        body    = response.body().template as<std::string>();
        failure = response.failure;
    }
    [[nodiscard]] std::string
    text() const {
        return std::to_string(count) + " answer(s), status " + std::to_string(status) + ", body \"" + body + "\", failure "
               + (failure ? std::string(failure.category().name()) + ":" + std::to_string(failure.value()) : std::string("none"));
    }
};

/// What the callback of a request holds, read where it is destroyed: the client's table the request was in -- @p read --,
/// how many requests it held then.
struct HeldByACallback {
    struct Seen {
        int         destroyed = 0;
        std::size_t held      = 0; ///< what the table read at the destruction
    };
    qb::http3::Client const *client                = nullptr;
    std::size_t (*read)(qb::http3::Client const &) = nullptr;
    Seen *seen                                     = nullptr;

    HeldByACallback(qb::http3::Client const &owner, std::size_t (*table)(qb::http3::Client const &), Seen &into) noexcept
        : client(&owner)
        , read(table)
        , seen(&into) {}
    HeldByACallback(HeldByACallback const &)            = delete;
    HeldByACallback &operator=(HeldByACallback const &) = delete;
    ~HeldByACallback() {
        ++seen->destroyed;
        seen->held = read(*client);
    }
};

/// A client whose dispatch(backend_replaced) runs with the thread's first allocation armed to fail, when `armed`.
class ArmedClient final : public qb::http3::Client {
public:
    using qb::http3::Client::Client;
    bool armed   = false;
    bool reached = false; ///< the armed allocation failed inside the hook

protected:
    void
    dispatch(qb::io::async::quic::backend_replaced const &event) noexcept override {
        if (armed)
            arm(1);
        qb::http3::Client::dispatch(event);
        if (armed)
            reached = disarm();
        armed = false;
    }
};

template <typename Pred>
bool
pump(Pred pred, std::chrono::milliseconds const limit = 30s) { // of the loop's own time: loop_budget
    qb::http::test::loop_budget time(limit);
    while (!pred() && time.left())
        qb::io::async::run(EVRUN_NOWAIT);
    return pred();
}

std::string
origin(std::uint16_t const port) {
    return "https://127.0.0.1:" + std::to_string(port);
}

} // namespace http3_client_alloc_failure_test

namespace http3_client_alloc_failure_test {
/// A backend that forwards to a native one and, once `armed`, hands the endpoint one event of its own at its next drain
/// -- what the loop delivers to the client from a backend put in place.
class Eventful final : public qb::io::quic::backend {
    std::unique_ptr<qb::io::quic::backend> _native = qb::io::quic::make_native_backend();

public:
    bool armed = false;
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
        if (std::exchange(armed, false)) {
            qb::io::quic::backend_event raised;
            raised.type       = qb::io::quic::backend_event::kind::stream_limit_raised;
            raised.error_code = 1000;
            events.push_back(std::move(raised));
        }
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

/// A server, a client connected to it with a request in flight that no one answers, and the client's backend replaced
/// while the hook's allocation fails: the end owed. `why` says what was not reached.
struct Planted {
    enum class Result { ready, timed_out_before_arming, failed };

    qb::http3::Server<>                                           server;
    std::shared_ptr<qb::http::Context<qb::http3::DefaultSession>> held;
    std::uint16_t                                                 port = qb::http::test::ephemeral_udp_port();
    Answer                                                        in_flight;
    std::shared_ptr<ArmedClient>                                  client;
    std::string                                                   why;

    Result
    plant(qb::duration const timeout = qb::duration::zero(), std::unique_ptr<qb::io::quic::backend> backend = nullptr) {
        server.router().get("/ok", [](auto ctx) {
            ctx->response().status() = qb::http::status::OK;
            ctx->response().body()   = "ok";
            ctx->complete();
        });
        server.router().get("/held", [this](auto ctx) { held = std::move(ctx); });
        server.router().compile();
        if (!server.listen(qb::io::uri(origin(port)), qb::http::test::ssl_cert_path(), qb::http::test::ssl_key_path()))
            return (why = "the server did not listen"), Result::failed;
        client = std::make_shared<ArmedClient>(origin(port));
        client->set_verify_peer(false);
        client->set_auto_reconnect(false);
        client->set_request_timeout(timeout);
        // Connected first: a request keeps the timeout it is pushed under, and the handshake would count in it (Huly QB-1412).
        const auto told = std::make_shared<int>(-1); // shared: a connect() still under way when this gives up is told later
        if (!client->connect([told](bool ok, std::string const &) { *told = ok ? 1 : 0; }) || !pump([&told] { return *told >= 0; })
            || *told != 1)
            return (why = "the client did not connect"), Result::failed;
        if (!client->push_request(qb::http::Request{qb::io::uri(origin(port) + "/held")},
                                  [this](qb::http::Response response) { in_flight.take(std::move(response)); }))
            return (why = "the request was refused"), Result::failed;
        if (!pump([&] { return held != nullptr || in_flight.count != 0; }))
            return (why = "the request never reached the server"), Result::failed;
        if (in_flight.count != 0) {
            why = "answered before arming the allocation failure: " + in_flight.text();
            if (in_flight.count == 1 && in_flight.status == 408 && in_flight.failure == qb::http::client_errc::timeout
                && timeout > qb::duration::zero())
                return Result::timed_out_before_arming;
            return Result::failed;
        }
        if (!fill_the_queue_to_its_block_end())
            return (why = "no defer() allocated: the queue's blocks cannot be found"), Result::failed;
        client->armed = true;
        client->set_backend(backend ? std::move(backend) : qb::io::quic::make_native_backend());
        if (!client->reached)
            return (why = "the hook made no allocation, or another failed first"), Result::failed;
        if (!ClientTestPeer::owes_an_end(*client) || !ClientTestPeer::ending(*client) || client->is_connected())
            return (why = "the client was not left owing the end"), Result::failed;
        if (in_flight.count != 0)
            return (why = "told from inside set_backend()"), Result::failed;
        return Result::ready;
    }
    ~Planted() {
        held.reset();
        if (client)
            client->disconnect();
        client.reset();
        server.close();
        static_cast<void>(pump([] { return false; }, 50ms));
    }
};

/// A client with a request in flight that the server holds, a request and a batch of two queued behind it -- the client
/// sends one request at a time --, each callback holding a HeldByACallback. `why` says what was not reached.
struct ThreeTables {
    qb::http3::Server<>                                                        server;
    std::vector<std::shared_ptr<qb::http::Context<qb::http3::DefaultSession>>> held;
    std::uint16_t                                                              port = qb::http::test::ephemeral_udp_port();
    std::shared_ptr<qb::http3::Client>                                         client;
    Answer                                                                     in_flight, queued;
    std::vector<qb::http::Response>                                            batch;
    int                                                                        batch_heard = 0;
    HeldByACallback::Seen                                                      in_flight_seen, queued_seen, batch_seen;
    std::string                                                                why;

    bool
    plant() {
        server.router().get("/held", [this](auto ctx) { held.push_back(std::move(ctx)); });
        server.router().compile();
        if (!server.listen(qb::io::uri(origin(port)), qb::http::test::ssl_cert_path(), qb::http::test::ssl_key_path()))
            return (why = "the server did not listen"), false;
        client = std::make_shared<qb::http3::Client>(origin(port));
        client->set_verify_peer(false);
        client->set_auto_reconnect(false);
        client->set_request_timeout(qb::duration::zero());
        client->set_max_concurrent_streams(1);
        const auto request = [this] {
            return qb::http::Request{qb::io::uri(origin(port) + "/held")};
        };
        auto first = std::make_shared<HeldByACallback>(*client, &qb::http3::ClientTestPeer::in_flight, in_flight_seen);
        if (!client->push_request(request(), [this, first](qb::http::Response response) { in_flight.take(std::move(response)); }))
            return (why = "the first request was refused"), false;
        if (!pump([&] { return held.size() == 1 && qb::http3::ClientTestPeer::in_flight(*client) == 1; }))
            return (why = "the first request never reached the server"), false;
        auto second = std::make_shared<HeldByACallback>(*client, &qb::http3::ClientTestPeer::queued, queued_seen);
        if (!client->push_request(request(), [this, second](qb::http::Response response) { queued.take(std::move(response)); }))
            return (why = "the second request was refused"), false;
        auto                           third = std::make_shared<HeldByACallback>(*client, &qb::http3::ClientTestPeer::batches, batch_seen);
        std::vector<qb::http::Request> members;
        members.push_back(request());
        members.push_back(request());
        if (!client->push_requests(std::move(members), [this, third](std::vector<qb::http::Response> answers) {
                batch = std::move(answers);
                ++batch_heard;
            }))
            return (why = "the batch was refused"), false;
        static_cast<void>(pump([] { return false; }, 50ms));
        if (held.size() != 1 || qb::http3::ClientTestPeer::in_flight(*client) != 1 || qb::http3::ClientTestPeer::queued(*client) != 3
            || qb::http3::ClientTestPeer::batches(*client) != 1)
            return (why = "not one request in flight, three queued and one batch"), false;
        return true;
    }
    ~ThreeTables() {
        client.reset();
        held.clear();
        server.close();
        static_cast<void>(pump([] { return false; }, 50ms));
    }
};

/// What the callback of a request holds, whose destruction asks the client for more: a request, a batch of two and a
/// connect(), each read as its call returns -- what it returned, what was heard by then -- and the client's tables after
/// the three.
struct AsksWhenDestroyed {
    struct Seen {
        int                             destroyed = 0;
        bool                            pushed = false, batch_pushed = false, connected = true;
        int                             heard_in_push = -1, batch_heard_in_push = -1, told = 0;
        Answer                          answer;
        int                             batch_heard = 0;
        std::vector<qb::http::Response> batch;
        std::size_t                     queued = 99, in_flight = 99, batches = 99;
    };
    qb::http3::Client *client = nullptr;
    std::string        base;
    Seen              *seen = nullptr;

    AsksWhenDestroyed(qb::http3::Client &owner, std::string origin_of_the_client, Seen &into)
        : client(&owner)
        , base(std::move(origin_of_the_client))
        , seen(&into) {}
    AsksWhenDestroyed(AsksWhenDestroyed const &)            = delete;
    AsksWhenDestroyed &operator=(AsksWhenDestroyed const &) = delete;
    ~AsksWhenDestroyed() {
        auto *const s = seen;
        ++s->destroyed;
        s->pushed        = client->push_request(qb::http::Request{qb::io::uri(base + "/held")},
                                                [s](qb::http::Response response) { s->answer.take(std::move(response)); });
        s->heard_in_push = s->answer.count;
        std::vector<qb::http::Request> members;
        members.emplace_back(qb::io::uri(base + "/held"));
        members.emplace_back(qb::io::uri(base + "/held"));
        s->batch_pushed        = client->push_requests(std::move(members), [s](std::vector<qb::http::Response> answers) {
            s->batch = std::move(answers);
            ++s->batch_heard;
        });
        s->batch_heard_in_push = s->batch_heard;
        s->connected           = client->connect([s](bool, std::string const &) { ++s->told; });
        s->queued              = qb::http3::ClientTestPeer::queued(*client);
        s->in_flight           = qb::http3::ClientTestPeer::in_flight(*client);
        s->batches             = qb::http3::ClientTestPeer::batches(*client);
    }
};

} // namespace http3_client_alloc_failure_test

// Every allocation of the whole program, whichever of the twenty forms makes it -- the aligned ones included -- is shown
// to admits() first (qb_test_global_allocation.h, in qb's tests/shared).
bool
qb::test::global_allocation::admit(std::size_t) noexcept {
    return http3_client_alloc_failure_test::admits();
}

#if defined(_ITERATOR_DEBUG_LEVEL) && _ITERATOR_DEBUG_LEVEL > 0
#define QBM_H3_ALLOC_SKIP_IN_MSVC_DEBUG() \
    GTEST_SKIP() << "MSVC's debug STL allocates a container proxy in noexcept moves: an injected failure there terminates in the library"
#else
#define QBM_H3_ALLOC_SKIP_IN_MSVC_DEBUG() static_cast<void>(0)
#endif

using http3_client_alloc_failure_test::Answer;
using http3_client_alloc_failure_test::Planted;
using http3_client_alloc_failure_test::pump;
using qb::http::client_errc;

class Http3ClientAllocFailure : public ::testing::Test {
protected:
    void
    SetUp() override {
        QBM_H3_ALLOC_SKIP_IN_MSVC_DEBUG();
        ASSERT_TRUE(qb::http::test::certs_available());
        qb::io::async::init();
    }
};

// A push pays the owed end: it is scheduled from inside the push, and on the client's turn the request in flight fails
// `connection_closed` (written), the one pushed `unavailable` (queued behind the end: safe to send again), each once.
TEST_F(Http3ClientAllocFailure, APushPaysTheOwedEnd) {
    Planted planted;
    ASSERT_EQ(planted.plant(), Planted::Result::ready) << planted.why;
    Answer pushed;
    ASSERT_TRUE(planted.client->push_request(qb::http::Request{qb::io::uri(http3_client_alloc_failure_test::origin(planted.port) + "/ok")},
                                             [&pushed](qb::http::Response response) { pushed.take(std::move(response)); }));
    EXPECT_FALSE(ClientTestPeer::owes_an_end(*planted.client)) << "the push did not schedule the owed end";
    ASSERT_TRUE(pump([&] { return planted.in_flight.count > 0 && pushed.count > 0; }, 3000ms))
        << planted.in_flight.text() << " / " << pushed.text();
    std::cout << "[owed end] a push: in flight " << planted.in_flight.text() << "; pushed " << pushed.text() << std::endl;
    EXPECT_EQ(planted.in_flight.count, 1);
    EXPECT_EQ(planted.in_flight.failure, client_errc::connection_closed) << planted.in_flight.text();
    EXPECT_EQ(pushed.count, 1);
    EXPECT_EQ(pushed.failure, client_errc::unavailable) << pushed.text();
    EXPECT_FALSE(ClientTestPeer::ending(*planted.client));
    EXPECT_FALSE(planted.client->is_connected());
}

// A batch pays it the same way.
TEST_F(Http3ClientAllocFailure, ABatchPaysTheOwedEnd) {
    Planted planted;
    ASSERT_EQ(planted.plant(), Planted::Result::ready) << planted.why;
    std::vector<qb::http::Request> members;
    members.emplace_back(qb::io::uri(http3_client_alloc_failure_test::origin(planted.port) + "/ok"));
    members.emplace_back(qb::io::uri(http3_client_alloc_failure_test::origin(planted.port) + "/ok"));
    std::vector<qb::http::Response> answers;
    bool                            heard = false;
    ASSERT_TRUE(planted.client->push_requests(std::move(members), [&](std::vector<qb::http::Response> batch) {
        answers = std::move(batch);
        heard   = true;
    }));
    EXPECT_FALSE(ClientTestPeer::owes_an_end(*planted.client)) << "the batch did not schedule the owed end";
    ASSERT_TRUE(pump([&] { return planted.in_flight.count > 0 && heard; }, 3000ms)) << planted.in_flight.text();
    EXPECT_EQ(planted.in_flight.failure, client_errc::connection_closed) << planted.in_flight.text();
    ASSERT_EQ(answers.size(), 2u);
    for (auto const &answer : answers)
        EXPECT_EQ(answer.failure, client_errc::unavailable);
}

// connect() pays it: scheduled from inside the call, the connect held as during any teardown; on the client's turn the
// request in flight fails `connection_closed`, then the held connect dials and is told `true`, and a request is served.
TEST_F(Http3ClientAllocFailure, AConnectPaysTheOwedEnd) {
    Planted planted;
    ASSERT_EQ(planted.plant(), Planted::Result::ready) << planted.why;
    int  told = 0;
    bool ok   = false;
    ASSERT_TRUE(planted.client->connect([&](bool up, std::string const &) {
        ++told;
        ok = up;
    }));
    EXPECT_FALSE(ClientTestPeer::owes_an_end(*planted.client)) << "connect() did not schedule the owed end";
    ASSERT_TRUE(pump([&] { return planted.in_flight.count > 0 && told > 0; }, 5000ms)) << planted.in_flight.text();
    EXPECT_EQ(planted.in_flight.failure, client_errc::connection_closed) << planted.in_flight.text();
    EXPECT_EQ(told, 1);
    EXPECT_TRUE(ok);
    Answer served;
    ASSERT_TRUE(planted.client->push_request(qb::http::Request{qb::io::uri(http3_client_alloc_failure_test::origin(planted.port) + "/ok")},
                                             [&served](qb::http::Response response) { served.take(std::move(response)); }));
    ASSERT_TRUE(pump([&] { return served.count > 0; })) << served.text();
    EXPECT_EQ(served.status, 200) << served.text();
}

// disconnect() pays it: scheduled from inside the call, which fails the request in flight itself; on the client's turn
// the end finds that told and runs nothing more: nothing owed, nothing under way.
TEST_F(Http3ClientAllocFailure, ADisconnectPaysTheOwedEnd) {
    Planted planted;
    ASSERT_EQ(planted.plant(), Planted::Result::ready) << planted.why;
    planted.client->disconnect();
    EXPECT_FALSE(ClientTestPeer::owes_an_end(*planted.client)) << "disconnect() did not schedule the owed end";
    ASSERT_TRUE(pump([&] { return planted.in_flight.count > 0; })) << planted.in_flight.text();
    static_cast<void>(pump([] { return false; }, 100ms));
    EXPECT_EQ(planted.in_flight.count, 1);
    EXPECT_EQ(planted.in_flight.failure, client_errc::connection_closed) << planted.in_flight.text();
    EXPECT_FALSE(ClientTestPeer::ending(*planted.client)) << "the end never ran";
}

// No call of the program's: the request's timeout pays it -- its timer schedules the end, then fails its request, 408;
// on the client's turn the end runs with nothing left to tell.
TEST_F(Http3ClientAllocFailure, ARequestsTimeoutPaysTheOwedEnd) {
    // Only a timeout observed before arming the allocation failure gets another attempt.
    std::optional<Planted> attempt;
    for (auto timeout = 1s; timeout <= 8s; timeout *= 2) {
        attempt.emplace();
        const auto result = attempt->plant(timeout);
        if (result == Planted::Result::ready)
            break;
        ASSERT_EQ(result, Planted::Result::timed_out_before_arming) << attempt->why;
        ASSERT_LT(timeout, 8s) << attempt->why;
    }
    Planted &planted = *attempt;
    ASSERT_TRUE(pump([&] { return planted.in_flight.count > 0; })) << planted.in_flight.text();
    static_cast<void>(pump([] { return false; }, 100ms));
    std::cout << "[owed end] a request's timeout: in flight " << planted.in_flight.text() << std::endl;
    EXPECT_EQ(planted.in_flight.count, 1);
    EXPECT_EQ(planted.in_flight.status, 408) << planted.in_flight.text();
    EXPECT_EQ(planted.in_flight.failure, client_errc::timeout) << planted.in_flight.text();
    EXPECT_FALSE(ClientTestPeer::owes_an_end(*planted.client)) << "the timeout did not pay the owed end";
    EXPECT_FALSE(ClientTestPeer::ending(*planted.client)) << "the end never ran";
}

// No call of the program's and no timeout: an event the loop delivers to the client pays it -- here one the backend put
// in place hands over once the server's answer reaches the client's socket; on the client's turn the request in flight
// fails `connection_closed`.
TEST_F(Http3ClientAllocFailure, AnEventTheLoopDeliversPaysTheOwedEnd) {
    Planted planted;
    auto    eventful = std::make_unique<http3_client_alloc_failure_test::Eventful>();
    auto   *raw      = eventful.get();
    raw->armed       = true;
    ASSERT_EQ(planted.plant(qb::duration::zero(), std::move(eventful)), Planted::Result::ready) << planted.why;
    planted.held->response().status() = qb::http::status::OK; // the server answers: a datagram for the client's socket
    planted.held->complete();
    ASSERT_TRUE(pump([&] { return planted.in_flight.count > 0; }, 3000ms)) << planted.in_flight.text();
    std::cout << "[owed end] an event: in flight " << planted.in_flight.text() << "; the event handed " << !raw->armed << std::endl;
    ASSERT_FALSE(raw->armed) << "the case proves nothing: the loop delivered no event";
    EXPECT_EQ(planted.in_flight.count, 1);
    EXPECT_EQ(planted.in_flight.failure, client_errc::connection_closed) << planted.in_flight.text();
    EXPECT_FALSE(ClientTestPeer::owes_an_end(*planted.client));
}

// The destruction: the request in flight is told there, once, as every request at a client's destruction.
TEST_F(Http3ClientAllocFailure, TheDestructionTellsTheRequestInFlight) {
    Planted planted;
    ASSERT_EQ(planted.plant(), Planted::Result::ready) << planted.why;
    planted.client.reset();
    static_cast<void>(pump([] { return false; }, 50ms));
    std::cout << "[owed end] the destruction: in flight " << planted.in_flight.text() << std::endl;
    EXPECT_EQ(planted.in_flight.count, 1);
    EXPECT_EQ(planted.in_flight.status, 503) << planted.in_flight.text();
}

// The destructor answers every request of the client whatever memory there is: the texts it gives are left out when there is
// none, never an answer. With the next allocation failing, the next two, or every one: the request in flight fails
// `connection_closed`, the queued one -- the batch's members too -- `unavailable`, each once. And each callback's destructor
// -- what it holds may reach the client -- runs out of the table its request was in, the client whole.
TEST_F(Http3ClientAllocFailure, ADestructionWithNoMemoryAnswersEveryRequestOutOfItsTables) {
    using namespace http3_client_alloc_failure_test;
    for (const int failing : {1, 2, 1000}) {
        SCOPED_TRACE("the next " + std::to_string(failing) + " allocations fail");
        ThreeTables tables;
        ASSERT_TRUE(tables.plant()) << tables.why;
        arm(failing);
        tables.client.reset();
        ASSERT_TRUE(disarm()) << "the case proves nothing: the destruction made no allocation";
        std::cout << "[destruction] " << failing << " allocations failing; heard: in flight " << tables.in_flight.text() << "; queued "
                  << tables.queued.text() << "; batch " << tables.batch_heard << " (" << tables.batch.size()
                  << " answers); destroyed with its table holding: in flight " << tables.in_flight_seen.destroyed << "/"
                  << tables.in_flight_seen.held << ", queued " << tables.queued_seen.destroyed << "/" << tables.queued_seen.held << ", batch "
                  << tables.batch_seen.destroyed << "/" << tables.batch_seen.held << std::endl;
        EXPECT_EQ(tables.in_flight.count, 1);
        EXPECT_EQ(tables.in_flight.status, 503);
        EXPECT_EQ(tables.in_flight.failure, client_errc::connection_closed) << tables.in_flight.text();
        EXPECT_EQ(tables.queued.count, 1);
        EXPECT_EQ(tables.queued.failure, client_errc::unavailable) << tables.queued.text();
        ASSERT_EQ(tables.batch_heard, 1);
        ASSERT_EQ(tables.batch.size(), 2u);
        for (auto const &answer : tables.batch)
            EXPECT_EQ(answer.failure, client_errc::unavailable);
        EXPECT_EQ(tables.in_flight_seen.destroyed, 1);
        EXPECT_EQ(tables.queued_seen.destroyed, 1);
        EXPECT_EQ(tables.batch_seen.destroyed, 1);
        EXPECT_EQ(tables.in_flight_seen.held, 0u) << "the request in flight was destroyed inside the client's table of them";
        EXPECT_EQ(tables.queued_seen.held, 0u) << "the queued request was destroyed inside the client's queue";
        EXPECT_EQ(tables.batch_seen.held, 0u) << "the batch was destroyed inside the client's table of batches";
    }
}

// What a request's callback holds is destroyed under that destruction, and its destructor asks the client for more -- a request,
// a batch of two, a connect(): a client being destroyed answers each inside its call, 503 `unavailable` -- the batch's
// two members alike --, and refuses the connect() by its return value, its callback never called; nothing enters the
// tables the destruction has emptied, where it would be destroyed with the client's members.
TEST_F(Http3ClientAllocFailure, WhatADestructorAsksUnderTheDestructionIsAnsweredInsideItsCallNeverQueued) {
    using namespace http3_client_alloc_failure_test;
    ThreeTables tables;
    ASSERT_TRUE(tables.plant()) << tables.why;
    AsksWhenDestroyed::Seen seen;
    auto                    asks = std::make_shared<AsksWhenDestroyed>(*tables.client, origin(tables.port), seen);
    ASSERT_TRUE(tables.client->push_request(qb::http::Request{qb::io::uri(origin(tables.port) + "/held")}, [asks](qb::http::Response) {}));
    asks.reset(); // the request's callback holds it alone
    ASSERT_EQ(qb::http3::ClientTestPeer::queued(*tables.client), 4u) << "the case proves nothing: the fourth request is not queued";
    arm(2);
    tables.client.reset();
    const bool both  = t_fail_in == 0;
    const bool fired = disarm();
    std::cout << "[destruction] under it: the push returned " << seen.pushed << ", heard " << seen.heard_in_push << " inside it ("
              << seen.answer.text() << "); the batch returned " << seen.batch_pushed << ", heard " << seen.batch_heard_in_push << " inside it ("
              << seen.batch.size() << " answers); connect() returned " << seen.connected << ", told " << seen.told
              << "; the tables then: queued " << seen.queued << ", in flight " << seen.in_flight << ", batches " << seen.batches << std::endl;
    ASSERT_TRUE(both && fired) << "the case proves nothing: the destruction did not reach two allocations";
    EXPECT_EQ(tables.in_flight.count + tables.queued.count + tables.batch_heard, 3) << "an answer was lost";
    ASSERT_EQ(seen.destroyed, 1) << "the case proves nothing: the object was not destroyed under the destruction";
    EXPECT_TRUE(seen.pushed);
    EXPECT_EQ(seen.heard_in_push, 1) << "the request was not answered inside its push";
    EXPECT_EQ(seen.answer.count, 1);
    EXPECT_EQ(seen.answer.status, 503) << seen.answer.text();
    EXPECT_EQ(seen.answer.failure, client_errc::unavailable) << seen.answer.text();
    EXPECT_TRUE(seen.batch_pushed);
    EXPECT_EQ(seen.batch_heard_in_push, 1) << "the batch was not answered inside its push";
    EXPECT_EQ(seen.batch_heard, 1);
    ASSERT_EQ(seen.batch.size(), 2u);
    for (auto const &answer : seen.batch) {
        EXPECT_EQ(answer.status().code(), 503);
        EXPECT_EQ(answer.failure, client_errc::unavailable);
    }
    EXPECT_FALSE(seen.connected) << "connect() was accepted from under the destruction";
    EXPECT_EQ(seen.told, 0) << "the callback of a refused connect() was called";
    EXPECT_EQ(seen.queued, 0u) << "a request asked under the destruction entered the client's queue";
    EXPECT_EQ(seen.in_flight, 0u);
    EXPECT_EQ(seen.batches, 0u) << "a batch asked under the destruction entered the client's table of batches";
}

// The scheduling fails a second time in a row, at a push: the request is answered `unavailable` at once, never queued
// behind an owed end, and the end stays owed; a third call, memory back, schedules it: run once.
TEST_F(Http3ClientAllocFailure, ASecondFailureAtAPushAnswersItAtOnceAndAThirdCallEndsOnce) {
    Planted planted;
    ASSERT_EQ(planted.plant(), Planted::Result::ready) << planted.why;
    Answer                                  refused, third;
    qb::http::Request                       request{qb::io::uri(http3_client_alloc_failure_test::origin(planted.port) + "/ok")};
    std::function<void(qb::http::Response)> callback = [&refused](qb::http::Response response) {
        refused.take(std::move(response));
    };
    http3_client_alloc_failure_test::arm(1); // the request and its callback made first: the push's own scheduling fails
    const bool pushed = planted.client->push_request(std::move(request), std::move(callback));
    ASSERT_TRUE(http3_client_alloc_failure_test::disarm()) << "the case proves nothing: the push's scheduling made no allocation";
    EXPECT_TRUE(pushed);
    EXPECT_EQ(refused.count, 1) << "not answered inside the push";
    EXPECT_EQ(refused.failure, client_errc::unavailable) << refused.text();
    EXPECT_TRUE(ClientTestPeer::owes_an_end(*planted.client));
    EXPECT_EQ(planted.in_flight.count, 0);
    ASSERT_TRUE(planted.client->push_request(qb::http::Request{qb::io::uri(http3_client_alloc_failure_test::origin(planted.port) + "/ok")},
                                             [&third](qb::http::Response response) { third.take(std::move(response)); }));
    EXPECT_FALSE(ClientTestPeer::owes_an_end(*planted.client));
    ASSERT_TRUE(pump([&] { return planted.in_flight.count > 0 && third.count > 0; }, 3000ms)) << planted.in_flight.text();
    static_cast<void>(pump([] { return false; }, 100ms));
    EXPECT_EQ(planted.in_flight.count, 1) << "the end ran twice, or never";
    EXPECT_EQ(planted.in_flight.failure, client_errc::connection_closed) << planted.in_flight.text();
    EXPECT_EQ(third.failure, client_errc::unavailable) << third.text();
}

// The same for a batch: every member answered `unavailable` at once, never queued behind the owed end; a third call ends
// it once.
TEST_F(Http3ClientAllocFailure, ASecondFailureAtABatchAnswersItAtOnceAndAThirdCallEndsOnce) {
    Planted planted;
    ASSERT_EQ(planted.plant(), Planted::Result::ready) << planted.why;
    std::vector<qb::http::Request> members;
    members.emplace_back(qb::io::uri(http3_client_alloc_failure_test::origin(planted.port) + "/ok"));
    members.emplace_back(qb::io::uri(http3_client_alloc_failure_test::origin(planted.port) + "/ok"));
    std::vector<qb::http::Response>                      answers;
    bool                                                 heard    = false;
    std::function<void(std::vector<qb::http::Response>)> callback = [&](std::vector<qb::http::Response> batch) {
        answers = std::move(batch);
        heard   = true;
    };
    http3_client_alloc_failure_test::arm(1); // the members and the callback made first: the batch's own scheduling fails
    const bool pushed = planted.client->push_requests(std::move(members), std::move(callback));
    ASSERT_TRUE(http3_client_alloc_failure_test::disarm()) << "the case proves nothing: the batch's scheduling made no allocation";
    EXPECT_TRUE(pushed);
    ASSERT_TRUE(heard) << "not answered inside the call";
    ASSERT_EQ(answers.size(), 2u);
    for (auto const &answer : answers)
        EXPECT_EQ(answer.failure, client_errc::unavailable);
    EXPECT_TRUE(ClientTestPeer::owes_an_end(*planted.client));
    EXPECT_EQ(planted.in_flight.count, 0);
    Answer third;
    ASSERT_TRUE(planted.client->push_request(qb::http::Request{qb::io::uri(http3_client_alloc_failure_test::origin(planted.port) + "/ok")},
                                             [&third](qb::http::Response response) { third.take(std::move(response)); }));
    ASSERT_TRUE(pump([&] { return planted.in_flight.count > 0 && third.count > 0; }, 3000ms)) << planted.in_flight.text();
    static_cast<void>(pump([] { return false; }, 100ms));
    EXPECT_EQ(planted.in_flight.count, 1) << "the end ran twice, or never";
    EXPECT_EQ(planted.in_flight.failure, client_errc::connection_closed) << planted.in_flight.text();
}

// The same at connect(): false, its callback told so once (Huly QB-1284); a third call ends the connection once.
TEST_F(Http3ClientAllocFailure, ASecondFailureAtAConnectIsFalseAndAThirdCallEndsOnce) {
    Planted planted;
    ASSERT_EQ(planted.plant(), Planted::Result::ready) << planted.why;
    int told = 0;
    http3_client_alloc_failure_test::arm(1);
    const bool started = planted.client->connect([&told](bool ok, std::string const &) {
        EXPECT_FALSE(ok);
        ++told;
    });
    ASSERT_TRUE(http3_client_alloc_failure_test::disarm()) << "the case proves nothing: connect()'s scheduling made no allocation";
    EXPECT_FALSE(started);
    EXPECT_TRUE(ClientTestPeer::owes_an_end(*planted.client));
    static_cast<void>(pump([] { return false; }, 100ms));
    EXPECT_EQ(told, 1) << "the callback of a connect that started nothing is told so, once";
    EXPECT_EQ(planted.in_flight.count, 0);
    Answer third;
    ASSERT_TRUE(planted.client->push_request(qb::http::Request{qb::io::uri(http3_client_alloc_failure_test::origin(planted.port) + "/ok")},
                                             [&third](qb::http::Response response) { third.take(std::move(response)); }));
    ASSERT_TRUE(pump([&] { return planted.in_flight.count > 0; }, 3000ms)) << planted.in_flight.text();
    static_cast<void>(pump([] { return false; }, 100ms));
    EXPECT_EQ(planted.in_flight.count, 1);
    EXPECT_EQ(planted.in_flight.failure, client_errc::connection_closed) << planted.in_flight.text();
}

// The last release of a client, made by a dispatch's lifetime guard -- each dispatch override takes one: the program's
// code under it may drop its last reference --: a deferral that cannot be queued -- the loop's queue needs a block and
// the allocation fails -- leaves that release OWED: the client keeps itself, never released under the dispatch, and the
// next entry -- an event the loop delivers: what its live connection receives, its close at the latest -- defers it; the
// client then goes on the next turn. A release that threw from the guard's noexcept destructor ended the process.
TEST_F(Http3ClientAllocFailure, TheLastReleaseADispatchCannotDeferIsOwedAndPaidByTheNextEntry) {
    using namespace http3_client_alloc_failure_test;
    const auto          port = qb::http::test::ephemeral_udp_port();
    qb::http3::Server<> server;
    server.router().get("/ok", [](auto ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = "ok";
        ctx->complete();
    });
    server.router().compile();
    ASSERT_TRUE(server.listen(qb::io::uri(origin(port)), qb::http::test::ssl_cert_path(), qb::http::test::ssl_key_path()));
    auto client = std::make_shared<qb::http3::Client>(origin(port));
    client->set_verify_peer(false);
    client->set_auto_reconnect(false);
    bool up = false;
    ASSERT_TRUE(client->connect([&up](bool ok, std::string const &) { up = ok; }));
    ASSERT_TRUE(pump([&] { return up; })) << "the client never connected";
    std::weak_ptr<qb::http3::Client> watched = client;
    bool                             armed   = false;
    ClientTestPeer::under_a_dispatch_guard(*client, [&] {
        client.reset(); // the program's last reference: the guard holds the client to its end
        armed = fill_the_queue_to_its_block_end();
        if (armed)
            arm(1); // the guard's deferral of the last release: its queue's block, the next allocation
    });
    const bool fired = disarm();
    std::cout << "[owed release] the guard's deferral failed " << fired << "; the client kept " << !watched.expired() << std::endl;
    ASSERT_TRUE(armed) << "no defer() allocated: the queue's blocks cannot be found";
    ASSERT_TRUE(fired) << "the case proves nothing: the guard's deferral allocated nothing";
    EXPECT_FALSE(watched.expired()) << "the client was released under the dispatch";
    server.close(); // its connection's close at least: an event the loop delivers to the client
    ASSERT_TRUE(pump([&] { return watched.expired(); }, 3000ms)) << "no entry paid the owed release";
}
