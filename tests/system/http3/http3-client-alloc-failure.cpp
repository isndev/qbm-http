/**
 * @file qbm/http/tests/system/http3/http3-client-alloc-failure.cpp
 * @brief An HTTP/3 client whose backend is replaced under its connection while the end of that connection cannot be
 *        scheduled -- an allocation fails --: the end is owed, and the first entry into the client pays it (Huly
 *        QB-1284).
 *
 * `backend_replaced()` schedules the end of the connection a replaced backend ended, for the client's next turn. When
 * an allocation fails there, the end is OWED -- recording that allocates nothing -- and paid by the first of: a call
 * of the program's on the client (a push, connect(), disconnect()), a request's timeout, an event the loop delivers to
 * it, its destruction; each schedules it again. With none of them a request in flight waits. Marked with no end to come
 * and nothing to pay it, the client held every later connect() for ever; left unmarked, it went on "connected" on a
 * backend no start returned on, a request pushed waiting in its queue for its timeout, or for ever with none.
 *
 * This binary replaces the global operator new with one that can be told to fail the next allocations of the thread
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
#include <string>
#include <system_error>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include "../../shared/loopback_server.h"
#include "../../shared/no_case_ran.h"
#include "../../shared/ssl_test_resource.h"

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

void *
allocate(std::size_t const size) {
    if (t_fail_in != 0) {
        --t_fail_in;
        t_fired = true;
        throw std::bad_alloc{};
    }
    if (void *const memory = std::malloc(size == 0 ? 1 : size))
        return memory;
    throw std::bad_alloc{};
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

/// A client whose backend_replaced() runs with the thread's first allocation armed to fail, when `armed`.
class ArmedClient final : public qb::http3::Client {
public:
    using qb::http3::Client::Client;
    bool armed   = false;
    bool reached = false; ///< the armed allocation failed inside the hook

protected:
    void
    backend_replaced() noexcept override {
        if (armed)
            arm(1);
        qb::http3::Client::backend_replaced();
        if (armed)
            reached = disarm();
        armed = false;
    }
};

template <typename Pred>
bool
pump(Pred pred, std::chrono::milliseconds const limit = 5000ms) {
    const auto end = std::chrono::steady_clock::now() + limit;
    while (!pred() && std::chrono::steady_clock::now() < end)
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
    qb::http3::Server<>                                           server;
    std::shared_ptr<qb::http::Context<qb::http3::DefaultSession>> held;
    std::uint16_t                                                 port = qb::http::test::ephemeral_udp_port();
    Answer                                                        in_flight;
    std::shared_ptr<ArmedClient>                                  client;
    std::string                                                   why;

    bool
    plant(qb::duration const timeout = qb::duration::zero(), std::unique_ptr<qb::io::quic::backend> backend = nullptr) {
        server.router().get("/ok", [](auto ctx) {
            ctx->response().status() = qb::http::status::OK;
            ctx->response().body()   = "ok";
            ctx->complete();
        });
        server.router().get("/held", [this](auto ctx) { held = std::move(ctx); });
        server.router().compile();
        if (!server.listen(qb::io::uri(origin(port)), qb::http::test::ssl_cert_path(), qb::http::test::ssl_key_path()))
            return (why = "the server did not listen"), false;
        client = std::make_shared<ArmedClient>(origin(port));
        client->set_verify_peer(false);
        client->set_auto_reconnect(false);
        client->set_request_timeout(timeout);
        if (!client->push_request(qb::http::Request{qb::io::uri(origin(port) + "/held")},
                                  [this](qb::http::Response response) { in_flight.take(std::move(response)); }))
            return (why = "the request was refused"), false;
        if (!pump([&] { return held != nullptr; }))
            return (why = "the request never reached the server"), false;
        if (!fill_the_queue_to_its_block_end())
            return (why = "no defer() allocated: the queue's blocks cannot be found"), false;
        client->armed = true;
        client->set_backend(backend ? std::move(backend) : qb::io::quic::make_native_backend());
        if (!client->reached)
            return (why = "the hook made no allocation, or another failed first"), false;
        if (!ClientTestPeer::owes_an_end(*client) || !ClientTestPeer::ending(*client) || client->is_connected())
            return (why = "the client was not left owing the end"), false;
        if (in_flight.count != 0)
            return (why = "told from inside set_backend()"), false;
        return true;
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

} // namespace http3_client_alloc_failure_test

// The replaceable allocation functions of the whole program, the nothrow forms included, all over malloc and free (the
// pairing qbm/http/tests/unit/http1/http1-parse-alloc-failure.cpp gives its reasons for). The aligned forms keep the
// runtime's own pair.
void *
operator new(std::size_t size) {
    return http3_client_alloc_failure_test::allocate(size);
}
void *
operator new[](std::size_t size) {
    return http3_client_alloc_failure_test::allocate(size);
}
void *
operator new(std::size_t size, std::nothrow_t const &) noexcept {
    try {
        return http3_client_alloc_failure_test::allocate(size);
    } catch (...) {
        return nullptr;
    }
}
void *
operator new[](std::size_t size, std::nothrow_t const &) noexcept {
    try {
        return http3_client_alloc_failure_test::allocate(size);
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
    ASSERT_TRUE(planted.plant()) << planted.why;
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
    ASSERT_TRUE(planted.plant()) << planted.why;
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
    ASSERT_TRUE(planted.plant()) << planted.why;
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
    ASSERT_TRUE(planted.plant()) << planted.why;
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
    Planted planted;
    ASSERT_TRUE(planted.plant(500ms)) << planted.why;
    ASSERT_TRUE(pump([&] { return planted.in_flight.count > 0; }, 3000ms)) << planted.in_flight.text();
    static_cast<void>(pump([] { return false; }, 100ms));
    std::cout << "[owed end] a request's timeout: in flight " << planted.in_flight.text() << std::endl;
    EXPECT_EQ(planted.in_flight.count, 1);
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
    ASSERT_TRUE(planted.plant(qb::duration::zero(), std::move(eventful))) << planted.why;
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
    ASSERT_TRUE(planted.plant()) << planted.why;
    planted.client.reset();
    static_cast<void>(pump([] { return false; }, 50ms));
    std::cout << "[owed end] the destruction: in flight " << planted.in_flight.text() << std::endl;
    EXPECT_EQ(planted.in_flight.count, 1);
    EXPECT_EQ(planted.in_flight.status, 503) << planted.in_flight.text();
}

// The scheduling fails a second time in a row, at a push: the request is answered `unavailable` at once, never queued
// behind an owed end, and the end stays owed; a third call, memory back, schedules it: run once.
TEST_F(Http3ClientAllocFailure, ASecondFailureAtAPushAnswersItAtOnceAndAThirdCallEndsOnce) {
    Planted planted;
    ASSERT_TRUE(planted.plant()) << planted.why;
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
    ASSERT_TRUE(planted.plant()) << planted.why;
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

// The same at connect(): false, by the return value alone, its callback never called; a third call ends it once.
TEST_F(Http3ClientAllocFailure, ASecondFailureAtAConnectIsFalseAndAThirdCallEndsOnce) {
    Planted planted;
    ASSERT_TRUE(planted.plant()) << planted.why;
    int told = 0;
    http3_client_alloc_failure_test::arm(1);
    const bool started = planted.client->connect([&told](bool, std::string const &) { ++told; });
    ASSERT_TRUE(http3_client_alloc_failure_test::disarm()) << "the case proves nothing: connect()'s scheduling made no allocation";
    EXPECT_FALSE(started);
    EXPECT_TRUE(ClientTestPeer::owes_an_end(*planted.client));
    static_cast<void>(pump([] { return false; }, 100ms));
    EXPECT_EQ(told, 0) << "the callback of a connect that started nothing was called";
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

// Its own main: a run of which no case ran exits with the code ctest reads as Skipped (tests/shared/no_case_ran.h).
int
main(int argc, char **argv) {
    ::testing::InitGoogleTest(&argc, argv);
    return qb::http::test::no_case_ran_or(RUN_ALL_TESTS());
}
