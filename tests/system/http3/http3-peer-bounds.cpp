/**
 * @file qbm/http/tests/system/http3/http3-peer-bounds.cpp
 * @brief What an HTTP/3 server keeps for a client that stops doing its part has an end (Huly QB-1304), and an answer made
 *        for a request whose stream has closed leaves nothing (Huly QB-1305). Nor does a streamed response its program
 *        cancels by the session (Huly QB-1338).
 *
 * The server and the client over loopback QUIC. The client's transport is made to stop its part of one stream -- it gives no
 * credit back for a response, or sends no more of a body --, while small requests keep the connection from the QUIC idle timeout. What is read
 * is the server's own count of the streams it keeps state for (`http3_stream_state_count()`).
 *
 * The times are the sweep's (`http3_sweep_streams(now)`), chosen; one case waits for the server's own timer. The rules of
 * the sweep are the engine's cases, `Http3StreamSweep` in http3-output-bounds.cpp.
 *
 * Platforms: wherever QBM_HTTP_HAS_HTTP3 is; needs the TLS test certificates.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <gtest/gtest.h>

#include <qbm/http/http.h>

#if defined(QBM_HTTP_HAS_HTTP3)

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <qb/io/async.h>
#include <qb/io/quic/backend.h>
#include <qb/io/quic/types.h>

#include "../../shared/loopback_server.h"
#include "../../shared/quic_held_backend.h"
#include "../../shared/ssl_test_resource.h"

using namespace std::chrono_literals;

namespace http3_peer_bounds_test {

using Session = qb::http3::DefaultSession;
using Context = qb::http::Context<Session>;
using Stream  = qb::http::ResponseStream<Session>;

/// The native QUIC backend of a peer that stops doing its part on one stream: the credit of `unread` is never given back
/// -- its response is not read --, and what is sent on `stalled` past its first `let_through` bytes stays here -- its body
/// stops arriving. Everything else goes as it is.
class StallingBackend final : public qb::io::quic::backend {
    std::unique_ptr<qb::io::quic::backend> _native  = qb::io::quic::make_native_backend();
    bool                                   _started = false; ///< a native backend starts once: a fresh one for each start
    std::uint64_t                          _passed  = 0;

public:
    std::optional<std::uint64_t> unread;
    std::uint64_t                withheld = 0; ///< the credit kept, in bytes
    std::optional<std::uint64_t> stalled;
    std::uint64_t                let_through = 0;
    std::uint64_t                swallowed   = 0; ///< the sends kept
    /// The streams the other side reset, by the code it gave; the first told of each.
    std::map<std::uint64_t, std::uint64_t> reset_by_the_other;

    void
    configure(qb::io::quic::settings const &config) override {
        if (std::exchange(_started, false))
            _native = qb::io::quic::make_native_backend();
        _native->configure(config);
    }
    void
    start_server(qb::io::endpoint const &local, std::vector<std::string> const &alpn, qb::io::quic::tls_config const &tls) override {
        _started = true;
        _native->start_server(local, alpn, tls);
    }
    void
    start_client(qb::io::endpoint const &local, qb::io::endpoint const &remote, std::vector<std::string> const &alpn,
                 qb::io::quic::tls_config const &tls) override {
        _started = true;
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
    [[nodiscard]] std::chrono::steady_clock::time_point
    next_timeout() const override {
        return _native->next_timeout();
    }
    [[nodiscard]] bool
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
        for (auto const &event : events)
            if (event.type == qb::io::quic::backend_event::kind::stream_closed
                && event.stream_reason == qb::io::quic::stream_close_reason::reset)
                reset_by_the_other.emplace(event.stream_id, event.error_code);
        return events;
    }
    [[nodiscard]] std::uint64_t
    open_stream(qb::io::quic::stream_direction direction) override {
        return _native->open_stream(direction);
    }
    [[nodiscard]] std::uint64_t
    open_stream(std::uint64_t connection_id, qb::io::quic::stream_direction direction) override {
        return _native->open_stream(connection_id, direction);
    }
    void
    send_stream_data(std::uint64_t connection_id, std::uint64_t stream_id, std::span<const std::byte> data, bool fin) override {
        if (stalled && *stalled == stream_id) {
            if (swallowed != 0 || _passed + data.size() > let_through) {
                ++swallowed;
                return;
            }
            _passed += data.size();
        }
        _native->send_stream_data(connection_id, stream_id, data, fin);
    }
    void
    extend_stream_credit(std::uint64_t connection_id, std::uint64_t stream_id, std::uint64_t bytes) override {
        if (unread && *unread == stream_id) {
            withheld += bytes;
            return;
        }
        _native->extend_stream_credit(connection_id, stream_id, bytes);
    }
    void
    reset_stream(std::uint64_t connection_id, std::uint64_t stream_id, std::uint64_t code) override {
        _native->reset_stream(connection_id, stream_id, code);
    }
    void
    stop_stream(std::uint64_t connection_id, std::uint64_t stream_id, std::uint64_t code) override {
        _native->stop_stream(connection_id, stream_id, code);
    }
    void
    send_datagram(std::uint64_t connection_id, std::span<const std::byte> data) override {
        _native->send_datagram(connection_id, data);
    }
    void
    close_connection(std::uint64_t connection_id, std::uint64_t code, std::string_view reason) override {
        _native->close_connection(connection_id, code, reason);
    }
    void
    close(std::uint64_t code, std::string_view reason) override {
        _native->close(code, reason);
    }
    [[nodiscard]] qb::io::quic::stats
    current_stats() const noexcept override {
        return _native->current_stats();
    }
    [[nodiscard]] std::optional<qb::duration>
    smoothed_rtt(std::uint64_t connection_id) const noexcept override {
        return _native->smoothed_rtt(connection_id);
    }
    [[nodiscard]] std::optional<std::uint64_t>
    do_local_streams_left(std::uint64_t connection_id, qb::io::quic::stream_direction direction,
                          qb::io::quic::backend_hook) const noexcept override {
        return _native->local_streams_left(connection_id, direction);
    }
    [[nodiscard]] bool
    do_tells_received_stop_sending(qb::io::quic::backend_hook) const noexcept override {
        return _native->tells_received_stop_sending();
    }
};

class Http3PeerBounds : public ::testing::Test {
protected:
    std::uint16_t                        port   = qb::http::test::ephemeral_udp_port();
    std::unique_ptr<qb::http3::Server<>> server = qb::http3::make_server();
    std::shared_ptr<qb::http3::Client>   client = qb::http3::make_client(origin());
    std::map<int, qb::http::Response>    responses;
    StallingBackend                     *peer  = nullptr;
    int                                  beats = 0;
    /// The producer of the response to `/streamed`, a coroutine that writes for as long as it is let.
    struct {
        std::shared_ptr<Context> context;
        std::weak_ptr<Session>   session;
        std::vector<bool>        drained; ///< what each of its waits answered
        bool                     over = false;
    } producer;

    void
    SetUp() override {
        ASSERT_TRUE(qb::http::test::certs_available()) << "the HTTP/3 system tests need the TLS test certificates";
        client->set_verify_peer(false);
        client->set_auto_reconnect(false);
        client->set_request_timeout(qb::duration::zero()); // the client gives nothing up
        server->router().get("/small", [](std::shared_ptr<Context> ctx) { ctx->text("small"); });
        auto stalling = std::make_unique<StallingBackend>();
        peer          = stalling.get();
        client->set_backend(std::move(stalling));
    }
    void
    TearDown() override {
        client->disconnect();
        if (server)
            server->close();
    }
    [[nodiscard]] std::string
    origin() const {
        return "https://127.0.0.1:" + std::to_string(port);
    }
    void
    listen() {
        server->router().compile();
        ASSERT_TRUE(server->listen(qb::io::uri(origin()), qb::http::test::ssl_cert_path(), qb::http::test::ssl_key_path()));
    }
    void
    ask(int tag, std::string const &path, std::string body = {}) {
        qb::http::Request request{body.empty() ? qb::http::method::GET : qb::http::method::POST, qb::io::uri(origin() + path)};
        if (!body.empty())
            request.body() = std::move(body);
        ASSERT_TRUE(client->push_request(std::move(request), [this, tag](qb::http::Response r) { responses.emplace(tag, std::move(r)); }));
    }
    static bool
    pump(std::function<bool()> const &done, qb::duration budget = 20s) {
        const auto deadline = std::chrono::steady_clock::now() + budget;
        while (!done()) {
            if (std::chrono::steady_clock::now() >= deadline)
                return false;
            if (!qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT))
                std::this_thread::sleep_for(1ms);
        }
        return true;
    }
    /// The same, a small request sent each second: the connection is never idle.
    bool
    pump_never_idle(std::function<bool()> const &done, qb::duration budget) {
        auto next = std::chrono::steady_clock::now();
        return pump(
            [&] {
                if (const auto now = std::chrono::steady_clock::now(); now >= next) {
                    next = now + 1s;
                    ask(1000 + ++beats, "/small");
                }
                return done();
            },
            budget);
    }
    /// What the server keeps for a connection with no request: its peer's control and QPACK streams.
    static constexpr std::size_t own = 3;
    /// The first request of the connection, on stream 0, served and gone. The next one goes on stream 4.
    void
    settle() {
        ask(0, "/small");
        ASSERT_TRUE(pump([&] { return responses.count(0) == 1 && server->http3_stream_state_count() <= own; }));
    }
    /// `/streamed`, by the producer: @p in_its_turn is called once in a turn of its own, after its first wait.
    void
    stream_a_response(std::function<void(Session &)> in_its_turn = {}) {
        server->router().get("/streamed", [this, in_its_turn](std::shared_ptr<Context> ctx) -> qb::io::async::task<void> {
            auto      &told          = producer;
            const auto once          = in_its_turn;
            told.context             = ctx;
            told.session             = ctx->session();
            ctx->response().status() = qb::http::status::OK;
            const auto stream        = ctx->begin_stream();
            const auto piece         = text_of(64 * 1024);
            while (stream->write(piece) != Stream::write_result::closed) {
                if (!stream->needs_drain())
                    continue;
                const bool more = co_await stream->drain();
                told.drained.push_back(more);
                if (!more)
                    break;
                if (once && told.drained.size() == 1) {
                    Session *const here = ctx->session().get(); // held by the server alone
                    once(*here);
                }
            }
            told.over = true;
        });
    }
    /// What the client of a streamed response sees of its cancellation, and what is left of it: nothing.
    void
    ended_for_its_client(int tag, std::uint64_t stream_id) {
        ASSERT_TRUE(pump([&] { return responses.count(tag) == 1; }, 5s)) << "cancelled, and its client never told";
        EXPECT_NE(responses.at(tag).status(), qb::http::status::OK);
        ASSERT_EQ(peer->reset_by_the_other.count(stream_id), 1u);
        EXPECT_EQ(peer->reset_by_the_other.at(stream_id), 0x10cu); // H3_REQUEST_CANCELLED
        EXPECT_TRUE(pump([&] { return server->http3_stream_state_count() <= own; }, 5s)) << "its stream is left open";
        beat();
        EXPECT_TRUE(client->is_connected()) << "the stream alone is to end";
    }
    static std::string
    text_of(std::size_t size) {
        return std::string(size, 'x');
    }
    /// A small request served, its stream closed: the connection is not idle, and what the peer said before it was read.
    void
    beat() {
        const int  tag  = 1000 + ++beats;
        const auto kept = server->http3_stream_state_count();
        ask(tag, "/small");
        ASSERT_TRUE(pump([&] { return responses.count(tag) == 1 && server->http3_stream_state_count() <= kept; }));
        EXPECT_EQ(responses.at(tag).status(), qb::http::status::OK);
    }
    /// The time once the peer takes nothing more of `unread`, whatever `more` offers it.
    std::chrono::steady_clock::time_point
    nothing_moves(std::function<void()> const &more = {}) {
        EXPECT_TRUE(pump([&] { return peer->withheld != 0; })) << "the case proves nothing: the peer took nothing";
        for (std::uint64_t same = 0, was = 0; same < 3; was = peer->withheld) {
            if (more)
                more();
            beat();
            same = peer->withheld == was ? same + 1 : 0;
        }
        return std::chrono::steady_clock::now();
    }
};

// The client gives no credit for a response longer than its window: the server had the whole of it to keep, as long as the
// connection lived. The connection lives on.
TEST_F(Http3PeerBounds, AResponseItsPeerDoesNotTakeIsGivenUp) {
    server->router().get("/large", [](std::shared_ptr<Context> ctx) { ctx->text(text_of(8 * 1024 * 1024)); });
    listen();
    settle();
    peer->unread = 4;
    ask(1, "/large");
    const auto still = nothing_moves();
    EXPECT_EQ(server->http3_stream_state_count(), own + 1);
    EXPECT_EQ(server->http3_sweep_streams(still), 0u);
    beat();
    EXPECT_EQ(server->http3_sweep_streams(still + 30s), 0u);
    beat();
    EXPECT_EQ(server->http3_sweep_streams(still + 30s + 1ms), 1u);
    EXPECT_EQ(server->http3_stream_state_count(), own);
    ASSERT_TRUE(pump([&] { return responses.count(1) == 1; }));
    EXPECT_NE(responses.at(1).status(), qb::http::status::OK);
    beat();
    EXPECT_TRUE(client->is_connected()) << "the stream alone is to end";
}

// The same of a streamed response, its producer still there: its context is cancelled, and the producer told.
TEST_F(Http3PeerBounds, AStreamedResponseItsPeerDoesNotTakeEndsWithItsContext) {
    std::shared_ptr<Context> held;
    std::shared_ptr<Stream>  stream;
    server->router().get("/streamed", [&](std::shared_ptr<Context> ctx) {
        ctx->response().status() = qb::http::status::OK;
        stream                   = ctx->begin_stream();
        held                     = std::move(ctx);
    });
    listen();
    settle();
    peer->unread = 4;
    ask(1, "/streamed");
    ASSERT_TRUE(pump([&] { return stream != nullptr; }));
    const auto piece = text_of(64 * 1024);
    const auto fill  = [&] {
        while (!stream->needs_drain())
            ASSERT_EQ(stream->write(piece), Stream::write_result::taken);
    };
    fill();
    const auto still = nothing_moves(fill);
    EXPECT_NE(stream->pending(), 0u);
    EXPECT_EQ(server->http3_sweep_streams(still), 0u);
    EXPECT_FALSE(held->is_cancelled());
    EXPECT_EQ(server->http3_sweep_streams(still + 31s), 1u);
    EXPECT_TRUE(held->is_cancelled());
    EXPECT_EQ(stream->write(piece), Stream::write_result::closed);
    EXPECT_EQ(server->http3_stream_state_count(), own);
    beat();
    EXPECT_TRUE(client->is_connected());
}

// A server that drains waits for the requests it has: the one whose response its peer does not take is no longer one that
// only the deadline ends.
TEST_F(Http3PeerBounds, ADrainEndsOnceWhatWaitsIsGivenUp) {
    server->router().get("/large", [](std::shared_ptr<Context> ctx) { ctx->text(text_of(8 * 1024 * 1024)); });
    listen();
    settle();
    peer->unread = 4;
    ask(1, "/large");
    const auto                             still = nothing_moves();
    std::optional<qb::http::drain_outcome> outcome;
    ASSERT_TRUE(server->drain(60s, [&](qb::http::drain_outcome how) { outcome = how; }));
    EXPECT_EQ(server->http3_sweep_streams(still), 0u);
    EXPECT_FALSE(outcome);
    EXPECT_EQ(server->http3_sweep_streams(still + 31s), 1u);
    ASSERT_TRUE(pump([&] { return outcome.has_value(); }));
    EXPECT_EQ(*outcome, qb::http::drain_outcome::drained);
}

// A request whose body stops on its way: what came of it was kept as long as the connection lived.
TEST_F(Http3PeerBounds, ARequestWhoseBodyStopsArrivingIsGivenUp) {
    int uploads = 0;
    server->router().post("/upload", [&](std::shared_ptr<Context> ctx) {
        ++uploads;
        ctx->text("whole");
    });
    listen();
    settle();
    peer->stalled     = 4;
    peer->let_through = 128 * 1024;
    ask(1, "/upload", text_of(512 * 1024));
    ASSERT_TRUE(pump([&] { return peer->swallowed != 0 && server->http3_stream_state_count() > own; }))
        << "the case proves nothing: the body did not stop on its way";
    beat();
    beat();
    const auto still = std::chrono::steady_clock::now();
    EXPECT_EQ(server->http3_sweep_streams(still), 0u);
    beat();
    EXPECT_EQ(server->http3_sweep_streams(still + 10s), 0u);
    beat();
    EXPECT_EQ(server->http3_sweep_streams(still + 10s + 1ms), 1u);
    EXPECT_EQ(server->http3_stream_state_count(), own);
    beat();
    EXPECT_EQ(uploads, 0);
    EXPECT_TRUE(client->is_connected()) << "the stream alone is to end";
}

// Clients cancel their requests, and the program answers them all the same, through the sessions it kept: each answer left a
// stream's state and its body until the connection ended, and read as a request in flight.
TEST_F(Http3PeerBounds, ALateAnswerToACancelledRequestKeepsNothing) {
    constexpr std::size_t                 requests = 20; // under the count of premature cancellations that closes a connection
    std::vector<std::shared_ptr<Session>> sessions;
    std::vector<std::shared_ptr<Context>> contexts;
    server->router().get("/held", [&](std::shared_ptr<Context> ctx) {
        sessions.push_back(ctx->session());
        contexts.push_back(ctx); // its work goes on
    });
    listen();
    settle();
    std::vector<qb::http3::request_id> ids;
    for (std::size_t i = 0; i < requests; ++i) {
        ids.push_back(
            client->push_request_with_id(qb::http::Request{qb::http::method::GET, qb::io::uri(origin() + "/held")}, [](qb::http::Response) {}));
        ASSERT_NE(ids.back(), 0u);
    }
    ASSERT_TRUE(pump([&] { return sessions.size() == requests; }));
    for (const auto id : ids)
        EXPECT_TRUE(client->cancel_request(id));
    ASSERT_TRUE(pump([&] { return server->http3_stream_state_count() <= own; })) << "the cancelled requests themselves are kept";

    for (auto const &session : sessions) {
        ASSERT_TRUE(session);
        qb::http::Response late{qb::http::status::OK};
        late.body() = text_of(64 * 1024);
        *session << late;
    }
    beat();
    EXPECT_LE(server->http3_stream_state_count(), own) << "each late answer left a state, and its body, on a stream that is gone";

    // Nothing is in flight: the drain ends as soon as the GOAWAY is acknowledged.
    std::optional<qb::http::drain_outcome> outcome;
    ASSERT_TRUE(server->drain(5s, [&](qb::http::drain_outcome how) { outcome = how; }));
    ASSERT_TRUE(pump([&] { return outcome.has_value(); }));
    EXPECT_EQ(*outcome, qb::http::drain_outcome::drained) << "the states left read as requests in flight";
}

// The whole close of a stream whose handler still works, told with no word of the stop before it, as a native backend
// on ngtcp2 before 1.24.0 tells a STOP_SENDING: the 503 of the cancelled context has no stream to leave on.
TEST_F(Http3PeerBounds, ACancelledRequestWritesNothingOnAStreamThatClosed) {
    std::shared_ptr<Context> held;
    server->router().get("/held", [&](std::shared_ptr<Context> ctx) { held = ctx; });
    auto  watched = std::make_unique<qb::http::test::HeldQuicBackend>();
    auto *probe   = watched.get();
    server->set_backend(std::move(watched));
    listen();
    std::uint64_t connection_id = 0;
    int           late          = 0;
    bool          closed        = false;
    probe->refuse_send          = [&](std::uint64_t id, std::uint64_t stream_id) { // it refuses none: it counts
        connection_id = id;
        late += closed && stream_id == 4;
        return false;
    };
    settle();
    ask(1, "/held");
    ASSERT_TRUE(pump([&] { return held != nullptr; }));
    qb::io::quic::backend_event close;
    close.type          = qb::io::quic::backend_event::kind::stream_closed;
    close.connection_id = connection_id;
    close.stream_id     = 4;
    close.error_code    = 0x10c; // H3_REQUEST_CANCELLED
    close.stream_reason = qb::io::quic::stream_close_reason::reset;
    close.one_half      = false; // the whole of it
    probe->told.push_back(std::move(close));
    closed = true;
    ask(2, "/small"); // its bytes bring the server a drain
    ASSERT_TRUE(pump([&] { return held->is_cancelled() && responses.count(2) == 1; }));
    EXPECT_EQ(late, 0) << "sent on a stream that closed: qb-io keeps an entry for it as long as the connection lives";
    EXPECT_TRUE(pump([&] { return server->http3_stream_state_count() <= own; }, 2s)) << "and a state here";
    held.reset();
}

// The program's own cancellation, its stream there: the client has its answer.
TEST_F(Http3PeerBounds, ARequestItsProgramCancelsHasItsAnswer) {
    std::shared_ptr<Context> held;
    server->router().get("/held", [&](std::shared_ptr<Context> ctx) { held = ctx; });
    listen();
    settle();
    ask(1, "/held");
    ASSERT_TRUE(pump([&] { return held != nullptr; }));
    held->session()->cancel_context("the program's");
    ASSERT_TRUE(pump([&] { return responses.count(1) == 1; }, 5s)) << "cancelled, and its client never told";
    EXPECT_EQ(responses.at(1).status(), qb::http::status::SERVICE_UNAVAILABLE);
    EXPECT_TRUE(pump([&] { return server->http3_stream_state_count() <= own; }, 5s));
}

// The program cancels, by its session, a response that is streamed: its client, who has the head and a part of the body,
// is told that no more of it comes, and the producer that waits is told once.
TEST_F(Http3PeerBounds, AStreamedResponseItsProgramCancelsIsReset) {
    stream_a_response();
    listen();
    settle();
    peer->unread = 4;
    ask(1, "/streamed");
    static_cast<void>(nothing_moves()); // its client has what it took of it, and the producer waits
    ASSERT_FALSE(producer.over);
    const auto waits   = producer.drained.size();
    const auto session = producer.session.lock();
    ASSERT_NE(session, nullptr);
    session->cancel_context("the program's");
    EXPECT_TRUE(producer.context->is_cancelled());
    EXPECT_EQ(producer.context->cancellation_reason(), "the program's");
    EXPECT_FALSE(session->has_active_context());
    ended_for_its_client(1, 4);
    EXPECT_TRUE(producer.over);
    ASSERT_EQ(producer.drained.size(), waits + 1);
    EXPECT_FALSE(producer.drained.back());
}

// The same from a turn of the producer's own, through a reference: the session is let go under the call.
TEST_F(Http3PeerBounds, AStreamedResponseItsProducerCancelsIsReset) {
    stream_a_response([](Session &session) { session.cancel_context("the program's"); });
    listen();
    settle();
    ask(1, "/streamed");
    ASSERT_TRUE(pump([&] { return producer.over; }));
    EXPECT_EQ(producer.drained, std::vector<bool>{true}) << "the write that follows the cancellation is refused";
    EXPECT_TRUE(producer.context->is_cancelled());
    EXPECT_EQ(producer.context->cancellation_reason(), "the program's");
    ended_for_its_client(1, 4);
    EXPECT_TRUE(producer.session.expired());
}

// The transport refuses the reset, for lack of memory say: the session lets go of its context all the same, and the reset
// is asked again.
TEST_F(Http3PeerBounds, AStreamedResponseIsCancelledThoughItsResetIsRefused) {
    auto  watched = std::make_unique<qb::http::test::HeldQuicBackend>();
    auto *probe   = watched.get();
    server->set_backend(std::move(watched));
    stream_a_response();
    listen();
    settle();
    peer->unread = 4;
    ask(1, "/streamed");
    static_cast<void>(nothing_moves());
    const auto session  = producer.session.lock();
    auto       refused  = std::make_shared<int>(0);
    probe->refuse_reset = [refused](std::uint64_t, std::uint64_t) {
        return ++*refused == 1;
    };
    ASSERT_NE(session, nullptr);
    session->cancel_context("the program's");
    EXPECT_EQ(*refused, 1);
    EXPECT_EQ(server->http3_stream_state_count(), own + 1) << "the case proves nothing: its stream is gone";
    EXPECT_TRUE(producer.context->is_cancelled());
    EXPECT_FALSE(session->has_active_context());
    ended_for_its_client(1, 4);
    EXPECT_TRUE(producer.over);
}

// The same from the handler that begins the stream, its request still being routed.
TEST_F(Http3PeerBounds, AStreamedResponseItsHandlerCancelsIsReset) {
    std::shared_ptr<Context>   held;
    std::shared_ptr<Stream>    stream;
    std::optional<std::string> reason;
    Stream::write_result       late = Stream::write_result::taken;
    server->router().get("/streamed", [&](std::shared_ptr<Context> ctx) {
        ctx->response().status() = qb::http::status::OK;
        stream                   = ctx->begin_stream();
        EXPECT_EQ(stream->write("a piece"), Stream::write_result::taken);
        ctx->session()->cancel_context("the program's");
        reason = ctx->cancellation_reason();
        late   = stream->write("one more");
        held   = std::move(ctx);
    });
    listen();
    settle();
    ask(1, "/streamed");
    ASSERT_TRUE(pump([&] { return held != nullptr; }));
    EXPECT_EQ(reason, "the program's");
    EXPECT_EQ(late, Stream::write_result::closed);
    ended_for_its_client(1, 4);
    EXPECT_EQ(held.use_count(), 1) << "its session holds its context still";
}

// A request the program cancels as it is routed, nothing of its answer begun, has its 503 once its handler returns: a
// stream the handler begins after that gathers what is written, and none of it is sent.
TEST_F(Http3PeerBounds, ARequestItsHandlerCancelsHasItsAnswer) {
    std::shared_ptr<Context> held, begun;
    std::shared_ptr<Stream>  stream;
    server->router().get("/held", [&](std::shared_ptr<Context> ctx) {
        ctx->session()->cancel_context("the program's");
        held = std::move(ctx);
    });
    server->router().get("/begun", [&](std::shared_ptr<Context> ctx) {
        ctx->session()->cancel_context("the program's");
        stream = ctx->begin_stream();
        ASSERT_NE(stream, nullptr);
        EXPECT_EQ(stream->framing(), qb::http::stream_framing::buffered);
        EXPECT_EQ(stream->write("a piece"), Stream::write_result::taken);
        begun = std::move(ctx);
    });
    listen();
    settle();
    ask(1, "/held");
    ask(2, "/begun");
    ASSERT_TRUE(pump([&] { return responses.count(1) == 1 && responses.count(2) == 1; }, 5s)) << "cancelled, and its client never told";
    for (const int tag : {1, 2}) {
        EXPECT_EQ(responses.at(tag).status(), qb::http::status::SERVICE_UNAVAILABLE);
        EXPECT_TRUE(responses.at(tag).body().empty());
    }
    EXPECT_TRUE(held->is_cancelled());
    EXPECT_TRUE(begun->is_cancelled());
    EXPECT_TRUE(pump([&] { return server->http3_stream_state_count() <= own; }, 5s));
}

// A session kept past the end of its stream, or of its connection: the program's cancellation finds nothing to end, and the
// request keeps the reason of its own end.
TEST_F(Http3PeerBounds, ACancellationAfterTheEndDoesNothing) {
    auto  watched = std::make_unique<qb::http::test::HeldQuicBackend>();
    auto *probe   = watched.get();
    server->set_backend(std::move(watched));
    std::shared_ptr<Context> held;
    server->router().get("/held", [&](std::shared_ptr<Context> ctx) { held = std::move(ctx); });
    stream_a_response();
    listen();
    int           done = 0; // to the stream `of`, sends and resets
    std::uint64_t of   = 4;
    auto          seen = [&](std::uint64_t, std::uint64_t stream_id) {
        done += stream_id == of;
        return false; // refuses none
    };
    probe->refuse_send = probe->refuse_reset = seen;
    settle();
    const auto id =
        client->push_request_with_id(qb::http::Request{qb::http::method::GET, qb::io::uri(origin() + "/streamed")}, [](qb::http::Response) {});
    ASSERT_NE(id, 0u);
    ASSERT_TRUE(pump([&] { return !producer.drained.empty(); }));
    const auto session = producer.session.lock();
    ASSERT_NE(session, nullptr);
    ASSERT_TRUE(client->cancel_request(id));
    ASSERT_TRUE(pump([&] { return producer.over && server->http3_stream_state_count() <= own; }));
    const auto reason = producer.context->cancellation_reason();
    EXPECT_GT(done, 0) << "the case proves nothing: what is done to the stream is not counted";
    done = 0;
    session->cancel_context("the program's");
    beat();
    EXPECT_EQ(done, 0) << "written or reset on a stream that closed";
    EXPECT_EQ(producer.context->cancellation_reason(), reason);

    ask(1, "/held");
    ASSERT_TRUE(pump([&] { return held != nullptr; }));
    const auto left = held->session();
    of              = left->id();
    client->disconnect();
    ASSERT_TRUE(pump([&] { return held->is_cancelled() && server->http3_stream_state_count() == 0; }));
    done = 0;
    left->cancel_context("the program's");
    for (int turn = 0; turn < 20; ++turn)
        static_cast<void>(qb::io::async::run(EVRUN_NOWAIT));
    EXPECT_EQ(done, 0) << "written or reset on a connection that ended";
    EXPECT_EQ(held->cancellation_reason(), "Session disconnected");
}

// Nor past the end of its server, whether its stream had closed before it or not.
TEST_F(Http3PeerBounds, ACancellationAfterItsServerEndedDoesNothing) {
    std::shared_ptr<Session> open;
    std::shared_ptr<Context> held;
    server->router().get("/held", [&](std::shared_ptr<Context> ctx) {
        open = ctx->session();
        held = std::move(ctx);
    });
    stream_a_response();
    listen();
    settle();
    const auto id =
        client->push_request_with_id(qb::http::Request{qb::http::method::GET, qb::io::uri(origin() + "/streamed")}, [](qb::http::Response) {});
    ASSERT_NE(id, 0u);
    ASSERT_TRUE(pump([&] { return !producer.drained.empty(); }));
    const auto closed = producer.session.lock();
    ASSERT_NE(closed, nullptr);
    ASSERT_TRUE(client->cancel_request(id));
    ASSERT_TRUE(pump([&] { return producer.over && server->http3_stream_state_count() <= own; }));
    ask(1, "/held");
    ASSERT_TRUE(pump([&] { return open != nullptr; }));
    server.reset();
    closed->cancel_context("the program's");
    open->cancel_context("the program's");
}

// The server sweeps by itself, from a timer of each connection's: the response was seen to wait 30 s ago, the next tick ends
// it. (Were a tick to come first, on a slow host, the response would have its 30 s from there: the budget covers it.)
TEST_F(Http3PeerBounds, TheServersOwnTimerGivesUpWhatWaits) {
    server->router().get("/large", [](std::shared_ptr<Context> ctx) { ctx->text(text_of(8 * 1024 * 1024)); });
    listen();
    settle();
    peer->unread = 4;
    ask(1, "/large");
    const auto still = nothing_moves();
    EXPECT_EQ(server->http3_sweep_streams(still - qb::http3::constants::STREAM_IDLE_TIMEOUT), 0u);
    EXPECT_TRUE(pump_never_idle([&] { return server->http3_stream_state_count() <= own; },
                                qb::http3::constants::STREAM_IDLE_TIMEOUT + 3 * qb::http3::constants::CLEANUP_INTERVAL));
    EXPECT_TRUE(client->is_connected());
}

} // namespace http3_peer_bounds_test

#else // !QBM_HTTP_HAS_HTTP3

TEST(Http3PeerBounds, SkippedWithoutHttp3) {
    GTEST_SKIP() << "HTTP/3 is not built: QBM_HTTP_HAS_HTTP3 is off";
}

#endif
