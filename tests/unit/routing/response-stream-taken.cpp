/**
 * @file qbm/http/tests/unit/routing/response-stream-taken.cpp
 * @brief What `ResponseStream::written()` tells after a `write()` that threw (Huly QB-1284): whether the piece was taken,
 *        whatever the place the exception left from, so that a producer that tries again never sends a piece twice.
 *
 * A session of the test offers the `streaming_session` hooks and throws where a case asks: before it took anything of a
 * piece, once it holds a part of it, or once it holds it whole -- the ways a real one's allocation or a handler under its
 * sends leaves. Two of them: one read by what it has queued, as HTTP/1.1 and HTTP/2 are, and one that counts what it took
 * and whose peer acknowledges under the write itself, as HTTP/3's may. For each framing, with a content coding and
 * without.
 *
 * Platforms: every platform; no socket, no thread, no clock.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <cstddef>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include <qbm/http/http.h>
#include <qbm/http/routing/context.h>
#include <qbm/http/routing/response_stream.h>
#include <qbm/http/sse.h>

namespace response_stream_taken_test {

template <typename Session, typename Server>
void
check_session_watermark() {
    Server  server;
    Session session(server);
    static_assert(noexcept(session.set_stream_high_watermark(42)));
    EXPECT_EQ(&session.set_stream_high_watermark(42), &session);
    EXPECT_EQ(session.stream_high_watermark(), 42u);
    session.set_stream_high_watermark(0);
    EXPECT_EQ(session.stream_high_watermark(), 0u);
}

TEST(ResponseStream, SessionsReturnTheConfiguredWatermarkIncludingZero) {
    qb::io::async::init();
    check_session_watermark<qb::http::DefaultSession, qb::http::Server<qb::http::DefaultSession>>();
#ifdef QB_HAS_SSL // the HTTP/2 server session runs over TLS
    check_session_watermark<qb::http2::DefaultSession, qb::http2::Server<qb::http2::DefaultSession>>();
#endif
#ifdef QBM_HTTP_HAS_HTTP3
    check_session_watermark<qb::http3::DefaultSession, qb::http3::Server<qb::http3::DefaultSession>>();
#endif
}

/// Where the next write throws from.
enum class leaves { returning, before, in_part, after };

/// What a session's own work throws, in these cases.
struct refused : std::runtime_error {
    refused()
        : std::runtime_error("the session's own work threw") {}
};

/// The hooks of a streaming session over a string: `wire` is what it took, framed.
template <typename Derived>
struct session_double {
    std::string wire;
    std::size_t acknowledged = 0;
    leaves      next         = leaves::returning;
    bool        delimits     = false;
    bool        throw_at_end = false;
    bool        ended        = false;
    bool        aborted      = false;

    Derived &
    operator<<(qb::http::Response const &) {
        return static_cast<Derived &>(*this);
    }
    [[nodiscard]] bool
    stream_can_answer(qb::http::Context<Derived> &) const noexcept {
        return true;
    }
    [[nodiscard]] bool
    stream_request_is_head(qb::http::Context<Derived> const &) const noexcept {
        return false;
    }
    [[nodiscard]] bool
    stream_delimits_messages() const noexcept {
        return delimits;
    }
    [[nodiscard]] bool
    stream_head(qb::http::Context<Derived> &, std::shared_ptr<qb::http::ResponseStream<Derived>> const &) {
        return true;
    }
    void
    stream_write(qb::http::ResponseStream<Derived> const &, std::string_view bytes) {
        take(bytes);
    }
    void
    stream_write(qb::http::ResponseStream<Derived> const &, qb::http::Chunk const &chunk) {
        qb::allocator::pipe<char> framed;
        framed << chunk;
        take(framed.view());
    }
    [[nodiscard]] std::size_t
    stream_pending(qb::http::ResponseStream<Derived> const &) const noexcept {
        return wire.size() - acknowledged;
    }
    [[nodiscard]] std::size_t
    stream_high_watermark() const noexcept {
        return std::size_t{1} << 20;
    }
    [[nodiscard]] std::size_t
    stream_write_cap() const noexcept {
        return std::size_t{4} << 20;
    }
    void
    stream_end(qb::http::ResponseStream<Derived> const &, bool chunked) {
        if (chunked)
            wire += "0\r\n\r\n";
        ended = true;
        if (std::exchange(throw_at_end, false))
            throw refused{};
    }
    void
    stream_abort(qb::http::ResponseStream<Derived> const &) noexcept {
        aborted = true;
    }

private:
    void
    take(std::string_view bytes) {
        const auto from = std::exchange(next, leaves::returning);
        if (from == leaves::before)
            throw refused{};
        if (from == leaves::in_part)
            wire += bytes.substr(0, bytes.size() / 2);
        else
            wire += bytes;
        static_cast<Derived &>(*this).took();
        if (from != leaves::returning)
            throw refused{};
    }
};

/// Read by what it has queued.
struct QueueSession : session_double<QueueSession> {
    void
    took() noexcept {}
};

/// Counts what it took, and its peer acknowledges all of it under the write: what it holds tells nothing.
struct CountingSession : session_double<CountingSession> {
    void
    took() noexcept {
        acknowledged = wire.size();
    }
    [[nodiscard]] std::uint64_t
    stream_taken(qb::http::ResponseStream<CountingSession> const &) const noexcept {
        return wire.size();
    }
};

/// A coding that writes each byte between brackets, and `.` at the end; it fails where a case asks.
struct Bracketing final : qb::http::stream_filter {
    bool &throw_in_code;
    bool &throw_in_finish;
    Bracketing(bool &in_code, bool &in_finish)
        : throw_in_code(in_code)
        , throw_in_finish(in_finish) {}
    [[nodiscard]] std::string_view
    name() const noexcept override {
        return "x-bracketing";
    }
    [[nodiscard]] std::size_t
    bound(std::size_t piece) const noexcept override {
        return piece * 3 + 1;
    }
    [[nodiscard]] bool
    code(std::string_view piece, std::string &out) override {
        for (const char c : piece) {
            out += '[';
            out += c;
            if (std::exchange(throw_in_code, false))
                throw refused{};
            out += ']';
        }
        return true;
    }
    [[nodiscard]] bool
    finish(std::string &out) override {
        if (std::exchange(throw_in_finish, false))
            throw refused{};
        out += '.';
        return true;
    }
};

/// One streamed answer over a session of the test.
template <typename Session>
struct Answer {
    using Stream  = qb::http::ResponseStream<Session>;
    using Context = qb::http::Context<Session>;

    std::shared_ptr<Session> session  = std::make_shared<Session>();
    int                      finished = 0; ///< the context's completions
    std::shared_ptr<Context> ctx      = std::make_shared<Context>(
        qb::http::Request{}, qb::http::Response{}, session, [this](Context &) { ++finished; }, std::weak_ptr<qb::http::RouterCore<Session>>{});
    bool                    throw_in_code   = false;
    bool                    throw_in_finish = false;
    std::shared_ptr<Stream> stream;

    void
    begin(qb::http::stream_framing framing, std::size_t length, bool coded) {
        ctx->request().major_version = 1;
        ctx->request().minor_version = 1;
        session->delimits            = framing == qb::http::stream_framing::end_of_stream;
        if (framing == qb::http::stream_framing::content_length)
            ctx->response().set_header("Content-Length", std::to_string(length));
        if (coded)
            ctx->add_lifecycle_hook([this](Context &context, qb::http::HookPoint point) {
                if (point == qb::http::HookPoint::PRE_RESPONSE_SEND)
                    context.set_stream_coding(std::make_unique<Bracketing>(throw_in_code, throw_in_finish));
            });
        stream = ctx->begin_stream();
        ASSERT_TRUE(stream);
        ASSERT_EQ(stream->framing(), framing);
        ASSERT_EQ(stream->filter() != nullptr, coded);
    }
    /// Write @p piece the way the class says to: again only when a write that threw did not count it. The throws it met.
    int
    produce(std::string_view piece) {
        for (int thrown = 0;; ++thrown) {
            const auto before = stream->written();
            try {
                EXPECT_EQ(stream->write(piece), Stream::write_result::taken);
                return thrown;
            } catch (refused const &) {
                if (stream->written() != before)
                    return thrown + 1;
            }
        }
    }
    /// The body on the wire, its framing taken off.
    [[nodiscard]] std::string
    body() const {
        if (stream->framing() != qb::http::stream_framing::chunked)
            return session->wire;
        std::string      out;
        std::string_view left{session->wire};
        while (!left.empty()) {
            const auto line = left.find("\r\n");
            if (line == std::string_view::npos)
                return "(a size line cut short)";
            const std::size_t size = std::stoul(std::string(left.substr(0, line)), nullptr, 16);
            left.remove_prefix(line + 2);
            if (left.size() < size + 2)
                return "(a chunk cut short)";
            out += left.substr(0, size);
            left.remove_prefix(size + 2);
        }
        return out;
    }
};

TEST(ResponseStream, AnAsyncEventIsTakenBeforeTheNextOneWaits) {
    qb::io::async::init();
    Answer<QueueSession> answer;
    answer.begin(qb::http::stream_framing::end_of_stream, 0, false);
    answer.stream->set_watermarks(1, 0);
    using Events = qb::http::sse::Stream<QueueSession>;
    auto events  = std::make_shared<Events>(answer.stream);
    bool first = false, second = false;
    auto producer = [&]() -> qb::io::async::task<void> {
        auto result = co_await events->send_async({.data = "first"});
        EXPECT_EQ(result, Events::write_result::taken);
        first  = true;
        result = co_await events->send_async({.data = "second"});
        EXPECT_EQ(result, Events::write_result::closed);
        second = true;
    };
    auto task = producer();
    task.handle().resume();
    for (int i = 0; i < 10; ++i)
        qb::io::async::run(EVRUN_NOWAIT);
    EXPECT_TRUE(first);
    EXPECT_FALSE(second);
    EXPECT_EQ(events->events_sent(), 1u);
    events->abort();
    for (int i = 0; i < 10 && !second; ++i)
        qb::io::async::run(EVRUN_NOWAIT);
    EXPECT_TRUE(second);
    EXPECT_EQ(answer.session->wire, "data: first\n\n");
}

TEST(ResponseStream, ASecondDrainLeavesTheFirstCallbackWaiting) {
    qb::io::async::init();
    Answer<QueueSession> answer;
    answer.begin(qb::http::stream_framing::end_of_stream, 0, false);
    answer.stream->set_watermarks(1, 0);
    ASSERT_EQ(answer.stream->write("x"), Answer<QueueSession>::Stream::write_result::taken);
    int                                 first = 0, second = 0;
    qb::http::sse::Stream<QueueSession> events(answer.stream);
    EXPECT_FALSE(events.on_drain({}));
    EXPECT_TRUE(events.on_drain([&] { ++first; }));
    EXPECT_FALSE(answer.stream->on_drain([&] { ++second; }));
    bool resumed = false, room = true;
    auto writer = [&]() -> qb::io::async::task<void> {
        room    = co_await answer.stream->drain();
        resumed = true;
    };
    auto task = writer();
    task.handle().resume();
    for (int i = 0; i < 10; ++i)
        qb::io::async::run(EVRUN_NOWAIT);
    EXPECT_TRUE(resumed);
    EXPECT_FALSE(room);
    answer.stream->notify_drain(0);
    for (int i = 0; i < 10; ++i)
        qb::io::async::run(EVRUN_NOWAIT);
    EXPECT_EQ(first, 1);
    EXPECT_EQ(second, 0);
    auto next = writer();
    next.handle().resume();
    EXPECT_FALSE(events.on_drain([&] { ++second; }));
    answer.stream->notify_drain(0);
    for (int i = 0; i < 10; ++i)
        qb::io::async::run(EVRUN_NOWAIT);
    EXPECT_TRUE(room);
    EXPECT_EQ(second, 0);
    answer.stream->end();
}

constexpr qb::http::stream_framing kFramings[] = {
    qb::http::stream_framing::chunked, qb::http::stream_framing::content_length, qb::http::stream_framing::end_of_stream
};

template <typename Session>
struct ResponseStreamTaken : ::testing::Test {};
using Sessions = ::testing::Types<QueueSession, CountingSession>;
TYPED_TEST_SUITE(ResponseStreamTaken, Sessions);

/// @test A producer that writes a piece again when `written()` did not count it sends each piece once.
TYPED_TEST(ResponseStreamTaken, AProducerThatTriesAgainSendsEachPieceOnce) {
    for (const auto framing : kFramings) {
        for (const auto from : {leaves::before, leaves::after}) {
            SCOPED_TRACE("framing " + std::to_string(static_cast<int>(framing)) + ", from " + std::to_string(static_cast<int>(from)));
            Answer<TypeParam> answer;
            ASSERT_NO_FATAL_FAILURE(answer.begin(framing, 9, false));
            EXPECT_EQ(answer.produce("one"), 0);
            answer.session->next = from;
            EXPECT_EQ(answer.produce("two"), 1) << "the exception did not leave the write";
            EXPECT_EQ(answer.stream->written(), 6u);
            EXPECT_EQ(answer.produce("six"), 0);
            answer.stream->end();
            EXPECT_EQ(answer.body(), "onetwosix");
            EXPECT_TRUE(answer.session->ended) << "the message was whole and did not end";
            EXPECT_FALSE(answer.session->aborted);
            EXPECT_EQ(answer.ctx->streamed_bytes(), 9u);
            EXPECT_EQ(answer.finished, 1);
        }
    }
}

/// @test A piece the session holds in part leaves nothing to go on from: the exchange ends, and no write is taken again.
TYPED_TEST(ResponseStreamTaken, APieceHeldInPartEndsTheExchange) {
    for (const auto framing : kFramings) {
        SCOPED_TRACE("framing " + std::to_string(static_cast<int>(framing)));
        Answer<TypeParam> answer;
        ASSERT_NO_FATAL_FAILURE(answer.begin(framing, 9, false));
        EXPECT_EQ(answer.produce("one"), 0);
        answer.session->next = leaves::in_part;
        EXPECT_THROW((void) answer.stream->write("two"), refused);
        EXPECT_EQ(answer.stream->written(), 3u);
        EXPECT_TRUE(answer.stream->aborted());
        EXPECT_TRUE(answer.session->aborted);
        EXPECT_EQ(answer.stream->write("two"), Answer<TypeParam>::Stream::write_result::closed);
        EXPECT_EQ(answer.finished, 1);
    }
}

/// @test Under a content coding a piece the session holds is counted; one its coder consumed and the session did not take
///       ends the exchange, since it cannot be coded again.
TYPED_TEST(ResponseStreamTaken, ACodedPieceIsCountedOrEndsTheExchange) {
    for (const auto framing : {qb::http::stream_framing::chunked, qb::http::stream_framing::end_of_stream}) {
        SCOPED_TRACE("framing " + std::to_string(static_cast<int>(framing)));
        Answer<TypeParam> taken;
        ASSERT_NO_FATAL_FAILURE(taken.begin(framing, 0, true));
        taken.session->next = leaves::after;
        EXPECT_EQ(taken.produce("ab"), 1);
        EXPECT_EQ(taken.produce("c"), 0);
        taken.stream->end();
        EXPECT_EQ(taken.body(), "[a][b][c].");
        EXPECT_EQ(taken.ctx->streamed_bytes(), 3u);
        EXPECT_FALSE(taken.session->aborted);

        for (const bool in_code : {false, true}) {
            Answer<TypeParam> lost;
            ASSERT_NO_FATAL_FAILURE(lost.begin(framing, 0, true));
            EXPECT_EQ(lost.produce("ab"), 0);
            lost.throw_in_code = in_code;
            lost.session->next = in_code ? leaves::returning : leaves::before;
            EXPECT_THROW((void) lost.stream->write("c"), refused);
            EXPECT_EQ(lost.stream->written(), 2u);
            EXPECT_TRUE(lost.session->aborted) << (in_code ? "the coder threw" : "the session refused the coded piece");
            EXPECT_EQ(lost.stream->write("c"), Answer<TypeParam>::Stream::write_result::closed);
            EXPECT_EQ(lost.finished, 1);
        }
    }
}

/// @test What throws at the end of a coded body: the message ends when the session holds the coding's tail, and the
///       exchange ends when it does not; the context completes once either way.
TYPED_TEST(ResponseStreamTaken, ACodingsTailThatThrowsEndsTheMessageOrTheExchange) {
    enum class at { finish, tail_refused, tail_held };
    for (const auto framing : {qb::http::stream_framing::chunked, qb::http::stream_framing::end_of_stream}) {
        for (const auto place : {at::finish, at::tail_refused, at::tail_held}) {
            SCOPED_TRACE("framing " + std::to_string(static_cast<int>(framing)) + ", place " + std::to_string(static_cast<int>(place)));
            Answer<TypeParam> answer;
            ASSERT_NO_FATAL_FAILURE(answer.begin(framing, 0, true));
            EXPECT_EQ(answer.produce("ab"), 0);
            answer.throw_in_finish = place == at::finish;
            answer.session->next   = place == at::finish ? leaves::returning : place == at::tail_refused ? leaves::before : leaves::after;
            EXPECT_THROW(answer.stream->end(), refused);
            EXPECT_TRUE(answer.stream->ended());
            EXPECT_EQ(answer.finished, 1);
            EXPECT_EQ(answer.session->ended, place == at::tail_held);
            EXPECT_EQ(answer.session->aborted, place != at::tail_held);
            if (place == at::tail_held) {
                EXPECT_EQ(answer.body(), "[a][b].");
            }
            answer.stream->end(); // idempotent
            EXPECT_EQ(answer.finished, 1);
        }
    }
}

} // namespace response_stream_taken_test
