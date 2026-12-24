/**
 * @file qbm/http/tests/system/http3/http3-answer-alloc-failure.cpp
 * @brief An HTTP/3 answer whose memory is refused, at each place of its making, is whole or its stream is reset: its client
 *        never waits, its context is released, its connection serves on (Huly QB-1284).
 *
 * One request for each allocation of an answer, that one refused, all on one connection: a whole answer with a body and
 * trailers, one to a HEAD, one without content, one refused by the router; a streamed one whose producer lets go what
 * throws, one whose producer goes on and writes again the pieces `written()` does not count, one it gives up, one that
 * `begin_stream()` gathers, one whose head or end HTTP/3 refuses, one ended on a later turn. A streamed answer that waits
 * for the peer meets its refusals where acknowledgements write the rest of it, and tell its producer. The whole answer and
 * the streamed one are swept with several refusals in a row too, where the others meet what the first one asked for, a
 * reset among it: an answer the connection has leaves once there is memory.
 *
 * Each sweep runs past the answer's last allocation, and tells what became of each place: an answer the connection already
 * had is never reset for a send refused after it.
 *
 * Built in the binary of http3-generation-alloc-failure.cpp, whose global allocation functions it arms.
 *
 * Platforms: as that file's.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <iostream>
#include <memory>
#include <new>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include <qb/io/async.h>
#include <qbm/http/http.h>

#include "../../shared/loopback_server.h"
#include "../../shared/quic_held_backend.h"
#include "../../shared/ssl_test_resource.h"

using namespace std::chrono_literals;

namespace http3_generation_alloc_failure_test { // http3-generation-alloc-failure.cpp's: read there by every allocation
extern thread_local std::size_t t_fail_in;
extern thread_local std::size_t t_fail_more;
extern thread_local bool        t_fired;
} // namespace http3_generation_alloc_failure_test

namespace http3_answer_alloc_failure_test {

using http3_generation_alloc_failure_test::t_fail_in;
using http3_generation_alloc_failure_test::t_fail_more;
using http3_generation_alloc_failure_test::t_fired;

/// The armed allocation is counted down while a window is open, across all of them.
struct Window {
    std::size_t &left;
    explicit Window(std::size_t &l) noexcept
        : left(l) {
        t_fail_in = left;
    }
    Window(Window const &)            = delete;
    Window &operator=(Window const &) = delete;
    ~Window() noexcept {
        left = std::exchange(t_fail_in, 0);
    }
};
/// Closed for the case's own work under a window.
struct Pause {
    std::size_t left                = std::exchange(t_fail_in, 0);
    Pause()                         = default;
    Pause(Pause const &)            = delete;
    Pause &operator=(Pause const &) = delete;
    ~Pause() noexcept {
        t_fail_in = left;
    }
};

class Session;
using Context = qb::http::Context<Session>;
using Stream  = qb::http::ResponseStream<Session>;

class Server;
class Session : public qb::http3::use<Session>::session<Server> {
public:
    explicit Session(Server &server)
        : session(server) {}
};

/// The server, whose acknowledgements can be read under the window.
class Server : public qb::http3::use<Server>::server<Session> {
public:
    std::size_t *acknowledged = nullptr; ///< the count of the window an acknowledgement opens, when one is asked

protected:
    using Base = qb::http3::use<Server>::server<Session>;
    void
    dispatch(qb::io::async::quic::event::stream_data_acked const &ev) override {
        if (!acknowledged)
            return Base::dispatch(ev);
        const Window window(*acknowledged);
        Base::dispatch(ev);
    }
};

/// MSVC's debug STL allocates a container proxy in moves the standard makes noexcept: a failure injected there terminates
/// in the library.
constexpr bool kStlAllocatesInNoexcept =
#if defined(_ITERATOR_DEBUG_LEVEL) && _ITERATOR_DEBUG_LEVEL > 0
    true;
#else
    false;
#endif

class Http3AnswerAllocFailure : public ::testing::Test {
protected:
    static constexpr char const *kPieces[] = {
        "the first piece, long enough to allocate;", "the second piece, long enough to allocate;", "the third piece, long enough to allocate;"
    };
    static constexpr char const *kTrailer = "a trailer's value, long enough to allocate";

    std::uint16_t                      port   = qb::http::test::ephemeral_udp_port();
    std::unique_ptr<Server>            server = std::make_unique<Server>();
    std::shared_ptr<qb::http3::Client> client = qb::http3::make_client(origin());
    std::string                        expected;
    std::size_t                        left = 0;       ///< the allocations still made before the refused one
    std::weak_ptr<Context>             context;        ///< the request's, while anything holds it
    std::uint64_t                      connection = 0; ///< the connection it came on
    std::size_t                        sent_hooks = 0; ///< its POST_RESPONSE_SEND, times run
    std::size_t                        requests   = 0; ///< the requests handled
    std::size_t                        in_writes  = 0; ///< the allocations refused inside a write(), as its producer tells

    void
    SetUp() override {
        if (kStlAllocatesInNoexcept)
            GTEST_SKIP() << "MSVC's debug STL allocates in noexcept moves: a failure injected there terminates in the library";
        ASSERT_TRUE(qb::http::test::certs_available()) << "the HTTP/3 system tests need the TLS test certificates";
        for (auto const *piece : kPieces)
            expected += piece;
        client->set_verify_peer(false);
        server->router().get("/plain", [](std::shared_ptr<Context> ctx) { ctx->text("ok"); });
    }
    void
    TearDown() override {
        client->disconnect();
        server->close();
    }
    [[nodiscard]] std::string
    origin() const {
        return "https://127.0.0.1:" + std::to_string(port);
    }
    void
    listen(qb::io::quic::settings const &settings = {}) {
        server->set_settings(settings);
        server->router().compile();
        ASSERT_TRUE(server->listen(qb::io::uri(origin()), qb::http::test::ssl_cert_path(), qb::http::test::ssl_key_path()));
        ASSERT_TRUE(ask(qb::http::method::GET, "/plain").has_value()); // the connection, up and settled
    }
    static bool
    pump(std::function<bool()> const &done) {
        const auto deadline = std::chrono::steady_clock::now() + 20s;
        while (!done()) {
            if (std::chrono::steady_clock::now() >= deadline)
                return false;
            if (!qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT))
                std::this_thread::sleep_for(1ms);
        }
        return true;
    }
    std::optional<qb::http::Response>
    ask(qb::http::Method method, std::string const &path) {
        const auto answer = std::make_shared<std::optional<qb::http::Response>>();
        EXPECT_TRUE(client->push_request(qb::http::Request{method, qb::io::uri(origin() + path)},
                                         [answer](qb::http::Response response) { *answer = std::move(response); }));
        EXPECT_TRUE(pump([&] { return answer->has_value(); })) << "the client waits";
        return *answer;
    }
    /// What a handler does first: its request watched, for the sweep to judge.
    void
    watch(std::shared_ptr<Context> const &ctx) {
        context    = ctx;
        connection = ctx->session()->connection_id();
        sent_hooks = 0;
        ++requests;
        ctx->add_lifecycle_hook(
            [this](Context &, qb::http::HookPoint point) { sent_hooks += point == qb::http::HookPoint::POST_RESPONSE_SEND ? 1 : 0; });
    }

    struct answer_wanted {
        qb::http::Method method   = qb::http::method::GET;
        qb::http::Status status   = qb::http::status::OK;
        bool             body     = true;
        bool             trailer  = true;
        bool             watched  = true;  ///< a handler of the case's made it
        bool             given_up = false; ///< never whole: the producer gives it up
        std::size_t      in_a_row = 1;     ///< the allocations refused, one after the other
    };
    /// One request of `path` for each allocation under the windows of its answer, that one refused. Returns how many were
    /// answered whole, and how many failed.
    std::pair<std::size_t, std::size_t>
    sweep(std::string const &path, answer_wanted const &wanted) {
        std::size_t whole = 0, failed = 0;
        for (std::size_t place = 1; place < 4096; ++place) {
            SCOPED_TRACE(path + ", the allocation " + std::to_string(place) + " refused, " + std::to_string(wanted.in_a_row) + " in a row");
            left                = place;
            t_fired             = false;
            t_fail_more         = wanted.in_a_row - 1;
            const auto before   = connection;
            const auto written  = in_writes;
            const auto handled  = requests;
            const auto response = ask(wanted.method, path);
            t_fail_more         = 0;
            const bool fired    = t_fired;
            if (!response)
                break;
            if (wanted.watched) {
                EXPECT_EQ(requests, handled + 1);
                EXPECT_TRUE(pump([&] { return context.expired(); })) << "the request's context is kept";
            }
            if (response->status() == wanted.status) {
                EXPECT_FALSE(wanted.given_up) << "an answer its producer gave up reads whole";
                EXPECT_EQ(response->body().as<std::string>(), wanted.body ? expected : "");
                EXPECT_EQ(response->trailers().header("x-sum"), wanted.trailer ? kTrailer : "");
                EXPECT_EQ(sent_hooks, wanted.watched ? 1u : 0u);
                ++whole;
            } else {
                EXPECT_EQ(in_writes, written) << "a producer that writes again what was not taken lost the answer to a piece";
                EXPECT_TRUE(fired || wanted.given_up) << "nothing was refused: " << response->status().code();
                EXPECT_GE(response->status().code(), 500);
                // A 500 or a 503 of the server's is an answer, sent as any; the client's own word is for a reset.
                EXPECT_EQ(sent_hooks, response->failure ? 0u : 1u) << "answered " << response->status().code();
                ++failed;
            }
            if (wanted.watched && before != 0 && place != 1) {
                EXPECT_EQ(connection, before) << "the connection of the answers before was closed";
            }
            if (HasFailure() || !fired) {
                EXPECT_GT(place, 1u) << "no allocation of the answer was reached: the sweep proves nothing";
                std::cout << "[answer] " << path << ", " << wanted.in_a_row << " in a row: " << place - 1 << " places, " << whole << " whole, "
                          << failed << " failed\n";
                break;
            }
        }
        return {whole, failed};
    }
};

TEST_F(Http3AnswerAllocFailure, AWholeAnswerIsWholeOrItsStreamIsReset) {
    const auto handler = [this](std::shared_ptr<Context> ctx) {
        watch(ctx);
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = expected;
        ctx->response().trailers().set_header("x-sum", kTrailer);
        const Window window(left);
        ctx->complete();
    };
    server->router().get("/whole", handler);
    server->router().head("/whole", handler);
    server->router().get("/without-content", [this](std::shared_ptr<Context> ctx) {
        watch(ctx);
        ctx->response().status() = qb::http::status::NO_CONTENT;
        ctx->response().body()   = expected;
        const Window window(left);
        ctx->complete();
    });
    listen();
    const auto [whole, failed] = sweep("/whole", {});
    EXPECT_GT(whole, 1u) << "a send refused after the connection had the answer is asked again: the answer is whole";
    EXPECT_GT(failed, 1u);
    sweep("/whole", {.method = qb::http::method::HEAD, .body = false, .trailer = false});
    sweep("/without-content", {.status = qb::http::status::NO_CONTENT, .body = false, .trailer = false});
    for (const std::size_t in_a_row : {2u, 3u, 8u}) {
        const auto [again, lost] = sweep("/whole", {.in_a_row = in_a_row});
        EXPECT_GT(again, 1u) << "an answer the connection has waits for memory, however long";
    }
}

// A program that writes its answer to the session itself hears what refuses its memory, and answers again: what threw had
// taken nothing, or the answer was taken and the second one is refused.
TEST_F(Http3AnswerAllocFailure, AnAnswerItsProgramWritesAgainWhenThatThrowsIsWhole) {
    server->router().get("/written", [this](std::shared_ptr<Context> ctx) {
        watch(ctx);
        qb::http::Response response{qb::http::status::OK};
        response.body() = expected;
        response.trailers().set_header("x-sum", kTrailer);
        const auto session = ctx->session();
        try {
            const Window window(left);
            *session << response;
        } catch (std::bad_alloc const &) {
            *session << response;
        }
    });
    listen();
    const auto [whole, failed] = sweep("/written", {});
    EXPECT_GT(whole, 1u);
    EXPECT_EQ(failed, 0u);
}

TEST_F(Http3AnswerAllocFailure, AStreamedAnswerWhoseProducerLetsGoWhatThrowsIsWholeOrItsStreamIsReset) {
    const auto streamed = [this](bool trailer) {
        return [this, trailer](std::shared_ptr<Context> ctx) {
            watch(ctx);
            ctx->response().status() = qb::http::status::OK;
            const Window window(left);
            const auto   stream = ctx->begin_stream();
            if (!stream)
                return;
            for (auto const *piece : kPieces)
                static_cast<void>(stream->write(piece));
            if (trailer) {
                const Pause pause;
                ctx->response().trailers().set_header("x-sum", kTrailer);
            }
            stream->end();
        };
    };
    server->router().get("/stream", streamed(true));
    server->router().head("/stream", streamed(true));
    server->router().get("/stream-without-trailers", streamed(false)); // its FIN leaves alone
    listen();
    const auto [whole, failed] = sweep("/stream-without-trailers", {.trailer = false});
    EXPECT_GT(whole, 1u);
    EXPECT_GT(failed, 1u);
    for (const std::size_t in_a_row : {1u, 2u, 3u, 5u, 8u}) { // what gives the answer up is refused its memory too
        const auto [again, lost] = sweep("/stream", {.in_a_row = in_a_row});
        if (in_a_row == 1) { // more of them reach a write() of its producer from nearly every place
            EXPECT_GT(again, 1u);
        }
        EXPECT_GT(lost, 1u);
        sweep("/stream", {.method = qb::http::method::HEAD, .body = false, .trailer = false, .in_a_row = in_a_row});
    }
}

TEST_F(Http3AnswerAllocFailure, AStreamedAnswerWhoseProducerWritesAgainWhatWasNotTakenHasNoPieceTwice) {
    // Streamed, and gathered in the response for its length is not known to be one: written() tells the same of both.
    const auto again = [this](bool gathered) {
        return [this, gathered](std::shared_ptr<Context> ctx) {
            watch(ctx);
            ctx->response().status() = qb::http::status::OK;
            if (gathered)
                ctx->response().set_header("transfer-encoding", "gzip, chunked");
            const Window            window(left);
            std::shared_ptr<Stream> stream;
            try {
                stream = ctx->begin_stream();
            } catch (std::bad_alloc const &) {
            }
            if (!stream)
                return;
            const bool head_refused = t_fired;
            for (auto const *piece : kPieces) {
                const auto before = stream->written();
                try {
                    static_cast<void>(stream->write(piece));
                } catch (std::bad_alloc const &) {
                    if (stream->written() == before)
                        static_cast<void>(stream->write(piece));
                }
            }
            in_writes += t_fired && !head_refused ? 1 : 0;
            {
                const Pause pause;
                if (gathered)
                    ctx->response().remove_header("transfer-encoding"); // HTTP/3 has none; the head has not left yet
                else
                    ctx->response().trailers().set_header("x-sum", kTrailer);
            }
            try {
                stream->end();
            } catch (std::bad_alloc const &) {
            }
        };
    };
    server->router().get("/again", again(false));
    server->router().get("/gathered-again", again(true));
    listen();
    sweep("/again", {});
    EXPECT_GT(in_writes, 1u) << "the case proves nothing: no allocation of a write() was refused";
    in_writes = 0;
    sweep("/gathered-again", {.trailer = false});
    EXPECT_GE(in_writes, 1u) << "the case proves nothing: no allocation of a gathered write() was refused";
}

TEST_F(Http3AnswerAllocFailure, AStreamedAnswerGivenUpIsReset) {
    server->router().get("/given-up", [this](std::shared_ptr<Context> ctx) {
        watch(ctx);
        ctx->response().status() = qb::http::status::OK;
        const Window window(left);
        const auto   stream = ctx->begin_stream();
        if (stream)
            static_cast<void>(stream->write(kPieces[0]));
    });
    // Gathered, for its length is not known to be one: given up, it is a 500.
    server->router().get("/gathered-given-up", [this](std::shared_ptr<Context> ctx) {
        watch(ctx);
        ctx->response().status() = qb::http::status::OK;
        ctx->response().set_header("transfer-encoding", "gzip, chunked");
        const Window window(left);
        const auto   stream = ctx->begin_stream();
        if (stream)
            static_cast<void>(stream->write(kPieces[0]));
    });
    listen();
    sweep("/given-up", {.given_up = true});
    sweep("/gathered-given-up", {.status = qb::http::status::INTERNAL_SERVER_ERROR, .body = false, .trailer = false});
}

// A head and a trailer section HTTP/3 refuses for what they say: the answer is given up, and what that takes may be refused.
TEST_F(Http3AnswerAllocFailure, AStreamedAnswerThatCannotBeSentIsResetWhateverIsRefused) {
    const auto refused_head = [this](std::shared_ptr<Context> ctx) {
        watch(ctx);
        ctx->response().status() = qb::http::status::OK;
        ctx->response().set_header("te", "gzip");
        const Window window(left);
        static_cast<void>(ctx->begin_stream());
    };
    server->router().get("/refused-head", refused_head);
    server->router().head("/refused-head", refused_head);
    server->router().get("/refused-end", [this](std::shared_ptr<Context> ctx) {
        watch(ctx);
        ctx->response().status() = qb::http::status::OK;
        const auto stream        = ctx->begin_stream();
        ASSERT_NE(stream, nullptr);
        static_cast<void>(stream->write(kPieces[0]));
        ctx->response().trailers().set_header("content-length", "1");
        const Window window(left);
        stream->end();
    });
    listen();
    for (const std::size_t in_a_row : {1u, 2u, 3u, 8u}) {
        sweep("/refused-head", {.given_up = true, .in_a_row = in_a_row});
        sweep("/refused-head", {.method = qb::http::method::HEAD, .given_up = true, .in_a_row = in_a_row});
        sweep("/refused-end", {.given_up = true, .in_a_row = in_a_row});
    }
}

// Ended on a later turn of its producer's: the hook of an answer that left is deferred then, which takes memory of its own.
TEST_F(Http3AnswerAllocFailure, AnAnswerEndedOnALaterTurnRunsItsHookWhateverIsRefused) {
    server->router().get("/later", [this](std::shared_ptr<Context> ctx) {
        watch(ctx);
        ctx->response().status() = qb::http::status::OK;
        const auto stream        = ctx->begin_stream();
        ASSERT_NE(stream, nullptr);
        for (auto const *piece : kPieces)
            static_cast<void>(stream->write(piece));
        ctx->response().trailers().set_header("x-sum", kTrailer);
        qb::io::async::defer([this, stream] {
            const Window window(left);
            try {
                stream->end();
            } catch (std::bad_alloc const &) {
            }
        });
    });
    listen();
    const auto [whole, failed] = sweep("/later", {});
    EXPECT_GT(whole, 1u);
}

// A producer that waits is told by a deferred call, whose place in the loop's queue may take memory: refused once, it is
// told all the same, for the report that tells it may be the last.
TEST_F(Http3AnswerAllocFailure, AProducerIsToldToGoOnThoughItsCallIsRefusedOnce) {
    bool                    refused = false, told = false;
    std::shared_ptr<Stream> stream;
    server->router().get("/told", [&](std::shared_ptr<Context> ctx) {
        watch(ctx);
        ctx->response().status() = qb::http::status::OK;
        stream                   = ctx->begin_stream();
        ASSERT_NE(stream, nullptr);
        stream->set_watermarks(16, 8);
        static_cast<void>(stream->write(kPieces[0]));
        EXPECT_TRUE(stream->on_drain([&] { told = true; }));
        std::size_t first = 1;
        for (bool full = false; !full;) { // the queue, until its next call takes memory
            first = 1;
            try {
                const Window window(first);
                qb::io::async::defer([] {});
            } catch (std::bad_alloc const &) {
                full = true;
            }
        }
        first   = 1;
        t_fired = false;
        {
            const Window window(first);
            stream->notify_drain(0);
        }
        refused = t_fired;
        EXPECT_TRUE(stream->on_drain([&] { // the first has been deferred and no longer occupies the slot
            stream->end();
            stream.reset();
        }));
    });
    listen();
    const auto answer = ask(qb::http::method::GET, "/told");
    ASSERT_TRUE(answer.has_value());
    EXPECT_EQ(answer->body().as<std::string>(), kPieces[0]);
    EXPECT_TRUE(refused) << "the case proves nothing: the call took no memory";
    EXPECT_TRUE(told);
}

// A callback given while there is room goes to the loop's queue as it is: it takes no memory but the queue's own.
TEST_F(Http3AnswerAllocFailure, ACallbackGivenWhileThereIsRoomTakesNoMemoryOfItsOwn) {
    constexpr std::size_t kCalls = 8, kPlenty = 1000;
    std::size_t           queue = kPlenty, given = kPlenty, told = 0;
    server->router().get("/room", [&](std::shared_ptr<Context> ctx) {
        watch(ctx);
        ctx->response().status() = qb::http::status::OK;
        const auto stream        = ctx->begin_stream();
        ASSERT_NE(stream, nullptr);
        for (std::size_t i = 0; i < kCalls; ++i) { // what the queue takes for as many calls
            const Window window(queue);
            qb::io::async::defer([&told] { ++told; });
        }
        for (std::size_t i = 0; i < kCalls; ++i) {
            const Window window(given);
            EXPECT_TRUE(stream->on_drain([&told] { ++told; }));
        }
        stream->end();
    });
    listen();
    // The queue grown past what the case puts there, then empty: a library that keeps the blocks of a queue it emptied --
    // one an entry with Microsoft's -- had them from the cases before this one, for the first count and not the second.
    std::size_t warmed = 0;
    for (std::size_t i = 0; i < 8 * kCalls; ++i)
        qb::io::async::defer([&warmed] { ++warmed; });
    ASSERT_TRUE(pump([&] { return warmed == 8 * kCalls; }));
    ASSERT_TRUE(ask(qb::http::method::GET, "/room").has_value());
    EXPECT_EQ(told, 2 * kCalls) << "each runs once";
    EXPECT_LE(kPlenty - given, kPlenty - queue + 1); // one more at most: where the queue grows is not the case's
}

// The answer is larger than what its connection may hold: acknowledgements write the rest of it, and let its producer,
// a callback, go on. Both allocate.
TEST_F(Http3AnswerAllocFailure, AnAnswerThatWaitsForItsPeerGoesOn) {
    expected.clear();
    for (int i = 0; i < 12000; ++i)
        expected += std::to_string(10000 + i);
    std::function<void()>   produce; // the producer's turn, itself held by the stream's callback alone
    std::shared_ptr<Stream> stream;
    std::size_t             given = 0;
    produce                       = [&] {
        while (stream && given < expected.size()) {
            const auto piece = std::string_view{expected}.substr(given, 6000);
            if (stream->write(piece) != Stream::write_result::taken)
                break;
            given += piece.size();
            if (stream->needs_drain()) {
                EXPECT_TRUE(stream->on_drain([&] { produce(); }));
                return;
            }
        }
        if (stream) {
            if (const auto ctx = stream->context())
                ctx->response().trailers().set_header("x-sum", kTrailer);
            stream->end();
            stream.reset();
        }
    };
    server->router().get("/waiting", [&](std::shared_ptr<Context> ctx) {
        watch(ctx);
        ctx->response().status() = qb::http::status::OK;
        stream                   = ctx->begin_stream();
        ASSERT_NE(stream, nullptr);
        stream->set_watermarks(8000, 4000);
        given = 0;
        produce();
    });
    server->router().get("/waiting-whole", [&](std::shared_ptr<Context> ctx) {
        watch(ctx);
        ctx->response().status() = qb::http::status::OK;
        ctx->response().body()   = expected;
        ctx->response().trailers().set_header("x-sum", kTrailer);
        ctx->complete();
    });
    qb::io::quic::settings settings;
    settings.max_pending_stream_frames = 32;
    settings.max_pending_stream_bytes  = 32 * 1024;
    listen(settings);
    server->acknowledged = &left;
    for (const std::string path : {"/waiting", "/waiting-whole"}) {
        const auto [whole, failed] = sweep(path, {});
        EXPECT_EQ(failed, 0u) << path << ": one refusal is asked again, the answer goes on";
        EXPECT_GT(whole, 1u);
    }
    server->acknowledged = nullptr;
}

// One drain writes 256 batches and asks the loop for a turn to write the rest. That turn may be an allocation, the last of
// the drain: refused, the rest is asked again as what the transport refuses is, though the peer acknowledges nothing meanwhile.
TEST_F(Http3AnswerAllocFailure, TheRestOfADrainWhoseTurnIsRefusedItsMemoryLeavesByItself) {
    static constexpr std::size_t          answers = 300;
    std::vector<std::shared_ptr<Context>> waiting;
    server->router().get("/held", [&](std::shared_ptr<Context> ctx) { waiting.push_back(std::move(ctx)); });
    auto  watched = std::make_unique<qb::http::test::HeldQuicBackend>();
    auto *probe   = watched.get();
    server->set_backend(std::move(watched));
    auto  asking = std::make_unique<qb::http::test::HeldQuicBackend>();
    auto *peer   = asking.get();
    client->set_backend(std::move(asking));
    client->set_max_concurrent_streams(answers);
    qb::io::quic::settings settings;
    settings.max_streams_bidi = answers;
    listen(settings);

    // Each allocation between the drain's last send and its end is refused in its round, until a round refuses none: how
    // many there are is QUIC's too, and not the same from one round to the next.
    std::size_t refused = 0;
    for (bool fired = true; fired && !::testing::Test::HasFailure(); refused += fired) {
        SCOPED_TRACE("allocation " + std::to_string(refused + 1));
        ASSERT_LT(refused, 64u) << "a drain's end takes no such number of allocations";
        std::size_t arrived = 0, sends = 0;
        bool        others = true;
        waiting.clear();
        for (std::size_t n = 0; n < answers; ++n)
            ASSERT_TRUE(client->push_request(qb::http::Request{qb::http::method::GET, qb::io::uri(origin() + "/held")},
                                             [&](qb::http::Response r) { arrived += r.body().as<std::string>() == "an answer" ? 1 : 0; }));
        ASSERT_TRUE(pump([&] { return waiting.size() == answers; }));
        // what the peer still owes an acknowledgement for, 25 ms late at most, is acknowledged: it would write the rest
        const auto quiet = std::chrono::steady_clock::now() + 60ms;
        ASSERT_TRUE(pump([&] { return std::chrono::steady_clock::now() >= quiet; }));
        peer->hold         = true;
        probe->refuse_send = [&](std::uint64_t, std::uint64_t) {
            ++sends;
            if (std::exchange(others, false)) {
                for (std::size_t n = 1; n < answers; ++n)
                    waiting[n]->text("an answer");
            }
            return false;
        };
        probe->after_first_send_on = [&](std::uint64_t, std::uint64_t) {
            if (sends != 256)
                return false;
            t_fired   = false;
            t_fail_in = refused + 1;
            return true;
        };
        try {
            waiting[0]->text("an answer");
        } catch (std::bad_alloc const &) { // the program's to hear: a packet's memory, and the answer is the connection's
        }
        t_fail_in = 0;
        fired     = t_fired;
        ASSERT_EQ(sends, 256u) << "the case proves nothing";
        EXPECT_TRUE(pump([&] { return sends >= answers; })) << "the rest waits for its peer";
        peer->release();
        EXPECT_TRUE(pump([&] { return arrived == answers; })) << arrived << " answers";
        probe->refuse_send = nullptr;
    }
#if defined(__GLIBCXX__)
    EXPECT_GT(refused, 0u); // libstdc++'s std::function allocates for the turn; Microsoft's holds it, and nothing is refused there
#endif
    waiting.clear();
}

} // namespace http3_answer_alloc_failure_test
