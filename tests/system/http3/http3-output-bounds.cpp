/**
 * @file qbm/http/tests/system/http3/http3-output-bounds.cpp
 * @brief The output of an HTTP/3 connection keeps within what its QUIC transport may hold (Huly QB-1284).
 *
 * A QUIC backend keeps every chunk it is handed until the peer has acknowledged it, and closes the connection at the send
 * that passes either of its bounds -- `settings::max_pending_stream_frames` chunks, `settings::max_pending_stream_bytes`
 * bytes, for the whole connection. The adapter handed over whatever it was given: a response written in small pieces, one
 * larger than the bytes, or enough answers at once closed the connection their peer was reading.
 *
 * Part 1 runs the real nghttp3 engines against a transport double that holds chunks and counts them as the native backend
 * does, its peer acknowledging what the case says and when: what no socket can be made to do twice the same way. Part 2 is
 * the server and the client over loopback QUIC, their bounds set low enough for small bodies to pass them.
 *
 * Platforms: wherever QBM_HTTP_HAS_HTTP3 is; part 2 needs the TLS test certificates.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <gtest/gtest.h>

#include <qbm/http/http.h>

#if defined(QBM_HTTP_HAS_HTTP3)

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <new>
#include <optional>
#include <random>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <qb/io/async.h>
#include <qb/io/quic/types.h>
#include <qbm/http/middleware/compression.h>

#include "../../shared/loopback_server.h"
#include "../../shared/quic_held_backend.h"
#include "../../shared/ssl_test_resource.h"

using namespace std::chrono_literals;

namespace http3_output_bounds_test {

// ================================================================================================= part 1: the engines
using qb::protocol::http3::connection;

/// A transport that holds what it is handed as the native QUIC backend does: chunk by chunk, each until its last byte is
/// acknowledged, an empty one until all before it is. The bounds are checked as there, before the chunk is taken; passing
/// one is recorded, where the backend closes the connection.
struct Transport {
    struct chunk {
        std::uint64_t end;
        std::size_t   size;
    };
    struct stream {
        std::deque<chunk> held;
        std::string       wire;
        std::uint64_t     acked    = 0;
        std::size_t       read     = 0; ///< what the peer was given of `wire`
        bool              fin      = false;
        bool              fin_read = false;
    };
    qb::io::quic::settings          bounds;
    std::map<std::uint64_t, stream> streams;
    std::uint64_t                   frames = 0, bytes = 0, most_frames = 0, most_bytes = 0;
    bool                            passed      = false; ///< a send passed a bound: the connection would be closed
    std::uint64_t                   refuse      = 0;     ///< the sends to come whose last is refused: it throws, nothing of it taken
    bool                            refuse_stop = false; ///< the next STOP_SENDING is refused
    std::uint64_t                   next_uni    = 0;
    std::vector<std::uint64_t>      resets;
    std::vector<std::uint64_t>      drained;
    std::optional<std::string>      closed;
    std::vector<std::uint64_t>      sends;             ///< the stream of each send taken, in their order
    std::vector<std::size_t>        sizes;             ///< and its bytes
    int                             refuse_resets = 0; ///< the resets to come that are refused
    /// Called under each send, its chunk held: what the transport tells there, or a handler does.
    std::function<void(std::uint64_t)> under_send;
    /// The same under each reset that is not refused: its stream's close is told there.
    std::function<void(std::uint64_t)> under_reset;

    [[nodiscard]] qb::io::quic::settings const &
    settings() const noexcept {
        return bounds;
    }
    std::uint64_t
    open_http3_unidirectional_stream(std::uint64_t) {
        return std::exchange(next_uni, next_uni + 4);
    }
    void
    send_http3_stream_data(std::uint64_t, std::uint64_t id, std::string_view data, bool fin) {
        if (refuse != 0 && --refuse == 0)
            throw std::bad_alloc{};
        if (frames >= bounds.max_pending_stream_frames || data.size() > bounds.max_pending_stream_bytes - bytes) {
            passed = true;
            return;
        }
        auto &s = streams[id];
        EXPECT_FALSE(s.fin) << "stream " << id << " was handed more after its FIN";
        s.wire.append(data);
        s.held.push_back({s.wire.size(), data.size()});
        s.fin = fin;
        ++frames;
        bytes += data.size();
        most_frames = std::max(most_frames, frames);
        most_bytes  = std::max(most_bytes, bytes);
        sends.push_back(id);
        sizes.push_back(data.size());
        if (const auto told = under_send) // a copy: what is told may take it back
            told(id);
    }
    void
    extend_http3_stream_credit(std::uint64_t, std::uint64_t, std::uint64_t) {}
    void
    reset_http3_stream(std::uint64_t, std::uint64_t id, std::uint64_t) {
        if (refuse_resets != 0 && --refuse_resets >= 0)
            throw std::bad_alloc{};
        resets.push_back(id);
        drop(id);
        if (const auto told = under_reset)
            told(id);
    }
    void
    stop_http3_stream(std::uint64_t, std::uint64_t, std::uint64_t) {
        if (std::exchange(refuse_stop, false))
            throw std::bad_alloc{};
    }
    void
    close_http3_connection(std::uint64_t, std::uint64_t, std::string_view reason) {
        closed = std::string(reason);
    }
    void
    on_http3_stream_output_drained(std::uint64_t, std::uint64_t id) {
        drained.push_back(id);
    }
    void
    on_http3_shutdown(std::uint64_t, std::uint64_t) {}

    /// What the backend does when it closes a stream: its chunks go.
    void
    drop(std::uint64_t id) {
        for (auto const &c : streams[id].held) {
            --frames;
            bytes -= c.size;
        }
        streams[id].held.clear();
    }
    /// The peer acknowledges the next `n` bytes of `id`, at most what is out: how many of them.
    std::uint64_t
    acknowledge(std::uint64_t id, std::uint64_t n) {
        auto &s = streams[id];
        n       = std::min<std::uint64_t>(n, s.wire.size() - s.acked);
        s.acked += n;
        while (!s.held.empty() && s.held.front().end <= s.acked) {
            --frames;
            bytes -= s.held.front().size;
            s.held.pop_front();
        }
        return n;
    }
};

struct ServerOwner : Transport {
    std::map<std::uint64_t, qb::http::Request> requests;
    std::uint64_t                              acked    = 0;
    int                                        refusals = 0; ///< told, not settled yet
    std::size_t                                max_body = 0; ///< of a request, 0 for none

    ServerOwner() {
        next_uni = 3;
    }
    void
    on_http3_request(std::uint64_t, std::uint64_t id, qb::http::Request request) {
        requests.emplace(id, std::move(request));
    }
    void
    on_http3_stream_closed(std::uint64_t, std::uint64_t, std::uint64_t) {}
    void
    on_http3_stream_acked(std::uint64_t, std::uint64_t, std::uint64_t bytes) {
        acked += bytes;
    }
    void
    on_http3_transport_refused() noexcept {
        ++refusals;
    }
    [[nodiscard]] std::size_t
    max_http3_body_size() const noexcept {
        return max_body;
    }
};
struct ClientOwner : Transport {
    std::map<std::uint64_t, qb::http::Response> responses;

    ClientOwner() {
        next_uni = 2;
    }
    void
    on_http3_response(std::uint64_t id, qb::http::Response response) {
        responses.emplace(id, std::move(response));
    }
    void
    on_http3_stream_closed(std::uint64_t, std::uint64_t) {}
    void
    on_http3_stream_acked(std::uint64_t, std::uint64_t) {}
};

using ServerConnection = connection<ServerOwner>;
using ClientConnection = connection<ClientOwner>;

/// The bounds of a case, small, and the streams a peer may open.
qb::io::quic::settings
bounds(std::uint64_t frames, std::uint64_t bytes, std::uint64_t streams = 100) {
    qb::io::quic::settings s;
    s.max_pending_stream_frames = frames;
    s.max_pending_stream_bytes  = bytes;
    s.max_streams_bidi          = streams;
    return s;
}

/// A server and a client engine, each on its transport. Nothing moves, and nothing is acknowledged, but when the case says.
struct Pair {
    ServerOwner                       server_side;
    ClientOwner                       client_side;
    std::unique_ptr<ServerConnection> server;
    std::unique_ptr<ClientConnection> client;

    explicit Pair(qb::io::quic::settings const &of_server, qb::io::quic::settings const &of_client = {}) {
        server_side.bounds = of_server;
        client_side.bounds = of_client;
        server             = std::make_unique<ServerConnection>(server_side, 7, ServerConnection::role::server);
        client             = std::make_unique<ClientConnection>(client_side, 1, ClientConnection::role::client);
        EXPECT_TRUE(server->bind_local_streams());
        EXPECT_TRUE(client->bind_local_streams());
        settle();
    }
    /// What `from` has out and `to` was not given, stream by stream.
    template <typename From, typename To>
    static bool
    carry(From &from, To &to) {
        bool moved = false;
        for (auto &[id, s] : from.streams) {
            if (s.read == s.wire.size() && s.fin == s.fin_read)
                continue;
            const auto data = s.wire.substr(s.read);
            s.read          = s.wire.size();
            s.fin_read      = s.fin;
            moved           = true;
            EXPECT_TRUE(to.read_stream(id, data, s.fin)) << "stream " << id;
        }
        return moved;
    }
    /// Everything out is read by the other side, and acknowledged, until nothing moves.
    void
    settle() {
        for (bool moved = true; moved;) {
            moved = carry(client_side, *server);
            moved = carry(server_side, *client) || moved;
            moved = acknowledge_all() || moved;
        }
    }
    bool
    acknowledge_all() {
        bool moved = false;
        for (std::vector<std::uint64_t> ids = ids_of(server_side); auto const id : ids)
            moved = acknowledge_server(id) || moved;
        for (std::vector<std::uint64_t> ids = ids_of(client_side); auto const id : ids) {
            if (const auto n = client_side.acknowledge(id, ~std::uint64_t{0}); n != 0) {
                client->add_ack_offset(id, n);
                moved = true;
            }
        }
        return moved;
    }
    bool
    acknowledge_server(std::uint64_t id, std::uint64_t at_most = ~std::uint64_t{0}) {
        const auto n = server_side.acknowledge(id, at_most);
        if (n != 0)
            server->add_ack_offset(id, n);
        return n != 0;
    }
    /// A stream both sides ended closes: the transport drops what it holds of it, then says so.
    void
    close(std::uint64_t id, std::uint64_t code = 0) {
        server_side.drop(id);
        server->close_stream(id, code);
        client_side.drop(id);
        client->close_stream(id, code);
    }
    static std::vector<std::uint64_t>
    ids_of(Transport const &side) {
        std::vector<std::uint64_t> ids;
        for (auto const &[id, s] : side.streams)
            ids.push_back(id);
        return ids;
    }
    void
    ask(std::uint64_t id) {
        ASSERT_TRUE(client->submit_request(id, qb::http::Request{qb::http::method::GET, qb::io::uri("https://example.test/")}));
        while (carry(client_side, *server)) {
        }
        for (auto const each : ids_of(client_side))
            client->add_ack_offset(each, client_side.acknowledge(each, ~std::uint64_t{0}));
        ASSERT_EQ(server_side.requests.count(id), 1u);
    }
    void
    expect_within() const {
        EXPECT_FALSE(server_side.passed) << "the server handed QUIC more than it may hold: the connection would close";
        EXPECT_FALSE(client_side.passed) << "the client handed QUIC more than it may hold: the connection would close";
        EXPECT_FALSE(server_side.closed) << *server_side.closed;
        EXPECT_FALSE(client_side.closed) << *client_side.closed;
    }
};

qb::http::Response
answer(std::string body = {}) {
    qb::http::Response response{qb::http::status::OK};
    if (!body.empty())
        response.body() = std::move(body);
    return response;
}

std::string
pattern(std::size_t size, std::uint32_t seed = 7) {
    std::string   text(size, '\0');
    std::uint32_t x = seed;
    for (auto &c : text) {
        x = x * 1664525u + 1013904223u;
        c = static_cast<char>('a' + (x >> 24) % 26);
    }
    return text;
}

TEST(Http3OutputBounds, PiecesWrittenWithNothingAcknowledgedStayWithinTheChunksQuicMayHold) {
    Pair pair{bounds(4096, 16 * 1024 * 1024)};
    pair.ask(0);
    ASSERT_TRUE(pair.server->begin_streamed_response(0, answer()));
    std::string sent;
    for (int i = 0; i < 6000; ++i) {
        const auto piece = std::to_string(10000 + i); // five bytes
        ASSERT_TRUE(pair.server->write_streamed_body(0, piece));
        sent += piece;
    }
    EXPECT_EQ(pair.server->streamed_body_pending(0), sent.size()) << "written, none of it acknowledged";
    ASSERT_TRUE(pair.server->end_streamed_response(0, nullptr));
    pair.expect_within();
    pair.settle();
    pair.expect_within();
    ASSERT_EQ(pair.client_side.responses.count(0), 1u) << "an acknowledgement did not bring the rest";
    EXPECT_EQ(pair.client_side.responses.at(0).body().as<std::string>(), sent);
}

TEST(Http3OutputBounds, ABodyLargerThanTheBytesQuicMayHoldLeavesAsTheyAreAcknowledged) {
    const auto body = pattern(3 * 1024 * 1024);
    {
        Pair whole{bounds(64, 256 * 1024)};
        whole.ask(0);
        ASSERT_TRUE(whole.server->submit_response(0, answer(body)));
        whole.expect_within();
        EXPECT_TRUE(whole.server_side.drained.empty()) << "its FIN cannot have left";
        whole.settle();
        whole.expect_within();
        ASSERT_EQ(whole.client_side.responses.count(0), 1u);
        EXPECT_TRUE(whole.client_side.responses.at(0).body().as<std::string>() == body);
        EXPECT_EQ(whole.server_side.drained, std::vector<std::uint64_t>{0}) << "told drained once";
    }
    Pair streamed{bounds(64, 256 * 1024)};
    streamed.ask(0);
    ASSERT_TRUE(streamed.server->begin_streamed_response(0, answer()));
    ASSERT_TRUE(streamed.server->write_streamed_body(0, body)); // one piece
    auto last = answer();
    last.trailers().set_header("x-checksum", "cafe");
    ASSERT_TRUE(streamed.server->end_streamed_response(0, &last));
    streamed.expect_within();
    streamed.settle();
    streamed.expect_within();
    ASSERT_EQ(streamed.client_side.responses.count(0), 1u);
    EXPECT_TRUE(streamed.client_side.responses.at(0).body().as<std::string>() == body);
    EXPECT_EQ(streamed.client_side.responses.at(0).trailers().header("x-checksum"), "cafe");
}

TEST(Http3OutputBounds, AnUploadLargerThanTheBytesQuicMayHoldArrivesWhole) {
    const auto body = pattern(3 * 1024 * 1024);
    Pair       pair{{}, bounds(64, 256 * 1024)};
    auto       request = qb::http::Request{qb::http::method::POST, qb::io::uri("https://example.test/")};
    request.body()     = body;
    ASSERT_TRUE(pair.client->submit_request(0, request));
    pair.expect_within();
    pair.settle();
    pair.expect_within();
    ASSERT_EQ(pair.server_side.requests.count(0), 1u);
    EXPECT_TRUE(pair.server_side.requests.at(0).body().as<std::string>() == body);
}

// The transport refuses a send an acknowledgement brought -- its memory --: nobody called who could ask again, and with
// nothing of the stream on its way no acknowledgement would come to. An owner that settles, the server, asks on its own
// turn; for one that does not, the connection asks once more.
TEST(Http3OutputBounds, ASendRefusedAsRoomComesBackIsAskedAgain) {
    const auto body = pattern(300 * 1024);
    Pair       pair{bounds(16, 64 * 1024), bounds(16, 64 * 1024)};
    pair.ask(0);
    ASSERT_TRUE(pair.server->submit_response(0, answer(body)));
    qb::http::Request upload{qb::http::method::POST, qb::io::uri("https://example.test/upload")};
    upload.body() = body;
    ASSERT_TRUE(pair.client->submit_request(4, upload));
    std::size_t refused = 0;
    for (bool moved = true; moved;) {
        moved = Pair::carry(pair.client_side, *pair.server);
        moved = Pair::carry(pair.server_side, *pair.client) || moved;
        // Everything of the two streams is acknowledged at once, and the first send that follows is refused.
        for (Transport *side : {static_cast<Transport *>(&pair.server_side), static_cast<Transport *>(&pair.client_side)}) {
            const std::uint64_t id  = side == &pair.server_side ? 0 : 4;
            const auto          out = side->streams[id].wire.size();
            const auto          n   = side->acknowledge(id, ~std::uint64_t{0});
            if (n == 0)
                continue;
            moved        = true;
            side->refuse = 1;
            if (id == 0)
                pair.server->add_ack_offset(id, n);
            else
                pair.client->add_ack_offset(id, n);
            if (std::exchange(side->refuse, 0) == 0) {
                ++refused;
                if (id == 0) {
                    EXPECT_EQ(pair.server_side.refusals, 1) << "the server was not told once";
                    EXPECT_TRUE(pair.server->owes_transport());
                    EXPECT_EQ(side->streams[id].wire.size(), out);
                    pair.server_side.refusals = 0;
                    pair.server->settle();
                    EXPECT_FALSE(pair.server->owes_transport());
                }
                EXPECT_GT(side->streams[id].wire.size(), out) << "nothing follows the send refused on stream " << id;
            }
        }
    }
    EXPECT_GT(refused, 4u);
    pair.expect_within();
    ASSERT_EQ(pair.client_side.responses.count(0), 1u);
    EXPECT_TRUE(pair.client_side.responses.at(0).body().as<std::string>() == body);
    ASSERT_EQ(pair.server_side.requests.count(4), 1u);
    EXPECT_TRUE(pair.server_side.requests.at(4).body().as<std::string>() == body);
}

// A request past the server's bound is answered under the read that brings it. What the transport refuses of that answer
// follows it, and is no failure of the read, which would be the connection's; nor is a STOP_SENDING it refuses.
TEST(Http3OutputBounds, TheAnswerOfARequestRefusedForItsSizeFollowsASendRefused) {
    for (const bool stop : {false, true}) {
        SCOPED_TRACE(stop);
        Pair pair{bounds(64, 1024 * 1024)};
        pair.server_side.max_body = 10;
        qb::http::Request upload{qb::http::method::POST, qb::io::uri("https://example.test/upload")};
        upload.body() = std::string(100, 'x');
        ASSERT_TRUE(pair.client->submit_request(0, upload));
        pair.server_side.refuse      = stop ? 0 : 1;
        pair.server_side.refuse_stop = stop;
        EXPECT_TRUE(Pair::carry(pair.client_side, *pair.server)); // each read is expected to be taken
        EXPECT_EQ(pair.server_side.refuse, 0u) << "no send was refused: the case proves nothing";
        EXPECT_FALSE(pair.server_side.refuse_stop) << "no stop was refused: the case proves nothing";
        pair.server->settle();
        pair.settle();
        pair.expect_within();
        EXPECT_TRUE(pair.server_side.requests.empty());
        ASSERT_EQ(pair.client_side.responses.count(0), 1u) << "the client was never answered";
        EXPECT_EQ(pair.client_side.responses.at(0).status(), qb::http::status::PAYLOAD_TOO_LARGE);
    }
}

// More answers than QUIC may hold chunks, none acknowledged before the last is submitted: those that found no room, and
// hold nothing whose acknowledgement would resume them, leave as any stream's bytes are acknowledged or its stream closes.
TEST(Http3OutputBounds, MoreAnswersThanThereAreChunksAllLeave) {
    for (const bool closes : {false, true}) {
        Pair pair{bounds(16, 64 * 1024)};
        for (std::uint64_t id = 0; id < 4 * 60; id += 4)
            pair.ask(id);
        for (std::uint64_t id = 0; id < 4 * 60; id += 4)
            ASSERT_TRUE(pair.server->submit_response(id, answer("answer " + std::to_string(id))));
        pair.expect_within();
        EXPECT_LT(pair.server_side.drained.size(), 60u) << "the case proves nothing: they all found room";
        for (int round = 0; round < 60 && pair.server_side.drained.size() < 60; ++round) {
            // One stream's answer at a time: acknowledged, or its stream closed with nothing of it acknowledged.
            const auto id = pair.server_side.drained.at(static_cast<std::size_t>(round));
            Pair::carry(pair.server_side, *pair.client);
            if (closes)
                pair.close(id);
            else
                ASSERT_TRUE(pair.acknowledge_server(id));
            pair.expect_within();
        }
        EXPECT_EQ(pair.server_side.drained.size(), 60u) << "an answer waits for room nobody will tell it of" << (closes ? " (closes)" : "");
        Pair::carry(pair.server_side, *pair.client);
        for (std::uint64_t id = 0; id < 4 * 60; id += 4) {
            ASSERT_EQ(pair.client_side.responses.count(id), 1u) << id;
            EXPECT_EQ(pair.client_side.responses.at(id).body().as<std::string>(), "answer " + std::to_string(id));
        }
    }
}

// Two downloads whose peer acknowledges nothing of them, each far larger than all QUIC may hold: a third stream's answers
// go on, one after the other.
TEST(Http3OutputBounds, StreamsWhosePeerTakesNothingStarveNoOther) {
    Pair pair{bounds(256, 1024 * 1024, 16)};
    pair.ask(0);
    pair.ask(4);
    ASSERT_TRUE(pair.server->submit_response(0, answer(pattern(4 * 1024 * 1024))));
    ASSERT_TRUE(pair.server->begin_streamed_response(4, answer()));
    ASSERT_TRUE(pair.server->write_streamed_body(4, pattern(4 * 1024 * 1024)));
    pair.expect_within();
    for (std::uint64_t id = 8; id < 8 + 4 * 40; id += 4) {
        const auto body = pattern(200 * 1024, static_cast<std::uint32_t>(id));
        pair.ask(id);
        ASSERT_TRUE(pair.server->submit_response(id, answer(body)));
        for (int turn = 0; turn < 200 && pair.client_side.responses.count(id) == 0; ++turn) {
            Pair::carry(pair.server_side, *pair.client);
            (void) pair.acknowledge_server(id);
        }
        pair.expect_within();
        ASSERT_EQ(pair.client_side.responses.count(id), 1u) << "starved by two streams nobody reads";
        EXPECT_TRUE(pair.client_side.responses.at(id).body().as<std::string>() == body);
        (void) pair.acknowledge_server(id);
        pair.close(id);
    }
}

// One answer larger than all QUIC may hold, its peer acknowledging nothing: over the share every stream always has, it
// takes half of what the streams have in common and leaves the other half. The next one takes half of that.
TEST(Http3OutputBounds, AStreamLeavesFreeAsMuchOfTheCommonPartAsItTakes) {
    constexpr std::uint64_t bytes = 1024 * 1024, streams = 16;
    constexpr std::uint64_t part = bytes / 4 * 3, share = part / 4 / streams, common = part - part / 4;
    Pair                    pair{bounds(4096, bytes, streams)};
    std::uint64_t           free = common;
    for (const std::uint64_t id : {0u, 4u, 8u}) {
        SCOPED_TRACE(id);
        pair.ask(id);
        ASSERT_TRUE(pair.server->submit_response(id, answer(pattern(4 * 1024 * 1024))));
        std::uint64_t held = 0;
        for (auto const &chunk : pair.server_side.streams.at(id).held)
            held += chunk.size;
        free /= 2;
        EXPECT_LE(held, share + free) << "the stream took more than it left";
        EXPECT_GT(held, share + free - 16 * 1024) << "the case proves nothing: the stream was held back by something else";
    }
    pair.expect_within();
}

// A small answer is one send, its head, body, trailers and end together: each send takes one of the chunks QUIC may hold,
// and a packet of its own.
TEST(Http3OutputBounds, ASmallAnswerLeavesInOneSend) {
    Pair pair{bounds(4096, 16 * 1024 * 1024)};
    pair.ask(0);
    auto response = answer("a small body");
    response.trailers().set_header("x-sum", "a trailer");
    ASSERT_TRUE(pair.server->submit_response(0, response));
    EXPECT_EQ(pair.server_side.streams.at(0).held.size(), 1u);
    EXPECT_TRUE(pair.server_side.streams.at(0).fin);
    pair.settle();
    ASSERT_EQ(pair.client_side.responses.count(0), 1u);
    EXPECT_EQ(pair.client_side.responses.at(0).trailers().header("x-sum"), "a trailer");
}

// The requests' streams hold all they may, nothing acknowledged: what the connection itself has to say, a shutdown's notice
// on its control stream, leaves at once all the same.
TEST(Http3OutputBounds, TheConnectionsOwnStreamsKeepRoomWhateverTheRequestsHold) {
    Pair pair{bounds(16, 64 * 1024)};
    for (std::uint64_t id = 0; id < 4 * 60; id += 4)
        pair.ask(id);
    for (std::uint64_t id = 0; id < 4 * 60; id += 4)
        ASSERT_TRUE(pair.server->submit_response(id, answer("answer " + std::to_string(id))));
    ASSERT_LT(pair.server_side.drained.size(), 60u) << "the case proves nothing: they all found room";
    const auto said = pair.server_side.streams.at(3).wire.size(); // the server's first unidirectional stream: control
    ASSERT_TRUE(pair.server->submit_shutdown_notice());
    EXPECT_GT(pair.server_side.streams.at(3).wire.size(), said) << "the notice waits for the requests' streams";
    pair.expect_within();
}

// Beside a large answer held back, streamed or whole, a small one leaves at once and whole: it waits for no
// acknowledgement of the other's. And it does between two rounds of acknowledgements, each of which the large one fills.
TEST(Http3OutputBounds, ASmallAnswerWaitsForNoRoundOfALargeOnes) {
    for (const bool streamed : {false, true}) {
        SCOPED_TRACE(streamed ? "streamed" : "whole");
        Pair       pair{bounds(64, 256 * 1024)};
        const auto large = pattern(3 * 1024 * 1024);
        pair.ask(0);
        if (streamed) {
            ASSERT_TRUE(pair.server->begin_streamed_response(0, answer()));
            for (std::size_t at = 0; at < large.size(); at += 1000)
                ASSERT_TRUE(pair.server->write_streamed_body(0, std::string_view(large).substr(at, 1000)));
            ASSERT_TRUE(pair.server->end_streamed_response(0, nullptr));
        } else
            ASSERT_TRUE(pair.server->submit_response(0, answer(large)));
        EXPECT_TRUE(pair.server->held_back(0)) << "the case proves nothing: the large answer found room";
        std::uint64_t id = 4;
        for (; pair.server_side.drained.empty() || pair.server_side.drained.front() != 0; id += 4) {
            pair.ask(id);
            ASSERT_TRUE(pair.server->submit_response(id, answer("small " + std::to_string(id))));
            pair.expect_within();
            ASSERT_TRUE(pair.server_side.streams[id].fin) << "small answer " << id / 4 << " waits for the large one";
            Pair::carry(pair.server_side, *pair.client);
            ASSERT_EQ(pair.client_side.responses.count(id), 1u);
            EXPECT_EQ(pair.client_side.responses.at(id).body().as<std::string>(), "small " + std::to_string(id));
            (void) pair.acknowledge_server(id);
            pair.close(id);
            pair.server_side.drained.clear();
            ASSERT_TRUE(pair.acknowledge_server(0)); // one round of the large one
        }
        EXPECT_GT(id / 4, 10u) << "the case proves nothing: the large answer took few rounds";
        pair.settle();
        ASSERT_EQ(pair.client_side.responses.count(0), 1u);
        EXPECT_TRUE(pair.client_side.responses.at(0).body().as<std::string>() == large);
    }
}

// Whatever is written, acknowledged, closed or reset, in whatever order, the bounds are kept and every response not reset
// arrives whole. The seeds are fixed: a red repeats.
TEST(Http3OutputBounds, AnyOrderOfWritesAcknowledgementsAndClosesKeepsTheBoundsAndTheBodies) {
    for (std::uint32_t seed = 1; seed <= 60; ++seed) {
        std::mt19937 random{seed};
        const auto   up_to = [&](std::uint64_t n) {
            return static_cast<std::uint64_t>(random()) % n + 1;
        };
        Pair                                 pair{bounds(up_to(5) == 1 ? 4 + up_to(6) : 16 + up_to(200), 2000 + up_to(300000), up_to(40))};
        std::map<std::uint64_t, std::string> bodies;   // what each stream's response carries
        std::map<std::uint64_t, bool>        streamed; // still open
        std::uint64_t                        next = 0;
        for (int step = 0; step < 400 && !::testing::Test::HasFailure(); ++step) {
            switch (up_to(8)) {
                case 1:
                case 2:
                    if (bodies.size() < 80) {
                        const auto id = std::exchange(next, next + 4);
                        pair.ask(id);
                        if (up_to(2) == 1) {
                            bodies[id] = pattern(up_to(up_to(3) == 1 ? 400000 : 3000) - 1, seed);
                            ASSERT_TRUE(pair.server->submit_response(id, answer(bodies[id])));
                        } else {
                            bodies[id].clear();
                            streamed[id] = true;
                            ASSERT_TRUE(pair.server->begin_streamed_response(id, answer()));
                        }
                    }
                    break;
                case 3:
                case 4:
                case 5:
                    if (!streamed.empty()) {
                        auto at = std::next(streamed.begin(), static_cast<std::ptrdiff_t>(up_to(streamed.size()) - 1));
                        for (auto pieces = up_to(30); pieces != 0; --pieces) {
                            const auto piece = pattern(up_to(up_to(10) == 1 ? 50000 : 40), static_cast<std::uint32_t>(step));
                            ASSERT_TRUE(pair.server->write_streamed_body(at->first, piece));
                            bodies[at->first] += piece;
                        }
                        if (up_to(3) == 1) {
                            ASSERT_TRUE(pair.server->end_streamed_response(at->first, nullptr));
                            streamed.erase(at);
                        } else if (up_to(12) == 1) {
                            ASSERT_TRUE(pair.server->abandon_streamed_response(at->first));
                            pair.server_side.drop(at->first);
                            pair.server->close_stream(at->first, 0x10c);
                            bodies.erase(at->first);
                            streamed.erase(at);
                        }
                    }
                    break;
                default: {
                    const auto ids = Pair::ids_of(pair.server_side);
                    Pair::carry(pair.server_side, *pair.client);
                    for (auto n = up_to(6); n != 0; --n)
                        (void) pair.acknowledge_server(ids[up_to(ids.size()) - 1], up_to(up_to(2) == 1 ? 1500 : 200000));
                } break;
            }
            ASSERT_FALSE(pair.server_side.passed) << "seed " << seed << ", step " << step;
            ASSERT_FALSE(pair.server_side.closed) << "seed " << seed << ", step " << step << ": " << *pair.server_side.closed;
        }
        for (auto const &[id, open] : streamed)
            ASSERT_TRUE(pair.server->end_streamed_response(id, nullptr));
        pair.settle();
        pair.expect_within();
        for (auto const &[id, body] : bodies) {
            ASSERT_EQ(pair.client_side.responses.count(id), 1u) << "seed " << seed << ", stream " << id << " never ended";
            ASSERT_TRUE(pair.client_side.responses.at(id).body().as<std::string>() == body) << "seed " << seed << ", stream " << id;
        }
    }
}

// ---------------------------------------------------------------------------- what is told under a send, and a drain's share

/// Passes of the loop, none of which waits, until `done` or `at_most` of them: how many ran.
template <typename Done>
int
passes_until(Done &&done, int at_most = 50) {
    int passes = 0;
    for (; passes < at_most && !done(); ++passes)
        qb::io::async::run(EVRUN_NOWAIT);
    return passes;
}

// The transport may give back all it holds of a stream before the send that handed it over returns: the native backend
// writes its packets inside the send, and a handler under it may run the loop. The stream then waited for an
// acknowledgement that had come already, and with nothing on its way no other would.
TEST(Http3OutputBounds, AStreamAcknowledgedUnderItsOwnSendsLeavesWhole) {
    const auto body = pattern(300 * 1024);
    for (const bool upload : {false, true}) {
        SCOPED_TRACE(upload ? "an upload" : "an answer");
        Pair              pair{bounds(16, 64 * 1024), bounds(16, 64 * 1024)};
        qb::http::Request request{upload ? qb::http::method::POST : qb::http::method::GET, qb::io::uri("https://example.test/")};
        if (upload) {
            request.body()              = body;
            pair.client_side.under_send = [&](std::uint64_t id) {
                pair.client->add_ack_offset(id, pair.client_side.acknowledge(id, ~std::uint64_t{0}));
            };
            ASSERT_TRUE(pair.client->submit_request(0, request));
        } else {
            pair.ask(0);
            pair.server_side.under_send = [&](std::uint64_t id) {
                (void) pair.acknowledge_server(id);
            };
            ASSERT_TRUE(pair.server->submit_response(0, answer(body)));
        }
        Transport &side = upload ? static_cast<Transport &>(pair.client_side) : pair.server_side;
        EXPECT_TRUE(side.streams[0].fin) << side.streams[0].wire.size() << " bytes left, and nothing is on its way";
        EXPECT_GT(side.sends.size(), 5u) << "one batch took it all: the case proves nothing";
        pair.expect_within();
        pair.settle();
        ASSERT_EQ(upload ? pair.server_side.requests.count(0) : pair.client_side.responses.count(0), 1u);
        EXPECT_TRUE((upload ? pair.server_side.requests.at(0).body() : pair.client_side.responses.at(0).body()).as<std::string>() == body);
    }
}

// The same of the control and QPACK streams, on a transport that holds less than the SETTINGS take.
TEST(Http3OutputBounds, TheConnectionsOwnStreamsAcknowledgedUnderTheirSendsLeaveWhole) {
    ServerOwner whole;
    whole.bounds = bounds(16, 1024);
    ServerConnection reference{whole, 7, ServerConnection::role::server};
    ASSERT_TRUE(reference.bind_local_streams());

    ServerOwner side;
    side.bounds = bounds(16, 1);
    ServerConnection server{side, 7, ServerConnection::role::server};
    side.under_send = [&](std::uint64_t id) {
        server.add_ack_offset(id, side.acknowledge(id, ~std::uint64_t{0}));
    };
    ASSERT_TRUE(server.bind_local_streams());
    EXPECT_FALSE(side.passed);
    ASSERT_EQ(side.streams.size(), whole.streams.size());
    for (auto const &[id, stream] : whole.streams)
        EXPECT_EQ(side.streams[id].wire, stream.wire) << "stream " << id;

    // and one whose peer acknowledges nothing yet waits: it asks for no turn of the loop, for there is nothing to do with it
    ServerOwner idle;
    idle.bounds = bounds(16, 1);
    ServerConnection waiting{idle, 7, ServerConnection::role::server};
    ASSERT_TRUE(waiting.bind_local_streams());
    EXPECT_FALSE(waiting.owes_transport());
}

// A stream freed under its own sends goes on after those that have something to write, not before them.
TEST(Http3OutputBounds, AStreamFreedUnderItsOwnSendsLetsTheOthersWriteFirst) {
    Pair pair{bounds(16, 64 * 1024)};
    for (std::uint64_t id = 0; id <= 40; id += 4)
        pair.ask(id);
    pair.server_side.sends.clear();
    bool asked                  = false;
    pair.server_side.under_send = [&](std::uint64_t id) {
        if (id == 0)
            (void) pair.acknowledge_server(0);
        if (!std::exchange(asked, true)) {
            for (std::uint64_t other = 4; other <= 40; other += 4)
                ASSERT_TRUE(pair.server->submit_response(other, answer("small")));
        }
    };
    ASSERT_TRUE(pair.server->submit_response(0, answer(pattern(300 * 1024))));
    auto const &sends  = pair.server_side.sends;
    const auto  second = std::find(std::find_if(sends.begin(), sends.end(), [](auto id) { return id != 0; }), sends.end(), 0u);
    EXPECT_EQ(std::count_if(sends.begin(), second, [](auto id) { return id != 0; }), 10) << "the large answer went on before them";
    EXPECT_TRUE(pair.server_side.streams[0].fin);
}

// One drain writes 256 batches at most, 3.3.0's bound: the loop, and what waits on it, has its turn. The rest goes on by
// itself, at the end of this pass and then at each one -- a pass, no timer: a timer's resolution would be its pace.
TEST(Http3OutputBounds, ADrainWritesItsShareAndTheLoopsNextPassesTheRest) {
    static constexpr std::uint64_t answers = 1000;
    Pair                           pair{bounds(4096, 16 * 1024 * 1024, answers)};
    for (std::uint64_t n = 0; n < answers; ++n)
        pair.ask(4 * n);
    qb::io::async::run(EVRUN_NOWAIT); // whatever this thread's loop had to do
    auto &sends                 = pair.server_side.sends;
    pair.server_side.under_send = [&](std::uint64_t) {
        pair.server_side.under_send = nullptr;
        for (std::uint64_t n = 1; n < answers; ++n) // queued under a send, written by the drain under way
            ASSERT_TRUE(pair.server->submit_response(4 * n, answer("answer " + std::to_string(n))));
    };
    sends.clear();
    ASSERT_TRUE(pair.server->submit_response(0, answer("first")));
    EXPECT_EQ(sends.size(), 256u) << "a drain wrote more, or less, than its share";
    std::vector<std::size_t> shares;
    while (sends.size() < answers && shares.size() < 10) {
        const auto written = sends.size();
        qb::io::async::run(EVRUN_NOWAIT);
        shares.push_back(sends.size() - written);
    }
    EXPECT_EQ(shares, (std::vector<std::size_t>{256, 256, 232}));
    EXPECT_FALSE(pair.server->owes_transport());
    pair.settle();
    pair.expect_within();
    EXPECT_EQ(pair.client_side.responses.size(), answers);
}

// Each answer's stream closes under its own send. The room this gives to those that wait is taken at the loop's passes too:
// taken at once, a drain led to the next, one inside the other, until the last answer had left.
TEST(Http3OutputBounds, TheRoomOfStreamsClosedUnderTheSendsIsTakenAtTheLoopsPasses) {
    static constexpr std::uint64_t answers = 600;
    Pair                           pair{bounds(16, 64 * 1024, answers)};
    for (std::uint64_t n = 0; n < answers; ++n)
        pair.ask(4 * n);
    qb::io::async::run(EVRUN_NOWAIT);
    auto &side = pair.server_side;
    for (std::uint64_t n = 0; n < answers; ++n) { // the first ones fill what QUIC may hold; the others wait
        ASSERT_TRUE(pair.server->submit_response(4 * n, answer("answer")));
    }
    ASSERT_LT(side.sends.size(), 32u);
    const auto first = side.sends;
    side.under_send  = [&](std::uint64_t id) {
        side.drop(id);
        pair.server->close_stream(id, 0);
    };
    std::size_t most = 0;
    const auto  pass = [&](auto &&step) {
        const auto written = side.sends.size();
        step();
        most = std::max(most, side.sends.size() - written);
    };
    pass([&] {
        for (const auto id : first)
            (void) pair.acknowledge_server(id);
    });
    for (int passes = 0; passes < 200 && pair.server->owes_transport(); ++passes)
        pass([] { qb::io::async::run(EVRUN_NOWAIT); });
    EXPECT_LE(most, 256u) << "one call, or one pass, wrote more than a drain's share";
    for (std::uint64_t n = 0; n < answers; ++n)
        EXPECT_TRUE(side.streams[4 * n].fin) << "stream " << 4 * n;
}

// An owner whose loop is not qb's hears no such pass. The rest leaves at the next event, whichever: an acknowledgement of
// what the drain wrote, which must come; what the peer sends, as in 3.3.0; a stream's close.
TEST(Http3OutputBounds, TheRestOfADrainLeavesAtTheNextEventToo) {
    static constexpr std::uint64_t answers = 1000;
    for (const int event : {0, 1, 2}) {
        SCOPED_TRACE(event == 0 ? "an acknowledgement" : event == 1 ? "bytes read" : "a close");
        Pair pair{bounds(4096, 16 * 1024 * 1024, answers + 1)};
        for (std::uint64_t n = 0; n < answers; ++n)
            pair.ask(4 * n);
        auto &sends                 = pair.server_side.sends;
        pair.server_side.under_send = [&](std::uint64_t) {
            pair.server_side.under_send = nullptr;
            for (std::uint64_t n = 1; n < answers; ++n)
                ASSERT_TRUE(pair.server->submit_response(4 * n, answer("answer")));
        };
        sends.clear();
        ASSERT_TRUE(pair.server->submit_response(0, answer("answer")));
        ASSERT_EQ(sends.size(), 256u);
        if (event == 0)
            ASSERT_TRUE(pair.acknowledge_server(0));
        else if (event == 1)
            pair.ask(4 * answers);
        else {
            pair.server_side.drop(0);
            pair.server->close_stream(0, 0);
        }
        EXPECT_EQ(sends.size(), 512u) << "the rest did not go on";
        qb::io::async::run(EVRUN_NOWAIT);
        EXPECT_EQ(sends.size(), 768u) << "a pass of the loop is one share, however many drains left something";
    }
}

// A connection that ends, or that its owner marks closing, with output left: the turn it asked of the loop does nothing.
TEST(Http3OutputBounds, TheTurnOfAConnectionThatEndedWritesNothing) {
    static constexpr std::uint64_t answers = 300;
    for (const bool destroyed : {false, true}) {
        SCOPED_TRACE(destroyed);
        Pair pair{bounds(4096, 16 * 1024 * 1024, answers)};
        for (std::uint64_t n = 0; n < answers; ++n)
            pair.ask(4 * n);
        pair.server_side.under_send = [&](std::uint64_t) {
            pair.server_side.under_send = nullptr;
            for (std::uint64_t n = 1; n < answers; ++n)
                ASSERT_TRUE(pair.server->submit_response(4 * n, answer("answer")));
        };
        pair.server_side.sends.clear();
        ASSERT_TRUE(pair.server->submit_response(0, answer("answer")));
        ASSERT_EQ(pair.server_side.sends.size(), 256u);
        if (destroyed)
            pair.server.reset();
        else
            pair.server->mark_closing();
        for (int pass = 0; pass < 3; ++pass)
            qb::io::async::run(EVRUN_NOWAIT);
        EXPECT_EQ(pair.server_side.sends.size(), 256u);
    }
}

// The connection moved meanwhile: the turn it asked finds it where it is.
TEST(Http3OutputBounds, TheTurnOfAConnectionMovedMeanwhileWritesTheRest) {
    static constexpr std::uint64_t answers = 300;
    Pair                           pair{bounds(4096, 16 * 1024 * 1024, answers)};
    for (std::uint64_t n = 0; n < answers; ++n)
        pair.ask(4 * n);
    pair.server_side.under_send = [&](std::uint64_t) {
        pair.server_side.under_send = nullptr;
        for (std::uint64_t n = 1; n < answers; ++n)
            ASSERT_TRUE(pair.server->submit_response(4 * n, answer("answer")));
    };
    pair.server_side.sends.clear();
    ASSERT_TRUE(pair.server->submit_response(0, answer("answer")));
    pair.server = std::make_unique<ServerConnection>(std::move(*pair.server));
    EXPECT_TRUE(pair.server->owes_transport());
    qb::io::async::run(EVRUN_NOWAIT);
    EXPECT_EQ(pair.server_side.sends.size(), answers);
    pair.settle();
    EXPECT_EQ(pair.client_side.responses.size(), answers);
}

// An answer given up under its own send, larger than its room: by the client's STOP_SENDING, by the program, or with its
// connection. nghttp3, told how much of it went, offered the rest again; the pump, which hands out nothing of such a
// stream, asked for ever. The other answers leave, and the connection owes nothing more. (Red, the drain ends at its share.)
TEST(Http3OutputBounds, AnAnswerGivenUpUnderItsOwnSendEndsThere) {
    enum class by { a_stop, the_program, the_programs_stream, the_end_of_the_connection };
    for (int each = 0; each < 16; ++each) {
        const auto how          = static_cast<by>(each % 4);
        const bool more_room    = each % 8 >= 4; // for its next chunk too
        const bool acknowledged = each >= 8;     // under that send: it holds nothing any more
        SCOPED_TRACE("by " + std::to_string(each % 4) + (more_room ? ", room for more" : "") + (acknowledged ? ", acknowledged" : ""));
        Pair pair{bounds(16, more_room ? 200000 : 9000)};
        for (const std::uint64_t id : {0u, 4u, 8u})
            pair.ask(id);
        if (how == by::the_programs_stream) {
            ASSERT_TRUE(pair.server->begin_streamed_response(4, answer()));
        }
        pair.server_side.sends.clear();
        pair.server_side.under_send = [&](std::uint64_t id) {
            pair.server_side.under_send = nullptr;
            ASSERT_EQ(id, 4u);
            if (acknowledged) {
                ASSERT_TRUE(pair.acknowledge_server(4));
            }
            switch (how) {
                case by::a_stop:
                    EXPECT_TRUE(pair.server->cancel_response(4));
                    break;
                case by::the_program:
                    pair.server->shutdown_stream_write(4);
                    pair.server_side.reset_http3_stream(7, 4, 0x10c);
                    break;
                case by::the_programs_stream:
                    EXPECT_TRUE(pair.server->abandon_streamed_response(4));
                    pair.server_side.reset_http3_stream(7, 4, 0x10c);
                    break;
                case by::the_end_of_the_connection:
                    pair.server.reset();
                    break;
            }
        };
        if (how == by::the_programs_stream) {
            ASSERT_TRUE(pair.server->write_streamed_body(4, pattern(more_room ? 300000 : 10247)));
        } else
            (void) pair.server->submit_response(4, answer(pattern(more_room ? 300000 : 10247)));
        ASSERT_FALSE(pair.server_side.under_send) << "nothing left: the case proves nothing";
        EXPECT_EQ(pair.server_side.sends.size(), 1u) << "more of it left after it was given up";
        if (how == by::the_end_of_the_connection)
            continue;
        EXPECT_FALSE(pair.server->owes_transport()) << "the drain wrote its whole share of nothing, and goes on";
        EXPECT_EQ(pair.server_side.resets, std::vector<std::uint64_t>{4});
        pair.server->close_stream(4, 0x10c);
        for (const std::uint64_t id : {0u, 8u}) {
            ASSERT_TRUE(pair.server->submit_response(id, answer("small")));
            EXPECT_TRUE(pair.server_side.streams[id].fin) << "stream " << id;
        }
        EXPECT_FALSE(pair.server->owes_transport());
        pair.expect_within();
    }
}

// The random worlds again, what the transport tells told under the sends: acknowledgements, stops, and closes. Every
// answer not given up leaves whole, by itself, and arrives.
TEST(Http3OutputBounds, AnyOrderOfWhatIsToldUnderTheSendsLeavesEveryAnswerWhole) {
    for (std::uint32_t seed = 1; seed <= 300 && !::testing::Test::HasFailure(); ++seed) {
        SCOPED_TRACE(seed);
        std::mt19937 random{seed};
        const auto   up_to = [&](std::uint64_t n) {
            return static_cast<std::uint64_t>(random()) % n + 1;
        };
        Pair                                 pair{bounds(up_to(4) == 1 ? up_to(4) : 8 + up_to(30), 500 + up_to(30000), up_to(40))};
        std::map<std::uint64_t, std::string> bodies;
        static constexpr std::uint64_t       answers = 12;
        for (std::uint64_t id = 0; id < 4 * answers; id += 4)
            pair.ask(id);
        bool within                 = false;
        pair.server_side.under_send = [&](std::uint64_t id) {
            if (std::exchange(within, true))
                return; // under what this one told
            if (up_to(2) == 1)
                (void) pair.acknowledge_server(id, up_to(3) == 1 ? up_to(900) : ~std::uint64_t{0});
            if (up_to(3) == 1)
                (void) pair.acknowledge_server(4 * (up_to(answers) - 1));
            if (up_to(12) == 1) {
                const auto stopped = up_to(2) == 1 ? id : 4 * (up_to(answers) - 1);
                if ((stopped & 0x3u) == 0 && bodies.erase(stopped) != 0) {
                    EXPECT_TRUE(pair.server->cancel_response(stopped));
                    pair.server->close_stream(stopped, 0x10c);
                }
            }
            within = false;
        };
        for (std::uint64_t id = 0; id < 4 * answers; id += 4) {
            const auto body = bodies[id] = pattern(up_to(up_to(3) == 1 ? 60000 : 3000) - 1, seed);
            if (up_to(2) == 1) {
                ASSERT_TRUE(pair.server->submit_response(id, answer(body)));
            } else {
                (void) pair.server->begin_streamed_response(id, answer()); // false once given up
                (void) pair.server->write_streamed_body(id, body);
                (void) pair.server->end_streamed_response(id, nullptr);
            }
        }
        (void) passes_until([&] { return !pair.server->owes_transport(); });
        EXPECT_FALSE(pair.server->owes_transport()) << "it writes for ever";
        for (auto const &[id, body] : bodies) {
            auto const &s = pair.server_side.streams[id];
            EXPECT_TRUE(s.fin || pair.server_side.frames != 0) << "stream " << id << " waits, and nothing is on its way";
        }
        pair.server_side.under_send = nullptr;
        // Everything is read and acknowledged, and a stream both sides ended closes: a FIN that left alone is held until then.
        std::set<std::uint64_t> open;
        for (auto const &[id, body] : bodies)
            open.insert(id);
        for (std::size_t were = open.size() + 1; open.size() < were;) {
            were = open.size();
            pair.settle();
            for (auto const id : std::vector<std::uint64_t>(open.begin(), open.end())) {
                if (pair.client_side.responses.count(id) == 1) {
                    pair.close(id);
                    open.erase(id);
                }
            }
        }
        pair.expect_within();
        for (auto const &[id, body] : bodies) {
            ASSERT_EQ(pair.client_side.responses.count(id), 1u) << "stream " << id;
            EXPECT_TRUE(pair.client_side.responses.at(id).body().as<std::string>() == body) << "stream " << id;
        }
    }
}

// What is acknowledged under the very send that hands it out was not yet counted written by nghttp3, which took back, at the
// next one, part of what the body had been told acknowledged. Less than nothing was left of it early in a body: its blocks
// went, the next pieces were written over what had still to leave, and the peer read an answer of the right length that was
// not the one written. A backlog, a few sends acknowledged as they are made, more pieces.
TEST(Http3OutputBounds, PiecesAcknowledgedUnderTheirOwnSendsArriveAsTheyWereWritten) {
    for (const std::uint64_t bytes : {2750u, 3000u, 10500u, 11000u}) {
        for (const std::size_t piece : {300u, 340u, 640u, 700u}) {
            for (int under = 1; under <= 6; ++under) {
                SCOPED_TRACE(std::to_string(bytes) + " bytes, pieces of " + std::to_string(piece) + ", " + std::to_string(under) + " sends");
                Pair pair{bounds(7, bytes)};
                pair.ask(0);
                ASSERT_TRUE(pair.server->begin_streamed_response(0, answer()));
                std::string   body;
                std::uint32_t seed  = 0;
                const auto    write = [&](std::size_t up_to) {
                    while (body.size() < up_to) {
                        const auto text = pattern(piece, ++seed);
                        ASSERT_TRUE(pair.server->write_streamed_body(0, text));
                        body += text;
                    }
                };
                write(12000);
                int left                    = under;
                pair.server_side.under_send = [&](std::uint64_t id) {
                    if (left-- > 0)
                        (void) pair.acknowledge_server(id);
                };
                ASSERT_TRUE(pair.acknowledge_server(0));
                pair.server_side.under_send = nullptr;
                write(14000);
                ASSERT_TRUE(pair.server->end_streamed_response(0, nullptr));
                pair.settle();
                pair.expect_within();
                ASSERT_EQ(pair.client_side.responses.count(0), 1u);
                ASSERT_TRUE(pair.client_side.responses.at(0).body().as<std::string>() == body) << "not what was written";
            }
        }
    }
}

// ---------------------------------------------------------------------------- how a stream's part is cut
// However many streams a peer may open, and whatever the others hold, a small answer is one chunk: its share is not cut
// down to a few bytes.
TEST(Http3OutputBounds, ASmallAnswerIsOneChunkHoweverManyStreamsThereMayBe) {
    constexpr std::uint64_t last = 4 * 8;
    Pair                    pair{bounds(4096, 64 * 1024, 5000)};
    for (std::uint64_t id = 0; id < last; id += 4) {
        pair.ask(id);
        ASSERT_TRUE(pair.server->submit_response(id, answer(pattern(64 * 1024))));
    }
    // The large ones leave next to nothing of what is divided over the shares: its share is what the next one has.
    const std::uint64_t room = 64 * 1024 / 4 * 3 - pair.server_side.bytes;
    ASSERT_GT(room, 1200u) << "the case proves nothing";
    pair.ask(last);
    pair.server_side.sends.clear();
    ASSERT_TRUE(pair.server->submit_response(last, answer(pattern(900))));
    EXPECT_EQ(pair.server_side.sends, std::vector<std::uint64_t>{last});
    EXPECT_TRUE(pair.server_side.streams[last].fin);
}

// A large answer is cut in chunks the peer acknowledges one by one, 64 KiB at most; freed little by little, it goes on
// well before all of it is acknowledged, and not at each crumb.
TEST(Http3OutputBounds, ALargeAnswerIsCutInChunksNeitherWholeNorCrumbs) {
    const auto body = pattern(4 * 1024 * 1024);
    Pair       pair{bounds(4096, 1024 * 1024)};
    pair.ask(0);
    auto &sizes = pair.server_side.sizes;
    sizes.clear();
    ASSERT_TRUE(pair.server->submit_response(0, answer(body)));
    ASSERT_GT(sizes.size(), 3u) << "what QUIC holds leaves in one piece: nothing of it is freed before the last byte";
    EXPECT_LE(*std::max_element(sizes.begin(), sizes.end()), 64u * 1024);
    const auto    out          = pair.server_side.streams[0].wire.size();
    std::uint64_t acknowledged = 0;
    for (; acknowledged < out && pair.server_side.streams[0].wire.size() == out; acknowledged += 500)
        ASSERT_TRUE(pair.acknowledge_server(0, 500));
    EXPECT_LT(acknowledged, out / 2) << "it waits for more than half of what is out";
    while (pair.acknowledge_server(0, 500)) {
    }
    ASSERT_TRUE(pair.server_side.streams[0].fin);
    sizes.pop_back(); // the last one is what is left
    std::size_t small = 0;
    for (std::size_t i = 0; i < sizes.size(); ++i) {
        EXPECT_TRUE(i == 0 || sizes[i] >= 4096u) << sizes[i];
        small += sizes[i] < 16 * 1024 ? 1 : 0;
    }
    EXPECT_LE(small, sizes.size() / 2) << "it leaves in crumbs";
    pair.expect_within();
    pair.settle();
    EXPECT_TRUE(pair.client_side.responses.at(0).body().as<std::string>() == body);
}

// Three large answers whose peer acknowledges a few octets at a time: a stream goes on when there is room for its share, not
// at each crumb the others leave.
TEST(Http3OutputBounds, LargeAnswersFreedInCrumbsDoNotLeaveInCrumbs) {
    Pair pair{bounds(100, 64 * 1024)};
    for (const std::uint64_t id : {0u, 4u, 8u})
        pair.ask(id);
    auto &sizes = pair.server_side.sizes;
    sizes.clear();
    for (const std::uint64_t id : {0u, 4u, 8u})
        ASSERT_TRUE(pair.server->submit_response(id, answer(pattern(256 * 1024))));
    for (bool moved = true; moved;) {
        moved = false;
        for (const std::uint64_t id : {0u, 4u, 8u})
            moved = pair.acknowledge_server(id, 500) || moved;
    }
    for (const std::uint64_t id : {0u, 4u, 8u})
        EXPECT_TRUE(pair.server_side.streams[id].fin) << "stream " << id;
    EXPECT_LE(sizes.size(), 200u) << "at each crumb there are 251 sends"; // 153
    pair.expect_within();
}

// A backend that sets no bound still holds its default ones' worth, no more: what waits is not copied whole into it.
TEST(Http3OutputBounds, ABoundOfNoneIsTheDefaultOne) {
    ServerOwner side;
    side.bounds = bounds(0, 0);
    ServerConnection server{side, 7, ServerConnection::role::server}; // it reads them here
    side.bounds = bounds(~std::uint64_t{0}, ~std::uint64_t{0});       // the transport takes whatever comes
    ClientOwner      asks;
    ClientConnection client{asks, 1, ClientConnection::role::client};
    ASSERT_TRUE(server.bind_local_streams());
    ASSERT_TRUE(client.bind_local_streams());
    ASSERT_TRUE(client.submit_request(0, qb::http::Request{qb::http::method::GET, qb::io::uri("https://example.test/")}));
    while (Pair::carry(asks, server)) {
    }
    ASSERT_EQ(side.requests.count(0), 1u);
    ASSERT_TRUE(server.submit_response(0, answer(std::string(20 * 1024 * 1024, 'x'))));
    EXPECT_LT(side.bytes, qb::io::quic::settings{}.max_pending_stream_bytes);
    EXPECT_GT(side.bytes, 1024u * 1024);
}

// The streams that wait for room go on in the order they came, and one whose bytes are all acknowledged waits behind them.
TEST(Http3OutputBounds, TheStreamsThatWaitGoOnInTheirOrder) {
    Pair pair{bounds(16, 64 * 1024)};
    for (std::uint64_t id = 0; id <= 4 * 30; id += 4)
        pair.ask(id);
    pair.server_side.sends.clear();
    ASSERT_TRUE(pair.server->submit_response(0, answer(pattern(200 * 1024))));
    const auto                 first = pair.server_side.sends.size();
    std::vector<std::uint64_t> others;
    for (std::uint64_t id = 4; id <= 4 * 30; id += 4) {
        ASSERT_TRUE(pair.server->submit_response(id, answer("small")));
        others.push_back(id);
    }
    // One stream's bytes acknowledged at a time, the oldest first.
    for (std::size_t at = 0; at < pair.server_side.sends.size() && !pair.server_side.streams[0].fin; ++at)
        (void) pair.acknowledge_server(pair.server_side.sends[at]);
    std::vector<std::uint64_t> went;
    std::size_t                before = 0;
    for (std::size_t at = first; at < pair.server_side.sends.size(); ++at) {
        if (pair.server_side.sends[at] != 0)
            went.push_back(pair.server_side.sends[at]);
        else if (before == 0)
            before = went.size();
    }
    EXPECT_EQ(went, others);
    EXPECT_EQ(before, others.size()) << "the large answer went on before those that waited";
}

// A request whose stream closes with bytes of it still to come, or still in QUIC, has failed: its half is reset.
TEST(Http3OutputBounds, ARequestThatFailsBeforeItAllLeftHasItsHalfReset) {
    Pair              pair{{}, bounds(16, 64 * 1024)};
    qb::http::Request request{qb::http::method::POST, qb::io::uri("https://example.test/")};
    request.body() = pattern(300 * 1024);
    ASSERT_TRUE(pair.client->submit_request(0, request));
    ASSERT_FALSE(pair.client_side.streams[0].fin);
    pair.client->close_stream(0, 0x10c);
    EXPECT_EQ(pair.client_side.resets, std::vector<std::uint64_t>{0});
}

// An answer has left when its end has: one whose last send is refused has not, until the transport takes it.
TEST(Http3OutputBounds, AnAnswerWhoseEndIsRefusedHasNotLeft) {
    Pair pair{{}};
    pair.ask(0);
    pair.server_side.refuse = 1;
    ASSERT_TRUE(pair.server->submit_response(0, answer("small")));
    EXPECT_FALSE(pair.server->answer_left(0));
    pair.server->settle();
    EXPECT_TRUE(pair.server->answer_left(0));
}

// The resets of two answers given up, both refused: both are asked again.
TEST(Http3OutputBounds, EveryRefusedResetIsAskedAgain) {
    Pair pair{bounds(16, 64 * 1024)};
    pair.ask(0);
    pair.ask(4);
    pair.server_side.refuse_resets = 3;
    EXPECT_FALSE(pair.server->cancel_response(0));
    EXPECT_FALSE(pair.server->cancel_response(4));
    EXPECT_TRUE(pair.server->owes_transport());
    pair.server->settle(); // the third one refused: both wait
    EXPECT_TRUE(pair.server->owes_transport());
    pair.server->settle();
    EXPECT_FALSE(pair.server->owes_transport());
    std::sort(pair.server_side.resets.begin(), pair.server_side.resets.end());
    EXPECT_EQ(pair.server_side.resets, (std::vector<std::uint64_t>{0, 4}));
    EXPECT_EQ(pair.server_side.refusals, 3) << "each told, for the owner to ask again";
}

// The part of one stream, from the default settings (16 MiB, 4096 chunks, 100 streams), nothing acknowledged: three
// quarters of the bound are the requests'; a quarter of these over the streams is the share each keeps, 31 457 bytes and 7
// chunks; a stream alone takes its share and half of the rest, 28.3 % of the bound. The next one its share and half of what
// that leaves, and so on: the last of a hundred still has its share.
TEST(Http3OutputBounds, AStreamAloneTakesLittleMoreThanAQuarterOfItsConnection) {
    const auto turns = [] {
        for (int turn = 0; turn < 50; ++turn)
            qb::io::async::run(EVRUN_NOWAIT); // what a drain leaves goes on at the loop's passes
    };
    Pair       pair{qb::io::quic::settings{}};
    const auto taken = [&](std::uint64_t id) {
        pair.ask(id);
        EXPECT_TRUE(pair.server->submit_response(id, answer(pattern(5 * 1024 * 1024))));
        turns();
        return pair.server_side.streams[id].wire.size();
    };
    EXPECT_EQ(taken(0), 4750049u);
    EXPECT_EQ(taken(4), 2390753u);
    for (std::uint64_t id = 8; id < 4 * 99; id += 4)
        EXPECT_GE(taken(id), 31457u) << "stream " << id;
    EXPECT_EQ(taken(4 * 99), 31457u);
    pair.expect_within();

    Pair pieces{qb::io::quic::settings{}};
    pieces.ask(0);
    ASSERT_TRUE(pieces.server->begin_streamed_response(0, answer()));
    for (int i = 0; i < 4000; ++i)
        ASSERT_TRUE(pieces.server->write_streamed_body(0, "a piece"));
    turns();
    EXPECT_EQ(pieces.server_side.streams[0].held.size(), 1159u);
    pieces.expect_within();
}

// A stream that closed is gone with all this side kept of it. An answer made for it afterwards -- its program kept the
// session, or names the stream to the server -- has nowhere to go: it is refused, and leaves nothing behind.
TEST(Http3OutputBounds, AnAnswerMadeForAStreamThatClosedIsRefusedAndKeepsNothing) {
    for (const bool streamed : {false, true}) {
        SCOPED_TRACE(streamed);
        Pair pair{qb::io::quic::settings{}};
        pair.ask(0);
        pair.close(0, 0x10c);
        const auto kept = pair.server->stream_state_count();
        ASSERT_FALSE(pair.server->has_open_request_stream());
        if (streamed) {
            EXPECT_FALSE(pair.server->begin_streamed_response(0, answer()));
        } else {
            EXPECT_FALSE(pair.server->submit_response(0, answer(pattern(64 * 1024))));
        }
        EXPECT_EQ(pair.server->stream_state_count(), kept) << "a state, and the body with it, that no close will ever erase";
        EXPECT_FALSE(pair.server->has_open_request_stream()) << "a graceful shutdown waits for a stream that is gone";
        pair.expect_within();
    }
}

// The sweep of a server's streams (Huly QB-1304), its times chosen: a response is reset once nothing of it was handed to
// QUIC, and nothing of it acknowledged, for STREAM_IDLE_TIMEOUT; a request not complete, once no octet of its body came for
// STREAM_INCOMPLETE_TIMEOUT.
struct Sweeps {
    Pair                                 &pair;
    std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now();

    /// One more sweep, `later` than the one before: the streams it reset.
    std::uint32_t
    operator()(qb::duration later) {
        now += later;
        return pair.server->cleanup_idle_streams(now, qb::http3::constants::STREAM_IDLE_TIMEOUT,
                                                 qb::http3::constants::STREAM_INCOMPLETE_TIMEOUT);
    }
};
using Ids = std::vector<std::uint64_t>;

TEST(Http3StreamSweep, AResponseNothingOfWhichMovesIsReset) {
    Pair   pair{bounds(16, 64 * 1024)};
    Sweeps sweep{pair};
    pair.ask(0);
    ASSERT_TRUE(pair.server->submit_response(0, answer(pattern(200 * 1024))));
    EXPECT_EQ(sweep(0s), 0u);
    EXPECT_EQ(sweep(30s), 0u) << "its time is not past yet";
    EXPECT_EQ(sweep(1ms), 1u);
    EXPECT_EQ(pair.server_side.resets, Ids{0});
    EXPECT_EQ(sweep(1h), 0u) << "given up once";
    pair.close(0);
    EXPECT_FALSE(pair.server->has_open_request_stream());
    pair.expect_within();
}

TEST(Http3StreamSweep, AResponseThatMovesIsServedHoweverSlowly) {
    Pair   pair{bounds(16, 64 * 1024)};
    Sweeps sweep{pair};
    pair.ask(0);
    ASSERT_TRUE(pair.server->submit_response(0, answer(pattern(200 * 1024))));
    EXPECT_EQ(sweep(0s), 0u);
    for (int i = 0; i < 40; ++i) {
        ASSERT_TRUE(pair.acknowledge_server(0, 1));
        EXPECT_EQ(sweep(29s), 0u) << "one byte acknowledged is progress";
    }
    EXPECT_EQ(sweep(29s), 0u);
    EXPECT_EQ(sweep(2s), 1u);
    pair.expect_within();
}

// The client's part alone is timed: not the handler's, nor a producer's that has nothing to say.
TEST(Http3StreamSweep, OnlyWhatWaitsForThePeerCounts) {
    Pair   pair{{}};
    Sweeps sweep{pair};
    pair.ask(0); // its handler does not answer
    pair.ask(4);
    ASSERT_TRUE(pair.server->begin_streamed_response(4, answer()));
    ASSERT_TRUE(pair.server->write_streamed_body(4, "an event"));
    pair.ask(8);
    ASSERT_TRUE(pair.server->submit_response(8, answer("whole")));
    pair.settle();
    for (int i = 0; i < 3; ++i)
        EXPECT_EQ(sweep(1h), 0u);
    ASSERT_TRUE(pair.server->write_streamed_body(4, "another"));
    EXPECT_EQ(sweep(1h), 0u) << "timed from the sweep that saw it wait";
    EXPECT_EQ(sweep(30s), 0u);
    EXPECT_EQ(sweep(1ms), 1u);
    EXPECT_EQ(pair.server_side.resets, Ids{4});
}

/// The bytes of a request's stream, whole: what a client that nothing holds back would send.
std::string
upload_bytes(std::size_t body) {
    Pair              alone{{}};
    qb::http::Request request{qb::http::method::POST, qb::io::uri("https://example.test/")};
    request.body() = pattern(body);
    EXPECT_TRUE(alone.client->submit_request(0, request));
    EXPECT_TRUE(alone.client_side.streams[0].fin);
    return alone.client_side.streams[0].wire;
}

TEST(Http3StreamSweep, ARequestWhoseBodyStopsIsReset) {
    const auto bytes = upload_bytes(3000);
    Pair       pair{{}};
    Sweeps     sweep{pair};
    ASSERT_TRUE(pair.server->read_stream(0, bytes.substr(0, 1500), false));
    EXPECT_EQ(sweep(0s), 0u);
    EXPECT_EQ(sweep(10s), 0u) << "its time is not past yet";
    EXPECT_EQ(sweep(1ms), 1u);
    EXPECT_EQ(pair.server_side.resets, Ids{0});
    EXPECT_TRUE(pair.server_side.requests.empty());
    EXPECT_EQ(sweep(1h), 0u) << "neither twice, nor the connection's own streams";
}

TEST(Http3StreamSweep, ABodyThatMovesIsServedHoweverSlowly) {
    const auto bytes = upload_bytes(40);
    Pair       pair{{}};
    Sweeps     sweep{pair};
    ASSERT_TRUE(pair.server->read_stream(0, bytes.substr(0, bytes.size() - 40), false));
    EXPECT_EQ(sweep(0s), 0u);
    for (auto at = bytes.size() - 40; at < bytes.size(); ++at) {
        EXPECT_EQ(sweep(9s), 0u);
        ASSERT_TRUE(pair.server->read_stream(0, bytes.substr(at, 1), at + 1 == bytes.size()));
        EXPECT_EQ(sweep(9s), 0u) << "one byte of it is progress";
    }
    ASSERT_EQ(pair.server_side.requests.count(0), 1u);
    EXPECT_EQ(pair.server_side.requests.at(0).body().size(), 40u);
    EXPECT_EQ(sweep(1h), 0u) << "complete: its handler's turn";
}

// A header section that does not end brings no octet of a body, as a header block does not on HTTP/2.
TEST(Http3StreamSweep, AHeaderSectionThatDoesNotEndIsReset) {
    const auto bytes = upload_bytes(40);
    Pair       pair{{}};
    Sweeps     sweep{pair};
    ASSERT_TRUE(pair.server->read_stream(0, bytes.substr(0, 3), false));
    EXPECT_EQ(sweep(0s), 0u);
    ASSERT_TRUE(pair.server->read_stream(0, bytes.substr(3, 1), false));
    EXPECT_EQ(sweep(11s), 1u);
}

// A request refused for its size has its answer, and its client is asked to stop. Until that is taken it is the response's
// time; past it, the request's: one never ended leaves no state behind.
TEST(Http3StreamSweep, ARequestAnsweredBeforeItsEndAndNeverEndedIsReset) {
    const auto bytes = upload_bytes(3000);
    Pair       pair{{}};
    Sweeps     sweep{pair};
    pair.server_side.max_body = 1000;
    ASSERT_TRUE(pair.server->read_stream(0, bytes.substr(0, 1500), false));
    ASSERT_TRUE(pair.server_side.streams[0].fin) << "not answered";
    EXPECT_EQ(sweep(0s), 0u);
    EXPECT_EQ(sweep(29s), 0u) << "its answer is not taken yet";
    ASSERT_TRUE(pair.acknowledge_server(0));
    EXPECT_EQ(sweep(0s), 0u);
    ASSERT_TRUE(pair.server->read_stream(0, bytes.substr(1500, 1000), false));
    EXPECT_EQ(sweep(10s), 0u);
    EXPECT_EQ(sweep(1ms), 1u);

    Pair   ended{{}};
    Sweeps other{ended};
    ended.server_side.max_body = 1000;
    ASSERT_TRUE(ended.server->read_stream(0, bytes, true));
    ASSERT_TRUE(ended.acknowledge_server(0));
    EXPECT_EQ(other(0s), 0u);
    EXPECT_EQ(other(1h), 0u) << "both halves ended: its close is on its way";
}

// The end of a response that left alone, no byte with it: nothing tells its acknowledgement but the stream's close.
TEST(Http3StreamSweep, AnEndThatLeftAloneIsWaitedForAsTheRest) {
    Pair   pair{{}};
    Sweeps sweep{pair};
    pair.ask(0);
    ASSERT_TRUE(pair.server->begin_streamed_response(0, answer()));
    ASSERT_TRUE(pair.server->write_streamed_body(0, "all of it"));
    pair.settle();
    EXPECT_EQ(sweep(0s), 0u);
    ASSERT_TRUE(pair.server->end_streamed_response(0, nullptr));
    ASSERT_TRUE(pair.server_side.streams[0].fin);
    ASSERT_EQ(pair.server_side.streams[0].held.size(), 1u);
    EXPECT_EQ(sweep(1h), 0u);
    EXPECT_EQ(sweep(30s), 0u);
    EXPECT_EQ(sweep(1ms), 1u);
}

// QUIC sends in the order it is handed. A small answer handed behind a long one leaves when the long one's bytes before it
// have: it is given that long, and no more.
TEST(Http3StreamSweep, AResponseBehindAnothersBytesMovesWithThem) {
    Pair   pair{bounds(4096, 1024 * 1024)};
    Sweeps sweep{pair};
    pair.ask(0);
    pair.ask(4);
    ASSERT_TRUE(pair.server->submit_response(0, answer(pattern(4 * 1024 * 1024))));
    ASSERT_TRUE(pair.server->submit_response(4, answer("small")));
    EXPECT_EQ(sweep(0s), 0u);
    const auto before_it = pair.server_side.streams[0].wire.size();
    ASSERT_GT(before_it, 200u * 1024);
    for (int part = 1; part <= 5; ++part) {
        ASSERT_TRUE(pair.acknowledge_server(0, part == 5 ? before_it - before_it / 5 * 4 : before_it / 5));
        EXPECT_EQ(sweep(20s), 0u) << "part " << part << " of what was before it";
    }
    ASSERT_GT(pair.server_side.streams[0].wire.size(), before_it) << "the case proves nothing: the long one does not go on";
    ASSERT_TRUE(pair.acknowledge_server(0, 1000));
    EXPECT_EQ(sweep(20s), 0u);
    ASSERT_TRUE(pair.acknowledge_server(0, 1000));
    EXPECT_EQ(sweep(20s), 1u) << "all that was before it was taken, and nothing of it";
    EXPECT_EQ(pair.server_side.resets, Ids{4});
    pair.expect_within();
}

// The answers that wait for the room others hold have their time from the reset of these, which gives them some.
TEST(Http3StreamSweep, AResponseThatWaitsForRoomHasItsTimeOnceThereIsSome) {
    Pair   pair{bounds(16, 64 * 1024)};
    Sweeps sweep{pair};
    Ids    in_quic, waiting;
    for (std::uint64_t id = 0; id <= 4 * 30; id += 4) {
        pair.ask(id);
        ASSERT_TRUE(pair.server->submit_response(id, answer(pattern(id == 0 ? 200 * 1024 : 10))));
        (pair.server_side.streams[id].wire.empty() ? waiting : in_quic).push_back(id);
    }
    ASSERT_FALSE(waiting.empty());
    EXPECT_EQ(sweep(0s), 0u);
    EXPECT_EQ(sweep(31s), in_quic.size());
    auto resets = pair.server_side.resets;
    std::sort(resets.begin(), resets.end());
    EXPECT_EQ(resets, in_quic);
    for (const auto id : in_quic) {
        pair.close(id, 0x10c);
        pair.server_side.streams.erase(id); // nothing more of it is read
    }
    EXPECT_EQ(sweep(29s), 0u);
    pair.settle();
    for (const auto id : waiting)
        EXPECT_EQ(pair.client_side.responses.count(id), 1u) << "stream " << id;
    pair.expect_within();
}

TEST(Http3StreamSweep, AResetRefusedIsAskedAgainAndTheNextStreamWaitsForItsOwn) {
    Pair   pair{bounds(16, 64 * 1024)};
    Sweeps sweep{pair};
    for (const std::uint64_t id : {0u, 4u}) {
        pair.ask(id);
        ASSERT_TRUE(pair.server->submit_response(id, answer("small")));
    }
    EXPECT_EQ(sweep(0s), 0u);
    pair.server_side.refuse_resets = 1;
    EXPECT_EQ(sweep(31s), 0u);
    EXPECT_TRUE(pair.server_side.resets.empty());
    EXPECT_EQ(pair.server_side.refusals, 1) << "one is asked: there is no memory for the other's either";
    pair.server->settle();
    EXPECT_EQ(pair.server_side.resets.size(), 1u);
    EXPECT_EQ(sweep(5s), 1u);
    EXPECT_EQ(pair.server_side.resets.size(), 2u);
    EXPECT_FALSE(pair.server->owes_transport());
}

// A reset tells the stream's close, and the program's code runs there: it may end the connection. The sweep stops at it.
TEST(Http3StreamSweep, AResetMayEndTheConnectionUnderTheSweep) {
    for (const bool destroyed : {false, true}) {
        SCOPED_TRACE(destroyed);
        Pair   pair{bounds(16, 64 * 1024)};
        Sweeps sweep{pair};
        for (const std::uint64_t id : {0u, 4u, 8u}) {
            pair.ask(id);
            ASSERT_TRUE(pair.server->submit_response(id, answer("small")));
        }
        pair.server_side.under_reset = [&](std::uint64_t) {
            if (destroyed)
                pair.server.reset();
            else
                pair.server->mark_closing();
        };
        EXPECT_EQ(sweep(0s), 0u);
        EXPECT_EQ(sweep(31s), 1u);
        EXPECT_EQ(pair.server_side.resets.size(), 1u);
        if (!destroyed) {
            EXPECT_EQ(sweep(1h), 0u) << "a connection that ends is swept no more";
        }
    }
}

} // namespace http3_output_bounds_test

template <>
struct qb::protocol::http3::ConnectionTestPeer<http3_output_bounds_test::ServerConnection> {
    static bool
    sweep_armed(http3_output_bounds_test::ServerConnection const &server) {
        return server._stream_sweep_armed;
    }
    static void
    sweep_tick(http3_output_bounds_test::ServerConnection &server) {
        server.on_stream_sweep_tick();
    }
};

namespace http3_output_bounds_test {

using SweepPeer = qb::protocol::http3::ConnectionTestPeer<ServerConnection>;

TEST(Http3StreamSweep, ATickIsDueWhileRequestStreamsAreOpen) {
    Pair pair{{}};
    EXPECT_FALSE(SweepPeer::sweep_armed(*pair.server)) << "no request yet, the connection's own streams alone";
    pair.ask(0);
    EXPECT_TRUE(SweepPeer::sweep_armed(*pair.server));
    SweepPeer::sweep_tick(*pair.server);
    EXPECT_TRUE(SweepPeer::sweep_armed(*pair.server)) << "one is open still";
    pair.close(0);
    SweepPeer::sweep_tick(*pair.server);
    EXPECT_FALSE(SweepPeer::sweep_armed(*pair.server));
    pair.ask(4);
    EXPECT_TRUE(SweepPeer::sweep_armed(*pair.server));
    pair.server->mark_closing();
    SweepPeer::sweep_tick(*pair.server);
    EXPECT_FALSE(SweepPeer::sweep_armed(*pair.server)) << "the connection ends";
}

// The connection's own timer, at its real time: one sweep's period at most. The connection has moved since it was armed,
// and is destroyed under the reset, the timer in its own tick with it.
TEST(Http3StreamSweep, TheTimerSweepsAConnectionThatMovedAndMayEndWithIt) {
    Pair pair{bounds(16, 64 * 1024)};
    pair.ask(0);
    ASSERT_TRUE(pair.server->submit_response(0, answer(pattern(200 * 1024))));
    const auto before = std::chrono::steady_clock::now() - qb::http3::constants::STREAM_IDLE_TIMEOUT;
    ASSERT_EQ(
        pair.server->cleanup_idle_streams(before, qb::http3::constants::STREAM_IDLE_TIMEOUT, qb::http3::constants::STREAM_INCOMPLETE_TIMEOUT),
        0u); // seen to wait since then
    pair.server                  = std::make_unique<ServerConnection>(std::move(*pair.server));
    pair.server_side.under_reset = [&](std::uint64_t) {
        pair.server.reset();
    };
    const auto deadline = std::chrono::steady_clock::now() + 2 * qb::http3::constants::CLEANUP_INTERVAL;
    while (pair.server && std::chrono::steady_clock::now() < deadline) {
        if (!qb::io::async::run(EVRUN_NOWAIT))
            std::this_thread::sleep_for(1ms);
    }
    EXPECT_FALSE(pair.server) << "no tick came";
    EXPECT_EQ(pair.server_side.resets, Ids{0});
    qb::io::async::run(EVRUN_NOWAIT);
}

// ================================================================================================= part 2: QUIC loopback
using Session = qb::http3::DefaultSession;
using Context = qb::http::Context<Session>;
using Stream  = qb::http::ResponseStream<Session>;

class Http3OutputBoundsLoopback : public ::testing::Test {
protected:
    std::uint16_t                        port   = qb::http::test::ephemeral_udp_port();
    std::unique_ptr<qb::http3::Server<>> server = qb::http3::make_server();
    std::shared_ptr<qb::http3::Client>   client = qb::http3::make_client(origin());
    std::map<int, qb::http::Response>    responses;
    std::vector<std::shared_ptr<Stream>> streams;

    void
    SetUp() override {
        ASSERT_TRUE(qb::http::test::certs_available()) << "the HTTP/3 system tests need the TLS test certificates";
        client->set_verify_peer(false);
        client->set_auto_reconnect(false); // a connection closed under a case is its failure, not a retry
    }
    void
    TearDown() override {
        streams.clear();
        client->disconnect();
        server->close();
    }
    [[nodiscard]] std::string
    origin() const {
        return "https://127.0.0.1:" + std::to_string(port);
    }
    void
    listen(qb::io::quic::settings const &settings) {
        server->set_settings(settings);
        server->router().compile();
        ASSERT_TRUE(server->listen(qb::io::uri(origin()), qb::http::test::ssl_cert_path(), qb::http::test::ssl_key_path()));
        server->set_settings({}); // the connections keep to what the server listens with
    }
    void
    ask(int tag, std::string const &path, std::string body = {}) {
        qb::http::Request request{body.empty() ? qb::http::method::GET : qb::http::method::POST, qb::io::uri(origin() + path)};
        if (!body.empty())
            request.body() = std::move(body);
        ASSERT_TRUE(client->push_request(std::move(request), [this, tag](qb::http::Response r) { responses.emplace(tag, std::move(r)); }));
    }
    static bool
    pump(std::function<bool()> const &done, std::chrono::milliseconds budget = 20s) {
        const auto deadline = std::chrono::steady_clock::now() + budget;
        while (!done()) {
            if (std::chrono::steady_clock::now() >= deadline)
                return false;
            if (!qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT))
                std::this_thread::sleep_for(1ms);
        }
        return true;
    }
    /// The response to `tag`, once it came.
    std::string
    body_of(int tag) {
        EXPECT_TRUE(pump([&] { return responses.count(tag) == 1; })) << "no answer to " << tag;
        if (responses.count(tag) == 0)
            return "(none)";
        EXPECT_EQ(responses.at(tag).status(), qb::http::status::OK) << responses.at(tag).body().as<std::string>();
        return responses.at(tag).body().as<std::string>();
    }
};

TEST_F(Http3OutputBoundsLoopback, AResponseWrittenInManySmallPiecesArrivesWhole) {
    std::string sent;
    server->router().get("/pieces", [&](std::shared_ptr<Context> ctx) {
        ctx->response().status() = qb::http::status::OK;
        auto stream              = ctx->begin_stream();
        for (int i = 0; i < 5000; ++i) {
            const auto piece = std::to_string(10000 + i);
            sent += piece;
            EXPECT_EQ(stream->write(piece), Stream::write_result::taken);
        }
        ctx->response().trailers().set_header("x-count", "5000");
        stream->end();
    });
    server->router().get("/plain", [](std::shared_ptr<Context> ctx) { ctx->text("still served"); });
    listen({});
    ask(1, "/pieces");
    EXPECT_EQ(body_of(1), sent);
    EXPECT_EQ(responses.at(1).trailers().header("x-count"), "5000");
    ask(2, "/plain");
    EXPECT_EQ(body_of(2), "still served");
}

// Small pieces fill the chunks QUIC may hold long before the watermark's bytes: the producer is told to wait there, and to
// go on once there is room -- by a coroutine's `drain()` or `on_drain()`'s callback --, so what it leaves queued stays small.
TEST_F(Http3OutputBoundsLoopback, AProducerOfSmallPiecesIsToldToWaitWhileQuicHasNoRoom) {
    std::shared_ptr<Stream> stream;
    std::string             sent;
    std::size_t             most_pending = 0, waits = 0, high = 0;
    bool                    waited_for_the_head = false;
    std::function<void()>   go_on;
    const auto              more = [&] {
        while (sent.size() < 5 * 4000) {
            if (stream->needs_drain()) {
                ++waits;
                EXPECT_TRUE(stream->on_drain([&] { go_on(); }));
                return;
            }
            const auto piece = std::to_string(10000 + sent.size() / 5);
            ASSERT_EQ(stream->write(piece), Stream::write_result::taken);
            sent += piece;
            most_pending = std::max(most_pending, stream->pending());
        }
        stream->end();
        stream.reset();
    };
    go_on = [&] {
        EXPECT_FALSE(stream->needs_drain()) << "told to go on while QUIC has no room";
        more();
    };
    server->router().get("/pieces", [&](std::shared_ptr<Context> ctx) {
        ctx->response().status() = qb::http::status::OK;
        stream                   = ctx->begin_stream();
        high                     = stream->high_watermark();
        more();
    });
    // A piece past the room there is, under the low watermark: an acknowledgement makes room for a part of it, which is
    // not yet the word to go on.
    const auto large = pattern(500 * 1000);
    server->router().get("/large", [&](std::shared_ptr<Context> ctx) {
        ctx->response().status() = qb::http::status::OK;
        stream                   = ctx->begin_stream();
        EXPECT_EQ(stream->write(large), Stream::write_result::taken);
        EXPECT_LE(stream->pending(), stream->low_watermark());
        EXPECT_TRUE(stream->needs_drain()) << "the case proves nothing: the piece found room";
        EXPECT_TRUE(stream->on_drain([&] {
            EXPECT_FALSE(stream->needs_drain()) << "told to go on while a part of the piece waits";
            stream->end();
            stream.reset();
        }));
    });
    // A connection whose chunks are all taken when a stream begins: its producer waits before its first piece, and the
    // head, whose acknowledgement tells a producer nothing, is all that leaves meanwhile.
    std::shared_ptr<Stream>               late;
    std::vector<std::shared_ptr<Context>> held;
    server->router().get("/held", [&](std::shared_ptr<Context> ctx) { held.push_back(ctx); });
    listen(bounds(32, 1024 * 1024));
    ask(1, "/pieces");
    EXPECT_EQ(body_of(1), sent);
    EXPECT_GE(waits, 10u) << "the producer was never told to wait";
    EXPECT_LT(most_pending, std::size_t{4096});
    EXPECT_LT(most_pending, high / 2);
    ask(0, "/large");
    EXPECT_TRUE(body_of(0) == large);

    for (int tag = 2; tag < 42; ++tag)
        ask(tag, "/held");
    ASSERT_TRUE(pump([&] { return held.size() == 40; }));
    for (std::size_t i = 0; i + 1 < held.size(); ++i)
        held[i]->text("whole");
    late = held.back()->begin_stream();
    ASSERT_TRUE(late);
    waited_for_the_head = late->needs_drain();
    EXPECT_TRUE(waited_for_the_head) << "the case proves nothing: the head found room";
    bool told = false;
    EXPECT_TRUE(late->on_drain([&] { told = true; }));
    EXPECT_FALSE(told);
    ASSERT_TRUE(pump([&] { return told; })) << "a producer whose head waited was never told of room";
    EXPECT_FALSE(late->needs_drain());
    EXPECT_EQ(late->write("late"), Stream::write_result::taken);
    late->end();
    late.reset();
    held.clear();
    for (int tag = 2; tag < 42; ++tag)
        EXPECT_EQ(body_of(tag), tag == 41 ? "late" : "whole");
}

#if defined(QB_HAS_COMPRESSION)
TEST_F(Http3OutputBoundsLoopback, ACompressedResponseWrittenInManySmallPiecesArrivesWhole) {
    std::string sent;
    server->router().use(qb::http::compression_middleware<Session>());
    server->router().get("/pieces", [&](std::shared_ptr<Context> ctx) {
        ctx->response().status() = qb::http::status::OK;
        ctx->response().set_header("content-type", "text/plain");
        auto stream = ctx->begin_stream();
        for (int i = 0; i < 5000; ++i) {
            const auto piece = std::to_string(10000 + i);
            sent += piece;
            EXPECT_EQ(stream->write(piece), Stream::write_result::taken);
        }
        ctx->response().trailers().set_header("x-count", "5000");
        stream->end();
    });
    listen(bounds(64, 64 * 1024));
    qb::http::Request request{qb::http::method::GET, qb::io::uri(origin() + "/pieces")};
    request.set_header("accept-encoding", "gzip");
    ASSERT_TRUE(client->push_request(std::move(request), [this](qb::http::Response r) { responses.emplace(1, std::move(r)); }));
    ASSERT_TRUE(pump([&] { return responses.count(1) == 1; }));
    auto &response = responses.at(1);
    ASSERT_EQ(response.status(), qb::http::status::OK) << response.body().as<std::string>();
    if (!response.header("content-encoding").empty()) {
        EXPECT_EQ(response.header("content-encoding"), "gzip");
        response.body().uncompress("gzip");
    }
    EXPECT_EQ(response.body().as<std::string>(), sent);
    EXPECT_EQ(response.trailers().header("x-count"), "5000");
}
#endif

TEST_F(Http3OutputBoundsLoopback, ManyLargeAnswersAndUploadsAtOnceAllArrive) {
    const auto body = pattern(200 * 1024);
    server->router().get("/large", [&](std::shared_ptr<Context> ctx) { ctx->text(std::string{body}); });
    server->router().post("/upload", [&](std::shared_ptr<Context> ctx) {
        ctx->text(ctx->request().body().as<std::string>() == body ? "whole" : "not what was sent");
    });
    listen(bounds(64, 256 * 1024));
    client->set_settings(bounds(64, 256 * 1024));
    for (int tag = 0; tag < 40; ++tag)
        ask(tag, tag % 2 ? "/upload" : "/large", tag % 2 ? body : std::string{});
    for (int tag = 0; tag < 40; ++tag)
        ASSERT_TRUE(body_of(tag) == (tag % 2 ? "whole" : body)) << tag;
}

// Requests refused for their size while the client acknowledges nothing: more answers than the connection has chunks for.
// Each is followed by a STOP_SENDING, whose close of one half came while the answer still waited, and took it.
TEST_F(Http3OutputBoundsLoopback, ARefusedRequestsAnswerLeavesThoughItWaitedForRoom) {
    server->router().post("/upload", [](std::shared_ptr<Context> ctx) { ctx->text("taken"); });
    qb::http::request_limits limits;
    limits.max_body_size = 1000;
    server->set_request_limits(limits);
    listen(bounds(16, 1024 * 1024));
    auto  held  = std::make_unique<qb::http::test::HeldQuicBackend>();
    auto *probe = held.get();
    client->set_backend(std::move(held));
    ask(0, "/upload", "small"); // the connection, up and settled
    EXPECT_EQ(body_of(0), "taken");
    probe->hold = true;
    for (int tag = 1; tag <= 40; ++tag)
        ask(tag, "/upload", std::string(2000, 'x'));
    const auto until = std::chrono::steady_clock::now() + 300ms; // the server reads them all, and answers
    ASSERT_FALSE(pump([&] { return std::chrono::steady_clock::now() >= until && responses.size() > 1; }, 400ms));
    probe->release();
    client->poll();
    ASSERT_TRUE(pump([&] { return responses.size() == 41; })) << responses.size() - 1 << " of 40 answered";
    for (int tag = 1; tag <= 40; ++tag)
        EXPECT_EQ(responses.at(tag).status(), qb::http::status::PAYLOAD_TOO_LARGE) << tag;
}

// The client resets its half of an exchange whose answer is made but still waits for room: the answer goes on.
TEST_F(Http3OutputBoundsLoopback, AnAnswerThatWaitsForRoomOutlivesTheResetOfTheRequestsHalf) {
    const auto body = pattern(300 * 1024);
    server->router().get("/large", [&](std::shared_ptr<Context> ctx) { ctx->text(std::string{body}); });
    auto  watched = std::make_unique<qb::http::test::HeldQuicBackend>();
    auto *probe   = watched.get();
    server->set_backend(std::move(watched));
    listen(bounds(64, 64 * 1024));
    ask(1, "/large");
    // The peer's reset of its half, told as the answer's first bytes leave.
    probe->after_first_send_on = [probe](std::uint64_t connection_id, std::uint64_t stream_id) {
        if (stream_id != 0)
            return false;
        qb::io::quic::backend_event reset;
        reset.type          = qb::io::quic::backend_event::kind::stream_closed;
        reset.connection_id = connection_id;
        reset.stream_id     = stream_id;
        reset.error_code    = 0x10c; // H3_REQUEST_CANCELLED
        reset.stream_reason = qb::io::quic::stream_close_reason::reset;
        reset.one_half      = true;
        probe->told.push_back(std::move(reset));
        return true;
    };
    EXPECT_TRUE(body_of(1) == body);
    EXPECT_FALSE(probe->after_first_send_on) << "the reset was never told: the case proves nothing";
}

// ---------------------------------------------------------------------------- what the transport refuses is asked again
// Two connections. The first one's answer is refused under the turn that asks the transport again for the second's: that
// turn had passed the first connection, nothing told of its answer again, and its client waited for ever.
TEST_F(Http3OutputBoundsLoopback, AnAnswerRefusedWhileAnothersIsAskedAgainIsAskedAgainToo) {
    std::map<std::string, std::shared_ptr<Context>> waiting;
    server->router().get("/:who", [&](std::shared_ptr<Context> ctx) { waiting[std::string(ctx->path_param("who"))] = ctx; });
    auto  watched = std::make_unique<qb::http::test::HeldQuicBackend>();
    auto *probe   = watched.get();
    server->set_backend(std::move(watched));
    listen({});
    auto other = qb::http3::make_client(origin());
    other->set_verify_peer(false);
    other->set_auto_reconnect(false);
    ask(1, "/first");
    ASSERT_TRUE(pump([&] { return waiting.count("first") == 1; }));
    qb::http::Request request{qb::http::method::GET, qb::io::uri(origin() + "/second")};
    ASSERT_TRUE(other->push_request(std::move(request), [this](qb::http::Response r) { responses.emplace(2, std::move(r)); }));
    ASSERT_TRUE(pump([&] { return waiting.count("second") == 1; }));

    int  refusals      = 0;
    bool refuse        = false;
    probe->refuse_send = [&](std::uint64_t, std::uint64_t stream_id) {
        const bool now = stream_id == 0 && std::exchange(refuse, false);
        refusals += now ? 1 : 0;
        return now;
    };
    waiting["second"]->add_lifecycle_hook([&](Context &, qb::http::HookPoint point) {
        if (point == qb::http::HookPoint::POST_RESPONSE_SEND) {
            refuse = true;
            waiting["first"]->text("the first");
        }
    });
    refuse = true;
    waiting["second"]->text("the second");
    EXPECT_TRUE(pump([&] { return responses.size() == 2; }, 5s)) << "one answer is never asked again";
    EXPECT_EQ(refusals, 2) << "the case proves nothing";
    EXPECT_EQ(body_of(1), "the first");
    EXPECT_EQ(body_of(2), "the second");
    other->disconnect();
    waiting.clear();
}

// The peer resets its half of an exchange whose answer is not made, and the transport refuses the reset of ours. That
// reset is the peer's one word of the exchange's end: it was forgotten with the stream's state.
TEST_F(Http3OutputBoundsLoopback, ARefusedResetOutlivesTheCloseOfTheRequestsHalf) {
    std::shared_ptr<Stream> stream;
    server->router().get("/", [&](std::shared_ptr<Context> ctx) {
        stream = ctx->begin_stream();
        EXPECT_EQ(stream->write("a piece"), Stream::write_result::taken);
    });
    auto  watched = std::make_unique<qb::http::test::HeldQuicBackend>();
    auto *probe   = watched.get();
    server->set_backend(std::move(watched));
    listen({});
    std::uint64_t connection_id = 0;
    probe->after_first_send_on  = [&](std::uint64_t id, std::uint64_t stream_id) {
        connection_id = id;
        return stream_id == 0;
    };
    ask(1, "/");
    ASSERT_TRUE(pump([&] { return stream != nullptr; }));
    int resets          = 0;
    probe->refuse_reset = [&](std::uint64_t, std::uint64_t) {
        return ++resets <= 2;
    };
    qb::io::quic::backend_event reset;
    reset.type          = qb::io::quic::backend_event::kind::stream_closed;
    reset.connection_id = connection_id;
    reset.stream_id     = 0;
    reset.error_code    = 0x10c; // H3_REQUEST_CANCELLED
    reset.stream_reason = qb::io::quic::stream_close_reason::reset;
    reset.one_half      = true;
    probe->told.push_back(std::move(reset));
    ask(2, "/none"); // its bytes bring the server a drain
    ASSERT_TRUE(pump([&] { return responses.count(1) == 1; }, 5s)) << "the reset was asked " << resets << " times, and never left";
    EXPECT_EQ(responses.at(1).failure, qb::http::client_errc::stream_reset);
    EXPECT_EQ(resets, 3);
    EXPECT_TRUE(stream->cancelled());
    EXPECT_TRUE(pump([&] { return server->http3_stream_state_count() <= 3; }, 5s)) << "a state is left, the peer's own three aside";
}

// A GOAWAY whose send is refused is asked again too, and the server's other connections are told theirs: the drain ends.
TEST_F(Http3OutputBoundsLoopback, AServerWhoseGoawayIsRefusedDrainsAllTheSame) {
    server->router().get("/", [](std::shared_ptr<Context> ctx) { ctx->text("here"); });
    auto  watched = std::make_unique<qb::http::test::HeldQuicBackend>();
    auto *probe   = watched.get();
    server->set_backend(std::move(watched));
    listen({});
    auto other = qb::http3::make_client(origin());
    other->set_verify_peer(false);
    other->set_auto_reconnect(false);
    ask(1, "/");
    ASSERT_TRUE(other->push_request(qb::http::Request{qb::http::method::GET, qb::io::uri(origin() + "/")},
                                    [this](qb::http::Response r) { responses.emplace(2, std::move(r)); }));
    ASSERT_TRUE(pump([&] { return responses.size() == 2; }));
    int refusals       = 0;
    probe->refuse_send = [&](std::uint64_t, std::uint64_t) {
        return ++refusals == 1;
    };
    std::optional<qb::http::drain_outcome> outcome;
    EXPECT_NO_THROW(EXPECT_TRUE(server->drain(5s, [&](qb::http::drain_outcome how) { outcome = how; })));
    EXPECT_TRUE(pump([&] { return outcome.has_value(); }, 10s));
    EXPECT_EQ(outcome, qb::http::drain_outcome::drained);
    EXPECT_GT(refusals, 1) << "the case proves nothing";
    other->disconnect();
}

// The final GOAWAY says which requests were never processed: the close waits until the peer has it. Refused by the
// transport, its bytes were counted nowhere, and the connection closed as if they had arrived.
TEST_F(Http3OutputBoundsLoopback, AFinalGoawayTheTransportRefusesLeavesBeforeTheClose) {
    server->router().get("/", [](std::shared_ptr<Context> ctx) { ctx->text("here"); });
    auto  watched = std::make_unique<qb::http::test::HeldQuicBackend>();
    auto *probe   = watched.get();
    server->set_backend(std::move(watched));
    listen({});
    ask(1, "/");
    EXPECT_EQ(body_of(1), "here");
    int asked          = 0; // the sends of the server's control stream since the drain: the notice, then the final GOAWAY
    probe->refuse_send = [&](std::uint64_t, std::uint64_t stream_id) {
        return stream_id == 3 && ++asked == 2;
    };
    std::optional<qb::http::drain_outcome> outcome;
    ASSERT_TRUE(server->drain(5s, [&](qb::http::drain_outcome how) { outcome = how; }));
    EXPECT_TRUE(pump([&] { return outcome.has_value(); }, 10s));
    EXPECT_EQ(outcome, qb::http::drain_outcome::drained);
    EXPECT_EQ(asked, 3) << "the notice, the GOAWAY refused, the GOAWAY asked again";
}

// A request the program cancels while the transport refuses it memory: the caller is told it ended, so nothing of it leaves
// after that, and its reset is asked until it does. The rest of it went out: a server did what the caller had cancelled.
TEST_F(Http3OutputBoundsLoopback, NothingOfACancelledRequestLeavesThoughItsResetIsRefused) {
    int updates = 0;
    server->router().post("/update", [&](std::shared_ptr<Context> ctx) {
        ++updates;
        ctx->text("done");
    });
    server->router().get("/", [](std::shared_ptr<Context> ctx) { ctx->text("here"); });
    listen({});
    auto  watched = std::make_unique<qb::http::test::HeldQuicBackend>();
    auto *probe   = watched.get();
    client->set_backend(std::move(watched));
    ask(1, "/");
    EXPECT_EQ(body_of(1), "here");
    int sends = 0, resets = 0; // of the request to cancel, the client's second
    probe->refuse_send = [&](std::uint64_t, std::uint64_t stream_id) {
        return stream_id == 4 && ++sends == 1;
    };
    probe->refuse_reset = [&](std::uint64_t, std::uint64_t stream_id) {
        return stream_id == 4 && ++resets == 1;
    };
    qb::http::Request update{qb::http::method::POST, qb::io::uri(origin() + "/update")};
    update.body()     = std::string("an update");
    int        status = 0;
    const auto id     = client->push_request_with_id(update, [&](qb::http::Response r) { status = static_cast<int>(r.status()); });
    ASSERT_NE(id, 0u);
    ASSERT_EQ(sends, 1) << "the case proves nothing";
    ASSERT_TRUE(client->cancel_request(id, "no longer wanted"));
    EXPECT_EQ(status, 499);
    EXPECT_TRUE(pump([&] { return resets >= 2; }, 5s)) << "the reset is not asked again";
    ask(2, "/");
    EXPECT_EQ(body_of(2), "here");
    EXPECT_EQ(sends, 1) << "bytes of a cancelled request were sent";
    EXPECT_EQ(updates, 0) << "the server did what the caller had cancelled";
}

// A backend replaced, and started again, while the loop owes a turn to a connection of the former one: that turn writes
// nothing, for the connection's id is another peer's by then.
TEST_F(Http3OutputBoundsLoopback, TheTurnOfAReplacedBackendsConnectionWritesNothing) {
    static constexpr int                  answers = 300;
    std::vector<std::shared_ptr<Context>> waiting;
    server->router().get("/", [&](std::shared_ptr<Context> ctx) { waiting.push_back(std::move(ctx)); });
    auto  watched = std::make_unique<qb::http::test::HeldQuicBackend>();
    auto *probe   = watched.get();
    server->set_backend(std::move(watched));
    auto  asking = std::make_unique<qb::http::test::HeldQuicBackend>();
    auto *peer   = asking.get();
    client->set_backend(std::move(asking));
    qb::io::quic::settings settings;
    settings.max_streams_bidi = answers;
    client->set_max_concurrent_streams(answers);
    listen(settings);
    for (int tag = 0; tag < answers; ++tag)
        ask(tag, "/");
    ASSERT_TRUE(pump([&] { return waiting.size() == answers; }));
    peer->hold = true; // it answers nothing to what follows

    int  sends  = 0;
    bool others = true;
    // asked under the first answer's send: the others are written by the drain under way, which has its share and stops
    probe->refuse_send = [&](std::uint64_t, std::uint64_t) {
        ++sends;
        if (std::exchange(others, false)) {
            for (int tag = 1; tag < answers; ++tag)
                waiting[tag]->text("an answer");
        }
        return false;
    };
    waiting[0]->text("the first");
    ASSERT_EQ(sends, 256) << "the case proves nothing";

    auto  fresh       = std::make_unique<qb::http::test::HeldQuicBackend>();
    auto *next        = fresh.get();
    int   strays      = 0;
    next->refuse_send = [&](std::uint64_t, std::uint64_t) {
        ++strays;
        return false;
    };
    server->set_backend(std::move(fresh));
    server->close();
    listen(settings);
    for (int pass = 0; pass < 3; ++pass)
        qb::io::async::run(EVRUN_NOWAIT);
    EXPECT_EQ(strays, 0) << "written to a connection the new backend never had";
    waiting.clear();
}

// The client's side of it. What the transport refuses of an upload is asked again, however often it refuses: it was asked
// once, and with nothing of the upload on its way no acknowledgement would come to write the rest.
TEST_F(Http3OutputBoundsLoopback, AnUploadWhoseSendsAreRefusedIsAskedAgainUntilTheyLeave) {
    const auto body = pattern(300 * 1024);
    server->router().post("/upload", [&](std::shared_ptr<Context> ctx) {
        ctx->text(ctx->request().body().as<std::string>() == body ? "whole" : "not what was sent");
    });
    listen({});
    client->set_settings(bounds(16, 64 * 1024));
    auto  watched = std::make_unique<qb::http::test::HeldQuicBackend>();
    auto *probe   = watched.get();
    client->set_backend(std::move(watched));
    int sends = 0, refusals = 0;
    probe->refuse_send = [&](std::uint64_t, std::uint64_t stream_id) {
        const bool now = stream_id == 0 && ++sends > 6 && refusals < 5; // the first ones go; what they hold is acknowledged
        refusals += now ? 1 : 0;
        return now;
    };
    ask(1, "/upload", body);
    ASSERT_TRUE(pump([&] { return responses.count(1) == 1; }, 5s)) << refusals << " refusals, and nothing asks again";
    EXPECT_EQ(body_of(1), "whole");
    EXPECT_EQ(refusals, 5) << "the case proves nothing";
}

// Refused as the program pushes: the push took the request, and hears nothing of it. It threw, and closed the connection.
TEST_F(Http3OutputBoundsLoopback, ARequestWhoseFirstSendIsRefusedLeavesByItself) {
    server->router().get("/", [](std::shared_ptr<Context> ctx) { ctx->text("served"); });
    listen({});
    auto  watched = std::make_unique<qb::http::test::HeldQuicBackend>();
    auto *probe   = watched.get();
    client->set_backend(std::move(watched));
    ask(1, "/");
    EXPECT_EQ(body_of(1), "served");
    int refusals       = 0;
    probe->refuse_send = [&](std::uint64_t, std::uint64_t) {
        return ++refusals <= 3;
    };
    ASSERT_NO_THROW(ask(2, "/"));
    EXPECT_EQ(refusals, 1);
    ask(3, "/");
    EXPECT_EQ(body_of(2), "served");
    EXPECT_EQ(body_of(3), "served");
    EXPECT_GE(refusals, 3);
}

// Refused as the connection opens, its own streams: nothing was asked on it yet, so it is failed at once and told with its
// cause, not kept (bind_own_streams()). The turn the refusal asked for finds no connection; the next connect() serves.
TEST_F(Http3OutputBoundsLoopback, AConnectionWhoseOwnStreamsAreRefusedFailsItsConnectAndTheNextServes) {
    server->router().get("/", [](std::shared_ptr<Context> ctx) { ctx->text("served"); });
    listen({});
    auto  watched = std::make_unique<qb::http::test::HeldQuicBackend>();
    auto *probe   = watched.get();
    client->set_backend(std::move(watched));
    int refusals       = 0;
    probe->refuse_send = [&](std::uint64_t, std::uint64_t) {
        return ++refusals == 1;
    };
    std::vector<std::pair<bool, std::string>> connected;
    const auto                                told = [&](bool ok, std::string const &why) {
        connected.emplace_back(ok, why);
    };
    ASSERT_TRUE(client->connect(told));
    ASSERT_TRUE(pump([&] { return connected.size() == 1; }));
    EXPECT_FALSE(connected[0].first);
    EXPECT_NE(connected[0].second.find("the first write of the three streams"), std::string::npos) << connected[0].second;
    const auto until = std::chrono::steady_clock::now() + 50ms; // the refusal's own turn comes 1 ms after it
    (void) pump([&] { return std::chrono::steady_clock::now() >= until; }, 1s);
    EXPECT_EQ(refusals, 1) << "asked again for a connection that is gone";
    ASSERT_TRUE(client->connect(told));
    ask(1, "/");
    EXPECT_EQ(body_of(1), "served");
    ASSERT_EQ(connected.size(), 2u);
    EXPECT_TRUE(connected[1].first);
}

// A client let go of while its transport refuses: the asking ends with it.
TEST_F(Http3OutputBoundsLoopback, AClientThatGoesWhileItsTransportRefusesIsAskedNothingMore) {
    server->router().get("/", [](std::shared_ptr<Context> ctx) { ctx->text("served"); });
    listen({});
    for (const bool disconnected : {false, true}) {
        SCOPED_TRACE(disconnected);
        auto other = qb::http3::make_client(origin());
        other->set_verify_peer(false);
        other->set_auto_reconnect(false);
        auto  watched  = std::make_unique<qb::http::test::HeldQuicBackend>();
        auto *probe    = watched.get();
        int   refusals = 0;
        other->set_backend(std::move(watched));
        bool connected = false; // a refusal of the connection's own streams fails its connect() at once: those are taken first
        ASSERT_TRUE(other->connect([&connected](bool ok, std::string const &) { connected = ok; }));
        ASSERT_TRUE(pump([&] { return connected; }, 5s));
        probe->refuse_send = [&](std::uint64_t, std::uint64_t) {
            ++refusals;
            return true;
        };
        int answers = 0;
        ASSERT_TRUE(other->push_request(qb::http::Request{qb::http::method::GET, qb::io::uri(origin() + "/")}, [&](qb::http::Response r) {
            ++answers;
            EXPECT_EQ(r.status(), qb::http::status::SERVICE_UNAVAILABLE);
        }));
        ASSERT_TRUE(pump([&] { return refusals >= 3; }, 5s));
        const auto after_a_while = std::chrono::steady_clock::now() + 700ms;
        (void) pump([&] { return std::chrono::steady_clock::now() >= after_a_while; }, 1s);
        EXPECT_LE(refusals, 25) << "asked at the first wait's pace: each is twice the one before"; // 14, to 100 ms
        if (disconnected) {
            other->disconnect();
            ASSERT_TRUE(pump([&] { return answers == 1; }, 5s));
        }
        const auto                       asked = refusals;
        std::weak_ptr<qb::http3::Client> gone  = other;
        other.reset();
        EXPECT_TRUE(pump([&] { return gone.expired(); }, 5s));
        const auto until = std::chrono::steady_clock::now() + 250ms; // longer than two waits of the timer
        (void) pump([&] { return std::chrono::steady_clock::now() >= until; }, 1s);
        EXPECT_EQ(refusals, asked);
        EXPECT_EQ(answers, 1);
    }
}

// ---------------------------------------------------------------------------- an answer handed over ran its hook, once
// The end of a stream, or of its connection, told under the sends of the drain that wrote the answer: its own last send,
// or another stream's, before the drain told anyone what had left. The session went with the end, and the program's
// POST_RESPONSE_SEND hook never ran of an answer the peer had whole.
TEST_F(Http3OutputBoundsLoopback, AnAnswerWhoseStreamEndsUnderTheSendsRunsItsHookOnce) {
    enum class end { close, stop, connection };
    enum class kind { whole, streamed, streamed_head };
    enum class send { its_own, anothers, its_own_and_the_next_is_refused };
    std::map<std::string, std::shared_ptr<Context>> waiting;
    std::map<std::string, int>                      sent;
    const auto                                      hold = [&](std::shared_ptr<Context> ctx) {
        const auto who = std::string(ctx->path_param("who"));
        ctx->add_lifecycle_hook(
            [&sent, who](Context &, qb::http::HookPoint point) { sent[who] += point == qb::http::HookPoint::POST_RESPONSE_SEND ? 1 : 0; });
        waiting[who] = std::move(ctx);
    };
    server->router().get("/:who", hold);
    server->router().head("/:who", hold);
    auto  watched = std::make_unique<qb::http::test::HeldQuicBackend>();
    auto *probe   = watched.get();
    server->set_backend(std::move(watched));
    listen({});
    const auto answer_it = [&](std::string const &who, kind made) {
        auto ctx = std::exchange(waiting[who], nullptr);
        if (made == kind::whole) {
            ctx->text("the answer");
            return;
        }
        auto stream = ctx->begin_stream();
        if (made == kind::streamed) {
            EXPECT_EQ(stream->write("the answer"), Stream::write_result::taken);
            stream->end();
        }
    };
    int tag = 0;
    for (const auto told : {end::close, end::stop, end::connection}) {
        for (const auto made : {kind::whole, kind::streamed, kind::streamed_head}) {
            for (const auto under : {send::its_own, send::anothers, send::its_own_and_the_next_is_refused}) {
                SCOPED_TRACE("end " + std::to_string(static_cast<int>(told)) + ", answer " + std::to_string(static_cast<int>(made)) + ", under "
                             + std::to_string(static_cast<int>(under)));
                auto other = qb::http3::make_client(origin());
                other->set_verify_peer(false);
                other->set_auto_reconnect(false);
                const std::string name  = "a" + std::to_string(++tag);
                const auto        fetch = [&](std::string const &who, qb::http::method method) {
                    ASSERT_TRUE(other->push_request(qb::http::Request{method, qb::io::uri(origin() + "/" + who)}, [](qb::http::Response) {}));
                    ASSERT_TRUE(pump([&] { return waiting.count(who) == 1; }));
                };
                fetch(name, made == kind::streamed_head ? qb::http::method::HEAD : qb::http::method::GET); // stream 0
                fetch(name + "-other", qb::http::method::GET);                                             // stream 4
                const std::uint64_t connection_id = waiting[name]->session()->connection_id();
                int                 sends         = 0;
                const auto          its_last      = [&](std::uint64_t stream_id) {        // of a streamed answer, the third one:
                    return stream_id == 0 && ++sends == (made == kind::streamed ? 3 : 1); // the head, the piece, the end
                };
                probe->after_first_send_on = [&](std::uint64_t, std::uint64_t stream_id) {
                    if (under == send::anothers ? stream_id != 4 : !its_last(stream_id))
                        return false;
                    qb::io::quic::backend_event event;
                    event.connection_id = connection_id;
                    event.stream_id     = 0;
                    event.error_code    = 0x10c;
                    event.type          = told == end::stop         ? qb::io::quic::backend_event::kind::peer_stop_sending
                                          : told == end::connection ? qb::io::quic::backend_event::kind::connection_closed
                                                                    : qb::io::quic::backend_event::kind::stream_closed;
                    probe->told.push_back(std::move(event));
                    return true;
                };
                if (under != send::its_own) {
                    // Both in one drain: the second answer is made under the last send of the first.
                    probe->after_first_send_on = [&, tell = probe->after_first_send_on, last = 0](std::uint64_t id,
                                                                                                  std::uint64_t stream_id) mutable {
                        if (stream_id == 0 && ++last == (made == kind::streamed ? 3 : 1))
                            answer_it(name + "-other", kind::whole);
                        return tell(id, stream_id);
                    };
                }
                bool refused = false;
                if (under == send::its_own_and_the_next_is_refused)
                    probe->refuse_send = [&](std::uint64_t, std::uint64_t stream_id) {
                        return stream_id == 4 && !std::exchange(refused, true);
                    };
                answer_it(name, made);
                (void) pump([&] { return sent[name] != 0; }, 500ms);
                EXPECT_FALSE(probe->after_first_send_on) << "nothing was told: the case proves nothing";
                EXPECT_EQ(refused, under == send::its_own_and_the_next_is_refused && told != end::connection);
                probe->after_first_send_on = nullptr;
                probe->refuse_send         = nullptr;
                for (int pass = 0; pass < 20; ++pass)
                    qb::io::async::run(EVRUN_NOWAIT);
                EXPECT_EQ(sent[name], 1) << "POST_RESPONSE_SEND";
                other->disconnect();
                waiting.clear();
            }
        }
    }
}

} // namespace http3_output_bounds_test

#else // !QBM_HTTP_HAS_HTTP3

TEST(Http3OutputBounds, SkippedWithoutHttp3) {
    GTEST_SKIP() << "HTTP/3 is not built: QBM_HTTP_HAS_HTTP3 is off";
}

#endif
