/**
 * @file qbm/http/tests/unit/http2/http2-server-protocol.cpp
 * @brief Unit tests driving ServerHttp2Protocol over a fake (socket-less) IO.
 *
 * These tests exercise the HTTP/2 server framer (qbm/http/2/protocol/base.h)
 * and the server protocol state machine (qbm/http/2/protocol/server.h) by
 * feeding raw wire bytes (preface + frames) into the parser and/or invoking
 * the typed on(Http2FrameData<T>) handlers directly. No real socket is used:
 * the shared @ref qb::http::test::Http2FakeIO harness owns two pipes
 * (input/output) and counts the application callbacks. Emitted frames are
 * inspected by parsing the 9-byte FrameHeader sequence the serializers write
 * into io.output (shared @ref parse_emitted_frames / @ref count_frames /
 * @ref find_frame_offset).
 *
 * Pure logic: deterministic, parallel-safe, no engine, no TLS, no wall clock.
 * The harness and wire helpers are factored into tests/shared/http2_fake_io.h
 * so the server/client/validator unit files share one canonical fake IO.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <deque>
#include <functional>
#include <map>
#include <new>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <vector>

#include "../../shared/http2_fake_io.h"

using namespace qb::http::test;

using qb::protocol::http2::ErrorCode;
using qb::protocol::http2::FrameHeader;
using qb::protocol::http2::FrameType;
using qb::protocol::http2::Http2SettingIdentifier;
using ServerProtocol = qb::protocol::http2::ServerHttp2Protocol<Http2FakeIO>;

namespace {

// ---------------------------------------------------------------------------
// File-local helpers built on top of the shared wire primitives. These express
// server-test-specific intent (settings keyed by the typed identifier enum,
// opening a request stream, summing emitted DATA bytes) without duplicating the
// generic push_frame / parse_emitted_frames / encode_hpack_headers machinery.
// ---------------------------------------------------------------------------

// Encode a SETTINGS payload from (typed-identifier, value) pairs.
[[nodiscard]] std::vector<uint8_t>
encode_settings_payload(const std::vector<std::pair<Http2SettingIdentifier, uint32_t>> &settings) {
    std::vector<std::pair<uint16_t, uint32_t>> raw;
    raw.reserve(settings.size());
    for (const auto &[id, val] : settings) {
        raw.emplace_back(static_cast<uint16_t>(id), val);
    }
    return make_settings_payload(raw);
}

// Drive preface + a client SETTINGS frame that advertises a custom
// SETTINGS_INITIAL_WINDOW_SIZE, so a subsequently opened stream begins
// flow-control-limited at that value.
void
handshake_with_initial_window(ServerProtocol &protocol, Http2FakeIO &io, uint32_t initial_window) {
    push_preface(io);
    const auto payload = encode_settings_payload({{Http2SettingIdentifier::SETTINGS_INITIAL_WINDOW_SIZE, initial_window}});
    push_frame(io, FrameType::SETTINGS, 0, 0, payload);
    drive(protocol, io);
}

// Open a client GET stream that ends the stream (END_STREAM + END_HEADERS) and
// dispatches the request, leaving it HALF_CLOSED_REMOTE (a valid state for
// send_response).
void
open_get_stream_end_stream(ServerProtocol &protocol, Http2FakeIO &io, uint32_t stream_id, const std::string &path) {
    const auto encoded = encode_hpack_headers(default_request_headers(path));
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, stream_id, encoded);
    drive(protocol, io);
}

// Open a client POST stream that stays OPEN (END_HEADERS, no END_STREAM); the
// request is not dispatched (awaits body) but the stream is in OPEN state.
void
open_post_stream_open(ServerProtocol &protocol, Http2FakeIO &io, uint32_t stream_id, const std::string &path) {
    const auto encoded = encode_hpack_headers({{":method", "POST"}, {":scheme", "https"}, {":authority", "example.test"}, {":path", path}});
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS, stream_id, encoded);
    drive(protocol, io);
}

// Sum DATA payload bytes emitted on a given stream id.
[[nodiscard]] uint32_t
sum_data_bytes(const qb::allocator::pipe<char> &output, uint32_t stream_id) {
    uint32_t total = 0;
    for (const auto &f : parse_emitted_frames(output)) {
        if (f.type == FrameType::DATA && f.stream_id == stream_id) {
            total += f.payload_length;
        }
    }
    return total;
}

// True if any DATA frame on the stream carried END_STREAM.
[[nodiscard]] bool
data_end_stream_seen(const qb::allocator::pipe<char> &output, uint32_t stream_id) {
    for (const auto &f : parse_emitted_frames(output)) {
        if (f.type == FrameType::DATA && f.stream_id == stream_id && (f.flags & qb::protocol::http2::FLAG_END_STREAM)) {
            return true;
        }
    }
    return false;
}

[[nodiscard]] std::string
data_payload_bytes(const qb::allocator::pipe<char> &output, uint32_t stream_id) {
    std::string bytes;
    for (const auto &frame : parse_emitted_frames(output)) {
        if (frame.type != FrameType::DATA || frame.stream_id != stream_id) {
            continue;
        }
        const auto payload = emitted_payload(output, frame);
        bytes.append(reinterpret_cast<const char *>(payload.data()), payload.size());
    }
    return bytes;
}

[[nodiscard]] std::optional<ErrorCode>
last_rst_stream_error(const qb::allocator::pipe<char> &output, uint32_t stream_id) {
    std::optional<ErrorCode> result;
    for (const auto &frame : parse_emitted_frames(output)) {
        if (frame.type != FrameType::RST_STREAM || frame.stream_id != stream_id || frame.payload_length != 4) {
            continue;
        }
        const auto payload = emitted_payload(output, frame);
        result             = static_cast<ErrorCode>(qb::protocol::http2::extract_uint32_be(payload.data()));
    }
    return result;
}

// True if any frame of the given type was emitted.
[[nodiscard]] bool
frame_type_seen(const qb::allocator::pipe<char> &output, FrameType type) {
    for (const auto &f : parse_emitted_frames(output)) {
        if (f.type == type) {
            return true;
        }
    }
    return false;
}

// Parse the first emitted frame of the given type AT OR AFTER `from_offset` and
// return its decoded view, or std::nullopt if none. Used to pin the *exact*
// next emitted frame (type+stream+flags) rather than a relative count delta.
[[nodiscard]] std::optional<EmittedFrame>
first_frame_at_or_after(const qb::allocator::pipe<char> &output, FrameType type, std::size_t from_offset) {
    const std::size_t off = find_frame_offset(output, type, from_offset);
    if (off == SIZE_MAX) {
        return std::nullopt;
    }
    const auto fh = peek_frame_header(output, off);
    return EmittedFrame{fh.get_type(), fh.flags, fh.get_stream_id(), fh.get_payload_length(), off + qb::protocol::http2::FRAME_HEADER_SIZE};
}

// One emitted header block: the flags of its HEADERS frame and its decoded fields.
struct EmittedHeaderBlock {
    uint8_t                                       flags = 0;
    std::vector<qb::protocol::hpack::HeaderField> fields;

    [[nodiscard]] std::size_t
    count(std::string_view name) const {
        return static_cast<std::size_t>(std::count_if(fields.begin(), fields.end(), [&](const auto &f) { return f.name == name; }));
    }
    [[nodiscard]] std::string
    value(std::string_view name) const {
        for (const auto &f : fields) {
            if (f.name == name) {
                return f.value;
            }
        }
        return {};
    }
};

// The HEADERS blocks emitted on a stream, in order, decoded with one decoder (they share the
// server's HPACK state). CONTINUATION frames are not expected here: every block fits one frame.
[[nodiscard]] std::vector<EmittedHeaderBlock>
emitted_header_blocks(const qb::allocator::pipe<char> &output, uint32_t stream_id) {
    qb::protocol::hpack::Decoder    decoder;
    std::vector<EmittedHeaderBlock> blocks;
    for (const auto &f : parse_emitted_frames(output)) {
        if (f.stream_id != stream_id || f.type != FrameType::HEADERS) {
            continue;
        }
        EmittedHeaderBlock block;
        block.flags     = f.flags;
        bool incomplete = false;
        EXPECT_TRUE(decoder.decode(emitted_payload(output, f), block.fields, incomplete));
        blocks.push_back(std::move(block));
    }
    return blocks;
}

} // namespace

// ===========================================================================
// Preface + SETTINGS handshake
// ===========================================================================

TEST(HTTP2ServerProtocol, PrefaceTriggersServerSettingsAndAck) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);

    push_preface(io);
    push_frame(io, FrameType::SETTINGS, 0, 0, {}); // empty client SETTINGS (not ACK)
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());
    // PrefaceCompleteEvent makes the server emit its own SETTINGS; processing
    // the client SETTINGS makes it emit a SETTINGS ACK. Both are SETTINGS
    // frames on stream 0 -> at least two SETTINGS frames, one of them an ACK.
    const auto  frames         = parse_emitted_frames(io.output);
    std::size_t settings_total = 0;
    std::size_t settings_ack   = 0;
    for (const auto &f : frames) {
        if (f.type == FrameType::SETTINGS) {
            ++settings_total;
            if (f.flags & qb::protocol::http2::FLAG_ACK) {
                ++settings_ack;
            }
            EXPECT_EQ(f.stream_id, 0u);
        }
    }
    EXPECT_GE(settings_total, 2u);
    EXPECT_EQ(settings_ack, 1u);

    // Pin the FIRST emitted frame exactly: the server's own (non-ACK) SETTINGS
    // on stream 0, emitted in response to PrefaceCompleteEvent before the ACK.
    const auto first = first_frame_at_or_after(io.output, FrameType::SETTINGS, 0);
    ASSERT_TRUE(first.has_value());
    EXPECT_EQ(first->stream_id, 0u);
    EXPECT_EQ(first->flags & qb::protocol::http2::FLAG_ACK, 0); // server settings, not the ACK
}

TEST(HTTP2ServerProtocol, ClientSettingsWithValuesAreAcknowledged) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);

    push_preface(io);
    const auto payload = encode_settings_payload(
        {{Http2SettingIdentifier::SETTINGS_INITIAL_WINDOW_SIZE, 65535}, {Http2SettingIdentifier::SETTINGS_MAX_FRAME_SIZE, 16384}});
    push_frame(io, FrameType::SETTINGS, 0, 0, payload);
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());
    // Exactly one ACK is emitted for the client's non-ACK SETTINGS, and the ACK
    // is an empty SETTINGS frame on stream 0.
    std::size_t settings_ack = 0;
    for (const auto &f : parse_emitted_frames(io.output)) {
        if (f.type == FrameType::SETTINGS && (f.flags & qb::protocol::http2::FLAG_ACK)) {
            ++settings_ack;
            EXPECT_EQ(f.stream_id, 0u);
            EXPECT_EQ(f.payload_length, 0u); // an ACK carries no entries
        }
    }
    EXPECT_EQ(settings_ack, 1u);
}

TEST(HTTP2ServerProtocol, SettingsPayloadNotMultipleOfSixIsFrameSizeError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);

    push_preface(io);
    // 5-byte SETTINGS payload (not a multiple of 6) -> FRAME_SIZE_ERROR.
    push_frame(io, FrameType::SETTINGS, 0, 0, {0x00, 0x01, 0x00, 0x00, 0x00});
    drive(protocol, io);

    EXPECT_FALSE(protocol.ok());
    ASSERT_TRUE(protocol.get_last_error_code().has_value());
    EXPECT_EQ(*protocol.get_last_error_code(), ErrorCode::FRAME_SIZE_ERROR);
}

TEST(HTTP2ServerProtocol, SettingsAckWithPayloadIsFrameSizeError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);

    push_preface(io);
    // SETTINGS ACK frames must be empty; a non-empty ACK is FRAME_SIZE_ERROR.
    push_frame(io, FrameType::SETTINGS, qb::protocol::http2::FLAG_ACK, 0, {0x00, 0x01, 0x00, 0x00, 0x00, 0x01});
    drive(protocol, io);

    EXPECT_FALSE(protocol.ok());
    ASSERT_TRUE(protocol.get_last_error_code().has_value());
    EXPECT_EQ(*protocol.get_last_error_code(), ErrorCode::FRAME_SIZE_ERROR);
}

TEST(HTTP2ServerProtocol, SettingsOnNonZeroStreamIsProtocolError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);

    push_preface(io);
    // base.h rejects SETTINGS on a non-zero stream at the header-parse stage.
    push_frame(io, FrameType::SETTINGS, 0, 1, {});
    drive(protocol, io);

    EXPECT_FALSE(protocol.ok());
    ASSERT_TRUE(protocol.get_last_error_code().has_value());
    EXPECT_EQ(*protocol.get_last_error_code(), ErrorCode::PROTOCOL_ERROR);
}

// ===========================================================================
// Full request via wire bytes
// ===========================================================================

TEST(HTTP2ServerProtocol, FullRequestHeadersEndStreamDispatches) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    const auto encoded = encode_hpack_headers(default_request_headers("/hello"));
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1, encoded);
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(io.request_count, 1);
    EXPECT_EQ(io.last_request_stream_id, 1u);
    ASSERT_TRUE(io.last_request.has_value());
    EXPECT_EQ(io.last_request->method(), qb::http::method::GET);
    // URI was assembled from scheme://authority/path.
    EXPECT_EQ(std::string(io.last_request->uri().path()), "/hello");
}

TEST(HTTP2ServerProtocol, HeadersThenContinuationAccumulatesAndDispatches) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    const auto encoded = encode_hpack_headers(default_request_headers("/split"));
    ASSERT_GE(encoded.size(), 2u);
    // Split the encoded block across a HEADERS (no END_HEADERS) + CONTINUATION.
    const std::size_t    half = encoded.size() / 2;
    std::vector<uint8_t> part1(encoded.begin(), encoded.begin() + half);
    std::vector<uint8_t> part2(encoded.begin() + half, encoded.end());

    // HEADERS with END_STREAM but NOT END_HEADERS -> framer expects CONTINUATION.
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_STREAM, 1, part1);
    push_frame(io, FrameType::CONTINUATION, qb::protocol::http2::FLAG_END_HEADERS, 1, part2);
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(io.request_count, 1);
    ASSERT_TRUE(io.last_request.has_value());
    EXPECT_EQ(std::string(io.last_request->uri().path()), "/split");
}

// ---------------------------------------------------------------------------
// Stream-id rules: HEADERS must arrive on a non-zero, odd (client-initiated),
// strictly-increasing stream id (RFC 9113 §5.1.1).
// ---------------------------------------------------------------------------

TEST(HTTP2ServerProtocol, HeadersOnEvenStreamIdIsConnectionProtocolError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    const std::size_t goaway_before = count_frames(io.output, FrameType::GOAWAY);

    // Stream id 2 is even -> server-initiated parity; a client HEADERS there is
    // a connection-level PROTOCOL_ERROR: send_goaway_and_close.
    const auto encoded = encode_hpack_headers(default_request_headers("/even"));
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 2, encoded);
    drive(protocol, io);

    EXPECT_FALSE(protocol.ok());
    ASSERT_TRUE(protocol.get_last_error_code().has_value());
    EXPECT_EQ(*protocol.get_last_error_code(), ErrorCode::PROTOCOL_ERROR);
    EXPECT_GT(count_frames(io.output, FrameType::GOAWAY), goaway_before);
    EXPECT_EQ(io.goaway_count, 1);
    EXPECT_EQ(io.last_goaway_error, ErrorCode::PROTOCOL_ERROR);
    EXPECT_EQ(io.request_count, 0); // never dispatched
}

TEST(HTTP2ServerProtocol, HeadersOnDecreasingStreamIdIsStreamClosedRst) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // Open stream 3 first -> _last_client_initiated_stream_id becomes 3.
    open_get_stream_end_stream(protocol, io, 3, "/three");
    ASSERT_TRUE(protocol.ok());
    ASSERT_EQ(io.request_count, 1);

    const std::size_t rst_before = count_frames(io.output, FrameType::RST_STREAM);

    // A *new* HEADERS on the lower id 1 (<= last initiated 3, not in the map) is
    // an idle/old stream id: the server refuses it with RST_STREAM(STREAM_CLOSED)
    // but the connection survives (RFC §5.1.1 monotonicity is stream-scoped here).
    const auto encoded = encode_hpack_headers(default_request_headers("/one"));
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1, encoded);
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());     // connection stays up
    EXPECT_EQ(io.request_count, 1); // the stale stream is NOT dispatched
    ASSERT_GT(count_frames(io.output, FrameType::RST_STREAM), rst_before);
    // The RST_STREAM targets the offending old stream id 1.
    bool rst_on_1 = false;
    for (const auto &f : parse_emitted_frames(io.output)) {
        if (f.type == FrameType::RST_STREAM && f.stream_id == 1) {
            rst_on_1 = true;
        }
    }
    EXPECT_TRUE(rst_on_1);
}

// Regression: cleanup_idle_streams() must reclaim stale streams WITHOUT a double-erase.
// send_rst_stream() (close_context defaults to true) already closes and erases the stream
// context, so the old `it = _server_streams.erase(it)` ran erase() on an iterator the RST had
// already invalidated -- undefined behaviour that manifested as a hang. The loop now captures
// the successor before sending the RST and resumes from it.
TEST(HTTP2ServerProtocol, CleanupIdleStreamsReclaimsStaleStreamsNoDoubleErase) {
    using namespace std::chrono_literals;
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // Two incomplete client streams (POST headers, body never sent) -> resident + idle.
    open_post_stream_open(protocol, io, 1, "/upload-a");
    open_post_stream_open(protocol, io, 3, "/upload-b");
    ASSERT_TRUE(protocol.ok());
    ASSERT_FALSE(protocol.is_stream_closed(1));
    ASSERT_FALSE(protocol.is_stream_closed(3));

    const std::size_t rst_before = count_frames(io.output, FrameType::RST_STREAM);

    // Negative budget forces the timeout path deterministically (any idle_time exceeds it) without
    // a flaky wall-clock sleep: both streams are stale and must be reclaimed in a single sweep.
    const uint32_t cleaned = protocol.cleanup_idle_streams(/*max_idle=*/-1h, /*max_incomplete=*/-1h);
    EXPECT_EQ(cleaned, 2u);

    // One RST_STREAM(CANCEL) emitted per reclaimed stream; the connection survives.
    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(count_frames(io.output, FrameType::RST_STREAM) - rst_before, std::size_t{2});
    EXPECT_EQ(io.last_stream_error, ErrorCode::CANCEL);

    // The map is fully drained: a second sweep finds nothing and must not hang / re-erase.
    EXPECT_EQ(protocol.cleanup_idle_streams(-1h, -1h), 0u);
}

// ---------------------------------------------------------------------------
// CONTINUATION arriving without a preceding (incomplete) HEADERS is a
// connection-level PROTOCOL_ERROR (RFC 9113 §6.10).
// ---------------------------------------------------------------------------

TEST(HTTP2ServerProtocol, ContinuationWithoutHeadersIsConnectionProtocolError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    const std::size_t goaway_before = count_frames(io.output, FrameType::GOAWAY);

    // No HEADERS block is in progress (_continuation_required == false), so this
    // CONTINUATION dispatches to on(ContinuationFrame) with _current_header_
    // stream_id == 0 -> send_goaway_and_close(PROTOCOL_ERROR).
    const auto encoded = encode_hpack_headers(default_request_headers("/orphan"));
    push_frame(io, FrameType::CONTINUATION, qb::protocol::http2::FLAG_END_HEADERS, 1, encoded);
    drive(protocol, io);

    EXPECT_FALSE(protocol.ok());
    ASSERT_TRUE(protocol.get_last_error_code().has_value());
    EXPECT_EQ(*protocol.get_last_error_code(), ErrorCode::PROTOCOL_ERROR);
    EXPECT_GT(count_frames(io.output, FrameType::GOAWAY), goaway_before);
    EXPECT_EQ(io.goaway_count, 1);
    EXPECT_EQ(io.last_goaway_error, ErrorCode::PROTOCOL_ERROR);
}

// ---------------------------------------------------------------------------
// A header block the HPACK decoder cannot decode is a CONNECTION error of type
// COMPRESSION_ERROR (RFC 9113 §4.3): the decoder may already have changed its
// dynamic table for the fields ahead of the failure, so the compression context
// is no longer the peer's. Here a literal with incremental indexing ("x-a: 1")
// enters the table, then an indexed field with index 0 (illegal, RFC 7541 §6.1)
// fails the block. It used to be a stream error, the connection decoding on with
// a table out of step (Huly QB-533). A field that decodes but is semantically
// invalid stays a stream error (ForbiddenConnectionHeaderInRequestIsStreamError).
// ---------------------------------------------------------------------------

TEST(HTTP2ServerProtocol, UndecodableHpackBlockIsConnectionCompressionError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1,
               {0x40, 0x03, 'x', '-', 'a', 0x01, '1', 0x80});
    drive(protocol, io);

    EXPECT_FALSE(protocol.ok()) << "the connection must not decode on with a table out of step";
    ASSERT_TRUE(protocol.get_last_error_code().has_value());
    EXPECT_EQ(*protocol.get_last_error_code(), ErrorCode::COMPRESSION_ERROR);
    EXPECT_EQ(io.request_count, 0);
    EXPECT_EQ(io.goaway_count, 1);
    EXPECT_EQ(io.last_goaway_error, ErrorCode::COMPRESSION_ERROR);
}

// ===========================================================================
// DATA frame flow control
// ===========================================================================

TEST(HTTP2ServerProtocol, DataFrameDeliversBodyAndDispatchesOnEndStream) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // POST with content-length 3, headers do NOT end the stream.
    const auto encoded = encode_hpack_headers(
        {{":method", "POST"}, {":scheme", "https"}, {":authority", "example.test"}, {":path", "/upload"}, {"content-length", "3"}});
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS, 1, encoded);
    drive(protocol, io);
    ASSERT_TRUE(protocol.ok());
    EXPECT_EQ(io.request_count, 0); // not yet, body pending

    push_frame(io, FrameType::DATA, qb::protocol::http2::FLAG_END_STREAM, 1, {'a', 'b', 'c'});
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(io.request_count, 1);
    ASSERT_TRUE(io.last_request.has_value());
    EXPECT_EQ(io.last_request->body().raw().size(), 3u);
}

TEST(HTTP2ServerProtocol, ValidPaddedDataFrameIsAccepted) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    const auto encoded = encode_hpack_headers(
        {{":method", "POST"}, {":scheme", "https"}, {":authority", "example.test"}, {":path", "/padded"}, {"content-length", "3"}});
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS, 1, encoded);
    drive(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // Padded DATA: pad_length=2, 3 data bytes, 2 pad bytes. Total payload 6.
    std::vector<uint8_t> padded = {0x02, 'a', 'b', 'c', 0x00, 0x00};
    push_frame(io, FrameType::DATA, qb::protocol::http2::FLAG_END_STREAM | qb::protocol::http2::FLAG_PADDED, 1, padded);
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(io.request_count, 1);
    ASSERT_TRUE(io.last_request.has_value());
    EXPECT_EQ(io.last_request->body().raw().size(), 3u); // padding stripped
}

TEST(HTTP2ServerProtocol, PaddedDataFramePadExceedingLengthIsProtocolError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    const auto encoded = encode_hpack_headers(default_request_headers("/padbad"));
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS, 1, encoded);
    drive(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // pad_length (5) > remaining payload after the pad-length byte (1) ->
    // validate_padded_frame reports PROTOCOL_ERROR (and not_ok).
    std::vector<uint8_t> padded = {0x05, 'a'};
    push_frame(io, FrameType::DATA, qb::protocol::http2::FLAG_PADDED, 1, padded);
    drive(protocol, io);

    EXPECT_FALSE(protocol.ok());
    ASSERT_TRUE(protocol.get_last_error_code().has_value());
    EXPECT_EQ(*protocol.get_last_error_code(), ErrorCode::PROTOCOL_ERROR);
}

TEST(HTTP2ServerProtocol, DataFrameOnStreamZeroIsProtocolError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    push_frame(io, FrameType::DATA, 0, 0, {'x'});
    drive(protocol, io);

    EXPECT_FALSE(protocol.ok());
    ASSERT_TRUE(protocol.get_last_error_code().has_value());
    EXPECT_EQ(*protocol.get_last_error_code(), ErrorCode::PROTOCOL_ERROR);
    EXPECT_EQ(io.goaway_count, 1);
    EXPECT_EQ(io.last_goaway_error, ErrorCode::PROTOCOL_ERROR);
}

// A frame whose declared payload length exceeds our advertised MAX_FRAME_SIZE
// (default 16384) is rejected at header-parse time -> FRAME_SIZE_ERROR
// (RFC 9113 §4.2).
TEST(HTTP2ServerProtocol, DataFrameExceedingMaxFrameSizeIsFrameSizeError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    open_post_stream_open(protocol, io, 1, "/toobig");
    ASSERT_TRUE(protocol.ok());

    // 16385 > DEFAULT_SETTINGS_MAX_FRAME_SIZE (16384).
    std::vector<uint8_t> oversized(qb::protocol::http2::DEFAULT_SETTINGS_MAX_FRAME_SIZE + 1u, 0x5A);
    push_frame(io, FrameType::DATA, qb::protocol::http2::FLAG_END_STREAM, 1, oversized);
    drive(protocol, io);

    EXPECT_FALSE(protocol.ok());
    ASSERT_TRUE(protocol.get_last_error_code().has_value());
    EXPECT_EQ(*protocol.get_last_error_code(), ErrorCode::FRAME_SIZE_ERROR);
}

// An unknown / extension frame type must be ignored (RFC 9113 §4.1) and leave
// the connection healthy.
TEST(HTTP2ServerProtocol, UnknownFrameTypeIsIgnored) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    const std::size_t goaway_before = count_frames(io.output, FrameType::GOAWAY);

    // Type 0x1F is unassigned; the framer discards it without error.
    push_frame(io, static_cast<FrameType>(0x1F), 0, 0, {0xDE, 0xAD, 0xBE, 0xEF});
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(count_frames(io.output, FrameType::GOAWAY), goaway_before);

    // A normal request still works afterward, proving the parser stayed in sync
    // (the unknown frame's payload was fully consumed).
    open_get_stream_end_stream(protocol, io, 1, "/after-unknown");
    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(io.request_count, 1);
}

// ===========================================================================
// WINDOW_UPDATE
// ===========================================================================

TEST(HTTP2ServerProtocol, WindowUpdateZeroIncrementOnStreamZeroIsProtocolError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // The framer (handle_window_update_frame_payload) rejects a zero increment
    // as PROTOCOL_ERROR before dispatch, regardless of stream id.
    push_frame(io, FrameType::WINDOW_UPDATE, 0, 0, {0x00, 0x00, 0x00, 0x00});
    drive(protocol, io);

    EXPECT_FALSE(protocol.ok());
    ASSERT_TRUE(protocol.get_last_error_code().has_value());
    EXPECT_EQ(*protocol.get_last_error_code(), ErrorCode::PROTOCOL_ERROR);
}

TEST(HTTP2ServerProtocol, WindowUpdateConnectionLevelIncrementIsAccepted) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // Valid connection-level WINDOW_UPDATE (+1024) is accepted, no error.
    push_frame(io, FrameType::WINDOW_UPDATE, 0, 0, {0x00, 0x00, 0x04, 0x00});
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(io.goaway_count, 0);
}

// Note on "WINDOW_UPDATE > 0x7FFFFFFF -> FLOW_CONTROL_ERROR": the wire-level
// window_size_increment is a 31-bit field (extract_uint31_be masks the high
// bit), so a serialized increment can never exceed 0x7FFFFFFF. The
// FLOW_CONTROL_ERROR branch in handle_window_update_frame_payload is therefore
// unreachable from raw bytes; exercising it would require an out-of-band value.
// Instead we cover the reachable connection-overflow path: a WINDOW_UPDATE that
// pushes the connection send window past MAX_WINDOW_SIZE_LIMIT.
TEST(HTTP2ServerProtocol, ConnectionWindowOverflowIsFlowControlError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // Connection send window starts at 65535. on(WindowUpdateFrame) on stream 0
    // errors when _connection_send_window > (MAX_WINDOW_SIZE_LIMIT - increment),
    // i.e. when 65535 + increment > 2^31-1. A maximal increment of 0x7FFFFFFF
    // passes the framer's "> 0x7FFFFFFF" guard but overflows the connection
    // window: 65535 > (0x7FFFFFFF - 0x7FFFFFFF) == 0 -> FLOW_CONTROL_ERROR.
    push_frame(io, FrameType::WINDOW_UPDATE, 0, 0, {0x7F, 0xFF, 0xFF, 0xFF});
    drive(protocol, io);

    EXPECT_FALSE(protocol.ok());
    ASSERT_TRUE(protocol.get_last_error_code().has_value());
    EXPECT_EQ(*protocol.get_last_error_code(), ErrorCode::FLOW_CONTROL_ERROR);
}

// ===========================================================================
// PING / RST_STREAM / GOAWAY / PRIORITY
// ===========================================================================

TEST(HTTP2ServerProtocol, PingIsAnsweredWithPongAck) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    const std::size_t    before = io.output.size();
    std::vector<uint8_t> opaque = {1, 2, 3, 4, 5, 6, 7, 8};
    push_frame(io, FrameType::PING, 0, 0, opaque);
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());
    // The exact next PING frame emitted after the request is a PONG: PING + ACK
    // on stream 0 with an 8-octet payload.
    const auto pong = first_frame_at_or_after(io.output, FrameType::PING, before);
    ASSERT_TRUE(pong.has_value());
    EXPECT_NE(pong->flags & qb::protocol::http2::FLAG_ACK, 0);
    EXPECT_EQ(pong->stream_id, 0u);
    EXPECT_EQ(pong->payload_length, 8u);
}

TEST(HTTP2ServerProtocol, PingAckFromClientIsNotEchoed) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    const std::size_t    pings_before = count_frames(io.output, FrameType::PING);
    std::vector<uint8_t> opaque       = {8, 7, 6, 5, 4, 3, 2, 1};
    push_frame(io, FrameType::PING, qb::protocol::http2::FLAG_ACK, 0, opaque);
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());
    // A PING ACK is consumed silently; no new PING frame is emitted.
    EXPECT_EQ(count_frames(io.output, FrameType::PING), pings_before);
}

TEST(HTTP2ServerProtocol, PingWrongPayloadSizeIsFrameSizeError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    push_frame(io, FrameType::PING, 0, 0, {1, 2, 3, 4}); // 4 != 8
    drive(protocol, io);

    EXPECT_FALSE(protocol.ok());
    ASSERT_TRUE(protocol.get_last_error_code().has_value());
    EXPECT_EQ(*protocol.get_last_error_code(), ErrorCode::FRAME_SIZE_ERROR);
}

TEST(HTTP2ServerProtocol, PingZeroPayloadIsFrameSizeError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    push_frame(io, FrameType::PING, 0, 0, {}); // zero-payload PING -> FRAME_SIZE_ERROR
    drive(protocol, io);

    EXPECT_FALSE(protocol.ok());
    ASSERT_TRUE(protocol.get_last_error_code().has_value());
    EXPECT_EQ(*protocol.get_last_error_code(), ErrorCode::FRAME_SIZE_ERROR);
}

TEST(HTTP2ServerProtocol, PingOnNonZeroStreamIsProtocolError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // base.h rejects PING on a non-zero stream at header-parse time.
    push_frame(io, FrameType::PING, 0, 1, {1, 2, 3, 4, 5, 6, 7, 8});
    drive(protocol, io);

    EXPECT_FALSE(protocol.ok());
    ASSERT_TRUE(protocol.get_last_error_code().has_value());
    EXPECT_EQ(*protocol.get_last_error_code(), ErrorCode::PROTOCOL_ERROR);
}

TEST(HTTP2ServerProtocol, RstStreamOnOpenStreamClosesAndNotifies) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // Open a stream (POST, no END_STREAM) so it has a live context.
    open_post_stream_open(protocol, io, 1, "/rst");
    ASSERT_TRUE(protocol.ok());

    // Client resets the open (not yet dispatched) stream.
    push_frame(io, FrameType::RST_STREAM, 0, 1, {0x00, 0x00, 0x00, static_cast<uint8_t>(ErrorCode::CANCEL)});
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());
    // RST on an open, undispatched stream notifies the application.
    EXPECT_EQ(io.stream_error_count, 1);
    EXPECT_EQ(io.last_stream_error, ErrorCode::CANCEL);
}

TEST(HTTP2ServerProtocol, RstStreamWrongPayloadSizeIsFrameSizeError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    push_frame(io, FrameType::RST_STREAM, 0, 1, {0x00, 0x00, 0x08}); // 3 != 4
    drive(protocol, io);

    EXPECT_FALSE(protocol.ok());
    ASSERT_TRUE(protocol.get_last_error_code().has_value());
    EXPECT_EQ(*protocol.get_last_error_code(), ErrorCode::FRAME_SIZE_ERROR);
}

TEST(HTTP2ServerProtocol, RstStreamOnStreamZeroIsProtocolError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    push_frame(io, FrameType::RST_STREAM, 0, 0, {0x00, 0x00, 0x00, 0x08});
    drive(protocol, io);

    EXPECT_FALSE(protocol.ok());
    ASSERT_TRUE(protocol.get_last_error_code().has_value());
    EXPECT_EQ(*protocol.get_last_error_code(), ErrorCode::PROTOCOL_ERROR);
}

TEST(HTTP2ServerProtocol, GoAwayFromClientWithErrorClosesConnection) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // GOAWAY: last_stream_id=0, error_code=PROTOCOL_ERROR(0x1), no debug data.
    std::vector<uint8_t> payload = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01};
    push_frame(io, FrameType::GOAWAY, 0, 0, payload);
    drive(protocol, io);

    // A non-NO_ERROR GOAWAY makes the connection not ok and dispatches the event.
    EXPECT_FALSE(protocol.ok());
    ASSERT_TRUE(protocol.get_last_error_code().has_value());
    EXPECT_EQ(*protocol.get_last_error_code(), ErrorCode::PROTOCOL_ERROR);
    EXPECT_EQ(io.goaway_count, 1);
    EXPECT_EQ(io.last_goaway_error, ErrorCode::PROTOCOL_ERROR);
}

TEST(HTTP2ServerProtocol, GoAwayWrongPayloadSizeIsFrameSizeError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // GOAWAY needs at least 8 octets; 4 is too short -> FRAME_SIZE_ERROR.
    push_frame(io, FrameType::GOAWAY, 0, 0, {0x00, 0x00, 0x00, 0x00});
    drive(protocol, io);

    EXPECT_FALSE(protocol.ok());
    ASSERT_TRUE(protocol.get_last_error_code().has_value());
    EXPECT_EQ(*protocol.get_last_error_code(), ErrorCode::FRAME_SIZE_ERROR);
}

TEST(HTTP2ServerProtocol, PriorityFrameIsAccepted) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // PRIORITY payload: 4-byte stream dependency + 1-byte weight = 5 octets.
    std::vector<uint8_t> payload = {0x00, 0x00, 0x00, 0x00, 0x10};
    push_frame(io, FrameType::PRIORITY, 0, 1, payload);
    drive(protocol, io);

    // PRIORITY for an unknown stream is simply ignored; connection stays ok.
    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(io.goaway_count, 0);
}

TEST(HTTP2ServerProtocol, PriorityWrongPayloadSizeIsFrameSizeError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    push_frame(io, FrameType::PRIORITY, 0, 1, {0x00, 0x00, 0x00, 0x00}); // 4 != 5
    drive(protocol, io);

    EXPECT_FALSE(protocol.ok());
    ASSERT_TRUE(protocol.get_last_error_code().has_value());
    EXPECT_EQ(*protocol.get_last_error_code(), ErrorCode::FRAME_SIZE_ERROR);
}

TEST(HTTP2ServerProtocol, PriorityOnStreamZeroIsProtocolError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    push_frame(io, FrameType::PRIORITY, 0, 0, {0x00, 0x00, 0x00, 0x00, 0x10});
    drive(protocol, io);

    EXPECT_FALSE(protocol.ok());
    ASSERT_TRUE(protocol.get_last_error_code().has_value());
    EXPECT_EQ(*protocol.get_last_error_code(), ErrorCode::PROTOCOL_ERROR);
}

// ===========================================================================
// Server received PUSH_PROMISE (illegal from client)
// ===========================================================================

TEST(HTTP2ServerProtocol, ServerReceivingPushPromiseIsProtocolError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // PUSH_PROMISE payload: 4-byte promised stream id + (empty) header block.
    std::vector<uint8_t> payload = {0x00, 0x00, 0x00, 0x02};
    push_frame(io, FrameType::PUSH_PROMISE, qb::protocol::http2::FLAG_END_HEADERS, 1, payload);
    drive(protocol, io);

    EXPECT_FALSE(protocol.ok());
    ASSERT_TRUE(protocol.get_last_error_code().has_value());
    EXPECT_EQ(*protocol.get_last_error_code(), ErrorCode::PROTOCOL_ERROR);
}

// ===========================================================================
// send_response / send_response_body (direct on(...) + send_response calls)
// ===========================================================================

TEST(HTTP2ServerProtocol, SendResponseNoBodyEmitsHeadersWithEndStream) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);

    // Establish an open stream via a direct GET HEADERS dispatch. END_STREAM here
    // -> HALF_CLOSED_REMOTE, which send_response accepts.
    auto headers =
        make_headers_frame(1, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, default_request_headers("/resp"));
    protocol.on(std::move(headers));
    ASSERT_EQ(io.request_count, 1);

    const std::size_t before = io.output.size();

    qb::http::Response response;
    response.status() = qb::http::status::OK;
    EXPECT_TRUE(protocol.send_response(1, response));

    // The exact next HEADERS frame emitted is the response: stream 1, carrying
    // both END_HEADERS and END_STREAM (no body).
    const auto resp_headers = first_frame_at_or_after(io.output, FrameType::HEADERS, before);
    ASSERT_TRUE(resp_headers.has_value());
    EXPECT_EQ(resp_headers->stream_id, 1u);
    EXPECT_NE(resp_headers->flags & qb::protocol::http2::FLAG_END_STREAM, 0);
    EXPECT_NE(resp_headers->flags & qb::protocol::http2::FLAG_END_HEADERS, 0);
    EXPECT_FALSE(output_has_frame(io.output, FrameType::DATA));
    EXPECT_EQ(io.stream_error_count, 0);
}

TEST(HTTP2ServerProtocol, SendResponseWithBodyEmitsHeadersAndData) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);

    auto headers =
        make_headers_frame(1, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, default_request_headers("/body"));
    protocol.on(std::move(headers));
    ASSERT_EQ(io.request_count, 1);

    qb::http::Response response;
    response.status() = qb::http::status::OK;
    response.body()   = "hello-body";
    response.set_header("content-length", "10");

    EXPECT_TRUE(protocol.send_response(1, response));
    EXPECT_EQ(io.stream_error_count, 0);

    // Both a HEADERS frame and at least one DATA frame must be emitted on s1.
    EXPECT_TRUE(output_has_frame(io.output, FrameType::HEADERS));
    ASSERT_TRUE(output_has_frame(io.output, FrameType::DATA));

    // Sum the DATA payload bytes -> must equal the body length.
    EXPECT_EQ(sum_data_bytes(io.output, 1), 10u);
    EXPECT_TRUE(data_end_stream_seen(io.output, 1));
}

TEST(HTTP2ServerProtocol, SendResponseOnUnknownStreamReturnsFalse) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    qb::http::Response response;
    response.status() = qb::http::status::OK;
    // No stream 7 exists -> send_response returns false, no error event.
    EXPECT_FALSE(protocol.send_response(7, response));
    EXPECT_EQ(io.stream_error_count, 0);
}

TEST(HTTP2ServerProtocol, SendResponseForbiddenHeaderIsStreamError) {
    // The connection-specific fields of RFC 9113 section 8.2.2, `te` whatever its value, and `http2-settings`.
    for (auto const &[name, value] : std::vector<std::pair<std::string, std::string>>{
             {"connection", "close"},
             {"proxy-connection", "close"},
             {"keep-alive", "timeout=5"},
             {"transfer-encoding", "chunked"},
             {"upgrade", "h2c"},
             {"te", "trailers"},
             {"http2-settings", "AAMAAABk"}
         }) {
        Http2FakeIO    io;
        ServerProtocol protocol(io);

        auto headers = make_headers_frame(1, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM,
                                          default_request_headers("/forbidden"));
        protocol.on(std::move(headers));
        ASSERT_EQ(io.request_count, 1) << name;

        qb::http::Response response;
        response.status() = qb::http::status::OK;
        response.set_header(name, value);

        EXPECT_FALSE(protocol.send_response(1, response)) << name;
        EXPECT_EQ(io.stream_error_count, 1) << name;
        EXPECT_EQ(io.last_stream_error, ErrorCode::INTERNAL_ERROR) << name;
    }
}

// `host` is no connection-specific field (RFC 9113 section 8.2.2): a response carrying one is sent with it, as
// HTTP/1.1 and HTTP/3 send it. It was a stream error, the response lost
// (Huly QB-1189).
TEST(HTTP2ServerProtocol, SendResponseWithAHostFieldSendsIt) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);

    auto headers =
        make_headers_frame(1, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, default_request_headers("/host"));
    protocol.on(std::move(headers));
    ASSERT_EQ(io.request_count, 1);

    qb::http::Response response;
    response.status() = qb::http::status::OK;
    response.set_header("Host", "example.test");

    EXPECT_TRUE(protocol.send_response(1, response));
    EXPECT_EQ(io.stream_error_count, 0);
    const auto blocks = emitted_header_blocks(io.output, 1);
    ASSERT_EQ(blocks.size(), 1u);
    EXPECT_EQ(blocks.front().value("host"), "example.test");
}

// ===========================================================================
// send_push_promise success path
// ===========================================================================

TEST(HTTP2ServerProtocol, SendPushPromiseSucceedsWhenPeerAllowsPush) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    push_preface(io);
    // Client SETTINGS enabling push (SETTINGS_ENABLE_PUSH = 1).
    push_frame(io, FrameType::SETTINGS, 0, 0, encode_settings_payload({{Http2SettingIdentifier::SETTINGS_ENABLE_PUSH, 1}}));
    drive(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // Open a client request stream that stays OPEN (POST, no END_STREAM) so the
    // associated stream is in a valid state for PUSH_PROMISE.
    open_post_stream_open(protocol, io, 1, "/parent");
    ASSERT_TRUE(protocol.ok());

    qb::http::Request promised{qb::io::uri{"https://example.test/asset.css"}};
    promised.method() = qb::http::method::GET;

    const std::size_t before  = io.output.size();
    auto              failure = protocol.send_push_promise(1, 2, std::move(promised));
    EXPECT_FALSE(failure.has_value()); // std::nullopt == success

    // The exact next emitted frame of interest is a PUSH_PROMISE associated with
    // stream 1 (the promised stream id lives in the payload, not the header).
    const auto pp = first_frame_at_or_after(io.output, FrameType::PUSH_PROMISE, before);
    ASSERT_TRUE(pp.has_value());
    EXPECT_EQ(pp->stream_id, 1u);
}

// A promised request whose header block exceeds the peer's SETTINGS_MAX_FRAME_SIZE
// (16384) is split into PUSH_PROMISE + CONTINUATION frames, each within the limit,
// END_HEADERS on the last one only (RFC 9113 §6.6, §6.10; Huly QB-522 class). It
// used to be one oversized PUSH_PROMISE frame the peer refuses with FRAME_SIZE_ERROR.
TEST(HTTP2ServerProtocol, LargePushPromiseHeaderBlockIsSplitAtThePeerMaxFrameSize) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    push_preface(io);
    push_frame(io, FrameType::SETTINGS, 0, 0, encode_settings_payload({{Http2SettingIdentifier::SETTINGS_ENABLE_PUSH, 1}}));
    drive(protocol, io);
    open_post_stream_open(protocol, io, 1, "/parent");
    ASSERT_TRUE(protocol.ok());
    io.output.reset();

    const std::string big(20000, '{'); // 15-bit Huffman code: stays a raw 20000-octet literal
    qb::http::Request promised{qb::io::uri{"https://example.test/asset.css"}};
    promised.method() = qb::http::method::GET;
    promised.set_header("x-big", big);
    ASSERT_FALSE(protocol.send_push_promise(1, 2, std::move(promised)).has_value());

    const auto frames = parse_emitted_frames(io.output);
    ASSERT_GE(frames.size(), 2u);
    EXPECT_EQ(frames.front().type, FrameType::PUSH_PROMISE);
    EXPECT_FALSE(frames.front().flags & qb::protocol::http2::FLAG_END_HEADERS);
    std::vector<uint8_t> block;
    for (std::size_t i = 0; i < frames.size(); ++i) {
        EXPECT_LE(frames[i].payload_length, 16384u) << "frame " << i;
        EXPECT_EQ(frames[i].stream_id, 1u);
        if (i > 0) {
            EXPECT_EQ(frames[i].type, FrameType::CONTINUATION);
            EXPECT_EQ(static_cast<bool>(frames[i].flags & qb::protocol::http2::FLAG_END_HEADERS), i + 1 == frames.size());
        }
        const auto payload = emitted_payload(io.output, frames[i]);
        block.insert(block.end(), payload.begin() + (i == 0 ? 4 : 0), payload.end()); // skip the promised id
    }

    qb::protocol::hpack::Decoder                  decoder;
    std::vector<qb::protocol::hpack::HeaderField> fields;
    bool                                          incomplete = false;
    ASSERT_TRUE(decoder.decode(block, fields, incomplete));
    bool found = false;
    for (const auto &f : fields) {
        found = found || (f.name == "x-big" && f.value == big);
    }
    EXPECT_TRUE(found) << "the reassembled block carries the promised request's header";
}

TEST(HTTP2ServerProtocol, SendPushPromiseRejectedWhenPeerDisablesPush) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    // Default handshake (empty SETTINGS) does NOT enable push; server default
    // _peer_allows_push is true initially, so explicitly disable via SETTINGS.
    push_preface(io);
    push_frame(io, FrameType::SETTINGS, 0, 0, encode_settings_payload({{Http2SettingIdentifier::SETTINGS_ENABLE_PUSH, 0}}));
    drive(protocol, io);
    ASSERT_TRUE(protocol.ok());

    open_post_stream_open(protocol, io, 1, "/parent");
    ASSERT_TRUE(protocol.ok());

    qb::http::Request promised{qb::io::uri{"https://example.test/asset.css"}};
    promised.method() = qb::http::method::GET;

    auto failure = protocol.send_push_promise(1, 2, std::move(promised));
    ASSERT_TRUE(failure.has_value());
    EXPECT_EQ(*failure, qb::protocol::http2::PushPromiseFailureReason::PEER_PUSH_DISABLED);
}

// ===========================================================================
// Extended coverage: send-side flow control, lifecycle, error escalation.
//
// These tests target the send path in server.h:
//   - send_response_body buffering when the peer window is exhausted
//   - try_send_pending_data_for_stream flush on stream/connection WINDOW_UPDATE
//   - send_window_update (stream + connection auto-emit)
//   - conditionally_send_connection_window_update
//   - update_initial_peer_window_size via SETTINGS_INITIAL_WINDOW_SIZE
//   - try_close_stream_context / are_all_relevant_streams_closed lifecycle
//   - on_connection_error / on_stream_error / send_goaway_and_close
//   - send_rst_stream, chunked DATA, trailers
// ===========================================================================

// ---------------------------------------------------------------------------
// Flow control: small peer window -> body queues -> WINDOW_UPDATE flushes
// ---------------------------------------------------------------------------

TEST(HTTP2ServerProtocol, SmallInitialWindowQueuesBodyUntilStreamWindowUpdate) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    // Client advertises a tiny send window of 10 for streams the server sends on.
    handshake_with_initial_window(protocol, io, 10);
    ASSERT_TRUE(protocol.ok());

    // Open a GET stream (END_STREAM) -> dispatched, HALF_CLOSED_REMOTE.
    open_get_stream_end_stream(protocol, io, 1, "/queued");
    ASSERT_TRUE(protocol.ok());
    ASSERT_EQ(io.request_count, 1);

    // Response body (30 bytes) > stream peer window (10) -> only the first 10
    // bytes are written as DATA; the rest is buffered.
    qb::http::Response response;
    response.status() = qb::http::status::OK;
    response.body()   = std::string(30, 'x');
    ASSERT_TRUE(protocol.send_response(1, response));
    EXPECT_EQ(io.stream_error_count, 0);

    // Exactly the windowed prefix is on the wire so far, and NO END_STREAM.
    EXPECT_EQ(sum_data_bytes(io.output, 1), 10u);
    EXPECT_FALSE(data_end_stream_seen(io.output, 1));
    EXPECT_TRUE(protocol.ok());

    // Client opens the stream window (+1000) -> try_send_pending_data_for_stream
    // flushes the remaining 20 bytes and sets END_STREAM.
    make_window_update_frame(io, 1, 1000);
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(sum_data_bytes(io.output, 1), 30u); // full body now flushed
    EXPECT_TRUE(data_end_stream_seen(io.output, 1));
}

TEST(HTTP2ServerProtocol, ConnectionWindowExhaustionQueuesBodyUntilConnectionWindowUpdate) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io); // default windows (65535)
    ASSERT_TRUE(protocol.ok());

    open_get_stream_end_stream(protocol, io, 1, "/connwin");
    ASSERT_TRUE(protocol.ok());
    ASSERT_EQ(io.request_count, 1);

    // First response consumes the entire 65535 connection send window with a
    // body sized exactly to it. _connection_send_window -> 0 after this send.
    const std::size_t  conn_window = 65535;
    qb::http::Response first;
    first.status() = qb::http::status::OK;
    first.body()   = std::string(conn_window, 'a');
    ASSERT_TRUE(protocol.send_response(1, first));
    EXPECT_EQ(sum_data_bytes(io.output, 1), static_cast<uint32_t>(conn_window));
    EXPECT_TRUE(data_end_stream_seen(io.output, 1));

    // Open a second stream that stays OPEN so its body cannot be sent because the
    // *connection* send window is now 0 even though the stream window is full.
    open_post_stream_open(protocol, io, 3, "/connwin2");
    ASSERT_TRUE(protocol.ok());

    qb::http::Response second;
    second.status() = qb::http::status::OK;
    second.body()   = std::string(50, 'b');
    ASSERT_TRUE(protocol.send_response(3, second));
    // Connection window is 0 -> body queues, nothing on the wire for stream 3.
    EXPECT_EQ(sum_data_bytes(io.output, 3), 0u);
    EXPECT_FALSE(data_end_stream_seen(io.output, 3));

    // A connection-level WINDOW_UPDATE (stream 0) releases the window and the
    // on(WindowUpdateFrame) handler drains pending data for all streams.
    make_window_update_frame(io, 0, 10000);
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(sum_data_bytes(io.output, 3), 50u);
    EXPECT_TRUE(data_end_stream_seen(io.output, 3));
}

// Regression: a connection-level WINDOW_UPDATE must not erase streams from
// _server_streams while iterating it. Several client streams are left in
// HALF_CLOSED_REMOTE (GET + END_STREAM) with response bodies queued behind a
// zero connection send window. The single stream-0 WINDOW_UPDATE below flushes
// each body + END_STREAM, driving every stream straight to CLOSED, which calls
// try_close_stream_context -> _server_streams.erase mid-iteration. Before the
// snapshot-then-refind fix this invalidated the loop iterator (heap UAF /
// non-deterministic SIGSEGV).
TEST(HTTP2ServerProtocol, ConnectionWindowUpdateFlushClosesStreamsMidLoopNoUAF) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io); // default windows (65535)
    ASSERT_TRUE(protocol.ok());

    // Stream 1: GET + END_STREAM, body sized to drain the entire connection send
    // window (65535). It flushes fully and closes immediately, leaving the
    // connection send window at 0 for the streams that follow.
    open_get_stream_end_stream(protocol, io, 1, "/drain");
    ASSERT_TRUE(protocol.ok());
    qb::http::Response drain;
    drain.status() = qb::http::status::OK;
    drain.body()   = std::string(65535, 'a');
    ASSERT_TRUE(protocol.send_response(1, drain));
    EXPECT_EQ(sum_data_bytes(io.output, 1), 65535u);
    EXPECT_TRUE(data_end_stream_seen(io.output, 1));

    // Open several more HALF_CLOSED_REMOTE streams, each with a small queued body.
    const std::vector<uint32_t> ids = {3, 5, 7, 9, 11};
    for (uint32_t sid : ids) {
        open_get_stream_end_stream(protocol, io, sid, "/q");
        ASSERT_TRUE(protocol.ok());
        qb::http::Response resp;
        resp.status() = qb::http::status::OK;
        resp.body()   = std::string(10, 'b');
        ASSERT_TRUE(protocol.send_response(sid, resp));
        EXPECT_EQ(sum_data_bytes(io.output, sid), 0u); // queued, conn window 0
        EXPECT_FALSE(data_end_stream_seen(io.output, sid));
    }

    // One connection-level WINDOW_UPDATE flushes every queued body; each stream
    // reaches CLOSED and is erased during the stream-0 loop.
    make_window_update_frame(io, 0, 1000000);
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());
    for (uint32_t sid : ids) {
        EXPECT_EQ(sum_data_bytes(io.output, sid), 10u);
        EXPECT_TRUE(data_end_stream_seen(io.output, sid));
    }
}

// ---------------------------------------------------------------------------
// Auto WINDOW_UPDATE: heavy inbound DATA forces the server to advertise more
// window (stream-level via send_window_update and connection-level via
// conditionally_send_connection_window_update).
// ---------------------------------------------------------------------------

TEST(HTTP2ServerProtocol, LargeInboundDataTriggersServerWindowUpdates) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    open_post_stream_open(protocol, io, 1, "/upload");
    ASSERT_TRUE(protocol.ok());

    const std::size_t window_updates_before = count_frames(io.output, FrameType::WINDOW_UPDATE);

    // Send the body as several DATA frames. Each frame stays under the server's
    // advertised MAX_FRAME_SIZE (16384), so use 12000-byte chunks. Cumulative
    // inbound (48000) stays below the windows but crosses both WINDOW_UPDATE
    // thresholds, so the server emits stream-level + connection-level updates.
    const std::vector<uint8_t> chunk(12000, 0x7A);
    push_frame(io, FrameType::DATA, 0, 1, chunk);
    push_frame(io, FrameType::DATA, 0, 1, chunk);
    push_frame(io, FrameType::DATA, 0, 1, chunk);
    push_frame(io, FrameType::DATA, qb::protocol::http2::FLAG_END_STREAM, 1, chunk);
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(io.request_count, 1);

    // Pin both a stream-level (stream 1) and a connection-level (stream 0)
    // WINDOW_UPDATE, each advertising a POSITIVE increment (decoded from the
    // 4-octet big-endian payload that follows the 9-byte frame header).
    bool     stream_wu = false, conn_wu = false;
    uint32_t stream_inc = 0, conn_inc = 0;
    {
        const char       *data   = io.output.cbegin();
        const std::size_t total  = io.output.size();
        std::size_t       offset = 0;
        while (offset + h2::FRAME_HEADER_SIZE <= total) {
            const auto fh   = peek_frame_header(io.output, offset);
            const auto plen = fh.get_payload_length();
            if (fh.get_type() == FrameType::WINDOW_UPDATE && plen == 4u && offset + h2::FRAME_HEADER_SIZE + 4u <= total) {
                const uint8_t *p   = reinterpret_cast<const uint8_t *>(data + offset + h2::FRAME_HEADER_SIZE);
                const uint32_t inc = (static_cast<uint32_t>(p[0] & 0x7F) << 24) | (static_cast<uint32_t>(p[1]) << 16)
                                     | (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
                if (fh.get_stream_id() == 1) {
                    stream_wu  = true;
                    stream_inc = std::max(stream_inc, inc);
                } else if (fh.get_stream_id() == 0) {
                    conn_wu  = true;
                    conn_inc = std::max(conn_inc, inc);
                }
            }
            offset += h2::FRAME_HEADER_SIZE + plen;
        }
    }
    EXPECT_GT(count_frames(io.output, FrameType::WINDOW_UPDATE), window_updates_before);
    EXPECT_TRUE(stream_wu);
    EXPECT_TRUE(conn_wu);
    EXPECT_GT(stream_inc, 0u); // a real, positive advertised increment
    EXPECT_GT(conn_inc, 0u);
}

// ---------------------------------------------------------------------------
// SETTINGS_INITIAL_WINDOW_SIZE change retroactively unblocks a pending stream
// (update_initial_peer_window_size delta path + pending flush).
// ---------------------------------------------------------------------------

// Both request shapes: a POST still OPEN, and the common case -- a request that
// already ended (END_STREAM), leaving the stream HALF_CLOSED_REMOTE while its
// response waits for credit. RFC 9113 §6.9.2 adjusts EVERY stream window by the
// delta; HALF_CLOSED_REMOTE was skipped, so its response stayed stuck until a
// stream WINDOW_UPDATE the client had no reason to send (Huly QB-528).
TEST(HTTP2ServerProtocol, InitialWindowSizeIncreaseFlushesPendingStream) {
    for (const bool request_ended : {false, true}) {
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        // Start with a window of 0 so the server can send nothing on a new stream.
        handshake_with_initial_window(protocol, io, 0);
        ASSERT_TRUE(protocol.ok());

        if (request_ended) {
            open_get_stream_end_stream(protocol, io, 1, "/grow"); // HALF_CLOSED_REMOTE
        } else {
            open_post_stream_open(protocol, io, 1, "/grow"); // OPEN
        }
        ASSERT_TRUE(protocol.ok());

        qb::http::Response response;
        response.status() = qb::http::status::OK;
        response.body()   = std::string(20, 'z');
        ASSERT_TRUE(protocol.send_response(1, response));
        // peer window is 0 -> nothing sent, body fully queued.
        EXPECT_EQ(sum_data_bytes(io.output, 1), 0u);
        EXPECT_FALSE(data_end_stream_seen(io.output, 1));

        // Raise SETTINGS_INITIAL_WINDOW_SIZE to 1000: the +1000 delta reaches the
        // stream's peer window (was 0) and the queued body is flushed, with no
        // stream-level WINDOW_UPDATE.
        push_frame(io, FrameType::SETTINGS, 0, 0, encode_settings_payload({{Http2SettingIdentifier::SETTINGS_INITIAL_WINDOW_SIZE, 1000}}));
        drive(protocol, io);

        EXPECT_TRUE(protocol.ok()) << "request_ended=" << request_ended;
        EXPECT_EQ(sum_data_bytes(io.output, 1), 20u) << "request_ended=" << request_ended;
        EXPECT_TRUE(data_end_stream_seen(io.output, 1)) << "request_ended=" << request_ended;
    }
}

// A REDUCTION reaches the answering stream too, and may leave it in debt
// (RFC 9113 §6.9.2: a negative window is legal and tracked). Window 100, body
// 300: 100 octets leave. SETTINGS lowers the initial size to 50 -> window -50.
// A stream WINDOW_UPDATE of 60 brings it to +10: exactly 10 more octets, not 60.
TEST(HTTP2ServerProtocol, InitialWindowSizeReductionPutsAnAnsweringStreamInDebt) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    handshake_with_initial_window(protocol, io, 100);
    open_get_stream_end_stream(protocol, io, 1, "/debt");
    ASSERT_TRUE(protocol.ok());

    qb::http::Response response;
    response.status() = qb::http::status::OK;
    response.body()   = std::string(300, 'd');
    ASSERT_TRUE(protocol.send_response(1, response));
    ASSERT_EQ(sum_data_bytes(io.output, 1), 100u);

    push_frame(io, FrameType::SETTINGS, 0, 0, encode_settings_payload({{Http2SettingIdentifier::SETTINGS_INITIAL_WINDOW_SIZE, 50}}));
    drive(protocol, io);
    ASSERT_TRUE(protocol.ok()) << "a negative window is not an error";
    EXPECT_EQ(sum_data_bytes(io.output, 1), 100u);

    make_window_update_frame(io, 1, 60);
    drive(protocol, io);
    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(sum_data_bytes(io.output, 1), 110u) << "the debt of 50 is repaid first";
    EXPECT_FALSE(data_end_stream_seen(io.output, 1));
}

// ---------------------------------------------------------------------------
// Chunked DATA: a body larger than max_frame_size is split into >1 DATA frames.
// ---------------------------------------------------------------------------

TEST(HTTP2ServerProtocol, LargeBodyIsChunkedAcrossMultipleDataFrames) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    // Generous windows so flow control never blocks.
    handshake_with_initial_window(protocol, io, qb::protocol::http2::MAX_WINDOW_SIZE_LIMIT);
    ASSERT_TRUE(protocol.ok());
    // Lift the connection send window well above the body size.
    make_window_update_frame(io, 0, 1000000);
    drive(protocol, io);
    ASSERT_TRUE(protocol.ok());

    open_get_stream_end_stream(protocol, io, 1, "/big");
    ASSERT_TRUE(protocol.ok());
    ASSERT_EQ(io.request_count, 1);

    // Body of ~2.5 * default max_frame_size (16384) -> at least 3 DATA frames,
    // each capped at 16384 octets.
    const std::size_t  body_size = qb::protocol::http2::DEFAULT_SETTINGS_MAX_FRAME_SIZE * 2 + 5000;
    qb::http::Response response;
    response.status() = qb::http::status::OK;
    response.body()   = std::string(body_size, 'q');
    ASSERT_TRUE(protocol.send_response(1, response));

    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(io.stream_error_count, 0);
    EXPECT_GE(count_frames(io.output, FrameType::DATA), 3u);
    EXPECT_EQ(sum_data_bytes(io.output, 1), static_cast<uint32_t>(body_size));
    EXPECT_TRUE(data_end_stream_seen(io.output, 1));
    for (const auto &f : parse_emitted_frames(io.output)) {
        if (f.type == FrameType::DATA) {
            EXPECT_LE(f.payload_length, qb::protocol::http2::DEFAULT_SETTINGS_MAX_FRAME_SIZE);
        }
    }
}

// ---------------------------------------------------------------------------
// Trailers: a response carrying a "Trailer" header sends body DATA (no
// END_STREAM) followed by a trailers HEADERS frame that ends the stream. The
// fields it announces travel in that trailer block, and only there; one that
// trailers forbid (content-length) stays in the leading HEADERS. They used to
// be sent in the leading HEADERS, and the trailer block went out empty (Huly
// QB-1058).
// ---------------------------------------------------------------------------

TEST(HTTP2ServerProtocol, ResponseWithTrailersSendsHeadersDataThenTrailers) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    open_get_stream_end_stream(protocol, io, 1, "/trailers");
    ASSERT_TRUE(protocol.ok());
    ASSERT_EQ(io.request_count, 1);

    qb::http::Response response;
    response.status() = qb::http::status::OK;
    response.body()   = "payload";
    response.set_header("Trailer", "X-Checksum, content-length");
    response.set_header("x-checksum", "abc123");
    response.set_header("content-length", "7");

    ASSERT_TRUE(protocol.send_response(1, response));
    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(io.stream_error_count, 0);

    const auto frames = parse_emitted_frames(io.output);
    // Two HEADERS frames on stream 1: the initial response headers (no
    // END_STREAM, since a body follows) and the trailers (END_STREAM).
    std::size_t headers_s1          = 0;
    bool        trailers_end_stream = false;
    bool        data_seen           = false;
    bool        data_carried_es     = false;
    for (const auto &f : frames) {
        if (f.stream_id != 1) {
            continue;
        }
        if (f.type == FrameType::HEADERS) {
            ++headers_s1;
            if (f.flags & qb::protocol::http2::FLAG_END_STREAM) {
                trailers_end_stream = true;
            }
        } else if (f.type == FrameType::DATA) {
            data_seen = true;
            if (f.flags & qb::protocol::http2::FLAG_END_STREAM) {
                data_carried_es = true;
            }
        }
    }
    EXPECT_GE(headers_s1, 2u);        // response headers + trailers
    EXPECT_TRUE(data_seen);           // body delivered
    EXPECT_FALSE(data_carried_es);    // DATA must NOT end the stream (trailers do)
    EXPECT_TRUE(trailers_end_stream); // trailers HEADERS carries END_STREAM
    EXPECT_EQ(sum_data_bytes(io.output, 1), 7u);

    // Decode both blocks, in order, with one decoder (they share the server's HPACK state).
    qb::protocol::hpack::Decoder                               decoder;
    std::vector<std::vector<qb::protocol::hpack::HeaderField>> blocks;
    for (const auto &f : frames) {
        if (f.stream_id != 1 || f.type != FrameType::HEADERS) {
            continue;
        }
        std::vector<qb::protocol::hpack::HeaderField> fields;
        bool                                          incomplete = false;
        ASSERT_TRUE(decoder.decode(emitted_payload(io.output, f), fields, incomplete));
        blocks.push_back(std::move(fields));
    }
    ASSERT_EQ(blocks.size(), 2u);
    auto count = [](const std::vector<qb::protocol::hpack::HeaderField> &fields, std::string_view name) {
        return std::count_if(fields.begin(), fields.end(), [&](const auto &f) { return f.name == name; });
    };
    EXPECT_EQ(count(blocks[0], "trailer"), 1) << "the announcement leads";
    EXPECT_EQ(count(blocks[0], "content-length"), 1) << "a field trailers forbid stays in the leading HEADERS";
    EXPECT_EQ(count(blocks[0], "x-checksum"), 0) << "an announced trailer field is not sent in the leading HEADERS";
    ASSERT_EQ(blocks[1].size(), 1u) << "the trailer block carries the announced field";
    EXPECT_EQ(blocks[1][0].name, "x-checksum");
    EXPECT_EQ(blocks[1][0].value, "abc123");
}

// A response with an empty body still sends its trailer section: HEADERS, then the trailer HEADERS
// ending the stream (RFC 9113 §8.1 lets the DATA frames be none). The leading HEADERS ended the
// stream instead, and the announced field -- taken out of them for the trailer block -- was sent
// nowhere (Huly QB-1073).
TEST(HTTP2ServerProtocol, ResponseWithAnEmptyBodyStillSendsItsTrailerSection) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    open_get_stream_end_stream(protocol, io, 1, "/empty-trailers");
    ASSERT_EQ(io.request_count, 1);

    qb::http::Response response;
    response.status() = qb::http::status::OK;
    response.set_header("Trailer", "X-Checksum");
    response.set_header("x-checksum", "abc123");
    ASSERT_TRUE(protocol.send_response(1, response));
    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(io.stream_error_count, 0);
    EXPECT_EQ(sum_data_bytes(io.output, 1), 0u);

    const auto blocks = emitted_header_blocks(io.output, 1);
    ASSERT_EQ(blocks.size(), 2u) << "the leading HEADERS, then the trailer section";
    EXPECT_FALSE(blocks[0].flags & qb::protocol::http2::FLAG_END_STREAM) << "the trailer section ends the stream, not the leading HEADERS";
    EXPECT_EQ(blocks[0].count("x-checksum"), 0u);
    EXPECT_TRUE(blocks[1].flags & qb::protocol::http2::FLAG_END_STREAM);
    EXPECT_EQ(blocks[1].value("x-checksum"), "abc123");
}

// A response's trailers() leave in its trailer section, after the body, announced by a `trailer`
// field the leading HEADERS gain when the response announces nothing itself (RFC 9110 §6.6.2); one
// that announces keeps its own announcement. The fields its `trailer` header announces travel with
// them (Huly QB-1073).
TEST(HTTP2ServerProtocol, ResponseTrailersContainerLeavesAfterTheBody) {
    {
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        do_handshake(protocol, io);
        open_get_stream_end_stream(protocol, io, 1, "/trailers-container");

        qb::http::Response response;
        response.status() = qb::http::status::OK;
        response.body()   = "payload";
        response.trailers().set_header("grpc-status", "0");
        response.trailers().set_header("grpc-message", "ok");
        ASSERT_TRUE(protocol.send_response(1, response));
        EXPECT_EQ(io.stream_error_count, 0);
        EXPECT_EQ(data_payload_bytes(io.output, 1), "payload");
        EXPECT_FALSE(data_end_stream_seen(io.output, 1)) << "the trailer section ends the stream";

        const auto blocks = emitted_header_blocks(io.output, 1);
        ASSERT_EQ(blocks.size(), 2u);
        EXPECT_EQ(blocks[0].count("grpc-status"), 0u) << "a trailer field is not a header field";
        const auto announced = blocks[0].value("trailer");
        EXPECT_NE(announced.find("grpc-status"), std::string::npos) << announced;
        EXPECT_NE(announced.find("grpc-message"), std::string::npos) << announced;
        EXPECT_TRUE(blocks[1].flags & qb::protocol::http2::FLAG_END_STREAM);
        EXPECT_EQ(blocks[1].fields.size(), 2u);
        EXPECT_EQ(blocks[1].value("grpc-status"), "0");
        EXPECT_EQ(blocks[1].value("grpc-message"), "ok");
    }
    {
        // Its own announcement, an announced header field and trailers(): one trailer section.
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        do_handshake(protocol, io);
        open_get_stream_end_stream(protocol, io, 1, "/both");

        qb::http::Response response;
        response.status() = qb::http::status::OK;
        response.body()   = "payload";
        response.set_header("Trailer", "X-Checksum, X-Extra");
        response.set_header("x-checksum", "abc123");
        response.trailers().set_header("x-extra", "e");
        ASSERT_TRUE(protocol.send_response(1, response));

        const auto blocks = emitted_header_blocks(io.output, 1);
        ASSERT_EQ(blocks.size(), 2u);
        EXPECT_EQ(blocks[0].count("trailer"), 1u) << "no second announcement";
        EXPECT_EQ(blocks[0].value("trailer"), "X-Checksum, X-Extra");
        EXPECT_EQ(blocks[0].count("x-checksum"), 0u);
        ASSERT_EQ(blocks[1].fields.size(), 2u);
        EXPECT_EQ(blocks[1].fields[0].name, "x-checksum");
        EXPECT_EQ(blocks[1].fields[1].name, "x-extra");
    }
}

// A field of trailers() a trailer section must not carry refuses the response before anything is
// sent: no HEADERS on the stream, a stream error (Huly QB-1073).
TEST(HTTP2ServerProtocol, ResponseWithAForbiddenTrailerFieldIsRefusedBeforeAnythingIsSent) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    open_get_stream_end_stream(protocol, io, 1, "/forbidden-trailer");

    qb::http::Response response;
    response.status() = qb::http::status::OK;
    response.body()   = "payload";
    response.trailers().set_header("content-length", "7");
    EXPECT_FALSE(protocol.send_response(1, response));
    EXPECT_TRUE(emitted_header_blocks(io.output, 1).empty()) << "nothing of the response was sent";
    EXPECT_EQ(sum_data_bytes(io.output, 1), 0u);
    EXPECT_EQ(io.stream_error_count, 1);
}

// ---------------------------------------------------------------------------
// Explicit content-length response is accepted and sized correctly.
// ---------------------------------------------------------------------------

TEST(HTTP2ServerProtocol, ResponseWithMatchingContentLengthSendsBody) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    open_get_stream_end_stream(protocol, io, 1, "/clen");
    ASSERT_TRUE(protocol.ok());

    qb::http::Response response;
    response.status() = qb::http::status::OK;
    response.body()   = "exactly-thirteen"; // 16 bytes
    response.set_header("content-length", "16");

    ASSERT_TRUE(protocol.send_response(1, response));
    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(io.stream_error_count, 0);
    EXPECT_EQ(sum_data_bytes(io.output, 1), 16u);
    EXPECT_TRUE(data_end_stream_seen(io.output, 1));
}

TEST(HTTP2ServerProtocol, ResponseWithMismatchedContentLengthIsStreamError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    open_get_stream_end_stream(protocol, io, 1, "/clenbad");
    ASSERT_TRUE(protocol.ok());

    qb::http::Response response;
    response.status() = qb::http::status::OK;
    response.body()   = "short"; // 5 bytes
    response.set_header("content-length", "999");

    // body size (5) != declared content-length (999) -> on_stream_error, INTERNAL_ERROR: the response is at fault (QB-1265).
    EXPECT_FALSE(protocol.send_response(1, response));
    EXPECT_EQ(io.stream_error_count, 1);
    EXPECT_EQ(io.last_stream_error, ErrorCode::INTERNAL_ERROR);
}

// ---------------------------------------------------------------------------
// Lifecycle: a no-body response on a HALF_CLOSED_REMOTE stream closes it
// (try_close_stream_context erases the context).
// ---------------------------------------------------------------------------

TEST(HTTP2ServerProtocol, NoBodyResponseClosesStreamContext) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    open_get_stream_end_stream(protocol, io, 1, "/close");
    ASSERT_TRUE(protocol.ok());
    ASSERT_EQ(io.request_count, 1);
    EXPECT_FALSE(protocol.is_stream_closed(1)); // still open before response

    qb::http::Response response;
    response.status() = qb::http::status::NO_CONTENT; // 204, no body
    ASSERT_TRUE(protocol.send_response(1, response));

    // After send the stream reaches CLOSED and try_close_stream_context erases
    // the context, so is_stream_closed (unknown streams treated as closed) is true.
    EXPECT_TRUE(protocol.is_stream_closed(1));
    // A second send_response on the now-gone stream returns false (no crash).
    EXPECT_FALSE(protocol.send_response(1, response));
}

// A 204 or a 304 is whole at its head, whatever body or trailers the handler left (RFC 9110 §15), and a 204 declares no
// length (§8.6): one HEADERS that ends the stream, no DATA, no trailer section, as HTTP/3 sends it. The control is a 200,
// whose body and trailers follow.
TEST(HTTP2ServerProtocol, AStatusWithoutContentLeavesAsItsHeadAlone) {
    struct row {
        qb::http::Status status;
        std::string      body, declared;
        bool             trailers;
        std::string      length; ///< the content-length that leaves
        bool             whole;  ///< at its head
    };
    const std::vector<row> rows = {
        {qb::http::status::NO_CONTENT, "a body", "", false, "", true},
        {qb::http::status::NO_CONTENT, "a body", "6", false, "", true},
        {qb::http::status::NO_CONTENT, "", "0", false, "", true},
        {qb::http::status::NO_CONTENT, "", "", true, "", true},
        {qb::http::status::NO_CONTENT, "a body", "", true, "", true},
        {qb::http::status::NOT_MODIFIED, "a body", "", false, "", true},
        {qb::http::status::NOT_MODIFIED, "", "1234", false, "1234", true},
        {qb::http::status::NOT_MODIFIED, "a body", "1234", true, "1234", true},
        {qb::http::status::OK, "a body", "6", true, "6", false},
    };
    for (auto const &row : rows) {
        SCOPED_TRACE(std::to_string(row.status.code()) + ", body '" + row.body + "', declared '" + row.declared + "', trailers "
                     + std::to_string(row.trailers));
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        do_handshake(protocol, io);
        open_get_stream_end_stream(protocol, io, 1, "/");
        ASSERT_EQ(io.request_count, 1);
        qb::http::Response response;
        response.status() = row.status;
        response.set_header("etag", "\"v1\"");
        if (!row.body.empty())
            response.body() = row.body;
        if (!row.declared.empty())
            response.set_header("content-length", row.declared);
        if (row.trailers)
            response.trailers().set_header("x-sum", "1");
        EXPECT_FALSE(row.whole && protocol.begin_streamed_response(1, response, false)) << "there is nothing to stream";
        ASSERT_TRUE(protocol.send_response(1, response));
        const auto blocks = emitted_header_blocks(io.output, 1);
        ASSERT_EQ(blocks.size(), row.whole ? 1u : 2u);
        EXPECT_EQ((blocks[0].flags & qb::protocol::http2::FLAG_END_STREAM) != 0, row.whole);
        EXPECT_EQ(blocks[0].value(":status"), std::to_string(row.status.code()));
        EXPECT_EQ(blocks[0].value("etag"), "\"v1\"");
        EXPECT_EQ(blocks[0].value("content-length"), row.length);
        EXPECT_EQ(frame_type_seen(io.output, FrameType::DATA), !row.whole);
        EXPECT_FALSE(frame_type_seen(io.output, FrameType::RST_STREAM));
        EXPECT_TRUE(protocol.is_stream_closed(1));
        EXPECT_TRUE(protocol.ok());
    }
}

// An interim status answers no request, and its HEADERS would leave the client waiting for the response, or end the stream
// without one: refused, the stream reset, the connection whole, as on HTTP/3.
TEST(HTTP2ServerProtocol, AnInterimStatusIsNoResponse) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    open_get_stream_end_stream(protocol, io, 1, "/");
    qb::http::Response response;
    response.status() = qb::http::status::EARLY_HINTS;
    EXPECT_FALSE(protocol.send_response(1, response));
    EXPECT_TRUE(emitted_header_blocks(io.output, 1).empty());
    EXPECT_TRUE(frame_type_seen(io.output, FrameType::RST_STREAM));
    EXPECT_TRUE(protocol.ok());
}

TEST(HTTP2ServerProtocol, MultipleConcurrentStreamsRespondIndependently) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    open_get_stream_end_stream(protocol, io, 1, "/a");
    open_get_stream_end_stream(protocol, io, 3, "/b");
    open_get_stream_end_stream(protocol, io, 5, "/c");
    ASSERT_TRUE(protocol.ok());
    EXPECT_EQ(io.request_count, 3);

    // All three are live (HALF_CLOSED_REMOTE) until we respond.
    EXPECT_FALSE(protocol.is_stream_closed(1));
    EXPECT_FALSE(protocol.is_stream_closed(3));
    EXPECT_FALSE(protocol.is_stream_closed(5));

    qb::http::Response response;
    response.status() = qb::http::status::OK;
    response.body()   = "ok";
    response.set_header("content-length", "2");

    ASSERT_TRUE(protocol.send_response(3, response)); // respond out of order
    ASSERT_TRUE(protocol.send_response(1, response));
    ASSERT_TRUE(protocol.send_response(5, response));

    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(io.stream_error_count, 0);
    // Each stream got its own 2-byte body ending the stream, and is now closed.
    EXPECT_EQ(sum_data_bytes(io.output, 1), 2u);
    EXPECT_EQ(sum_data_bytes(io.output, 3), 2u);
    EXPECT_EQ(sum_data_bytes(io.output, 5), 2u);
    EXPECT_TRUE(protocol.is_stream_closed(1));
    EXPECT_TRUE(protocol.is_stream_closed(3));
    EXPECT_TRUE(protocol.is_stream_closed(5));
}

// ---------------------------------------------------------------------------
// Explicit send_rst_stream: the public API emits RST_STREAM, marks the stream
// closed, and notifies the application (stream not fully responded).
// ---------------------------------------------------------------------------

TEST(HTTP2ServerProtocol, ExplicitSendRstStreamEmitsFrameAndNotifies) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    open_post_stream_open(protocol, io, 1, "/abort");
    ASSERT_TRUE(protocol.ok());

    const std::size_t before = io.output.size();
    protocol.send_rst_stream(1, ErrorCode::INTERNAL_ERROR, "explicit abort");

    EXPECT_TRUE(protocol.ok()); // RST_STREAM is a stream-level action; connection stays ok
    // The exact next RST_STREAM targets stream 1.
    const auto rst = first_frame_at_or_after(io.output, FrameType::RST_STREAM, before);
    ASSERT_TRUE(rst.has_value());
    EXPECT_EQ(rst->stream_id, 1u);
    EXPECT_EQ(rst->payload_length, 4u); // RST_STREAM carries a 4-octet error code
    EXPECT_EQ(io.stream_error_count, 1);
    EXPECT_EQ(io.last_stream_error, ErrorCode::INTERNAL_ERROR);
    EXPECT_TRUE(protocol.is_stream_closed(1)); // context erased / closed
}

// ---------------------------------------------------------------------------
// Error escalation: connection-level protocol violation -> on_connection_error
// -> send_goaway_and_close (GOAWAY emitted, protocol not ok).
// ---------------------------------------------------------------------------

TEST(HTTP2ServerProtocol, ConnectionLevelErrorEmitsGoawayAndCloses) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    const std::size_t before = io.output.size();

    // A WINDOW_UPDATE with a zero increment on stream 0 is a connection-level
    // PROTOCOL_ERROR: on(WindowUpdateFrame) calls on_connection_error ->
    // send_goaway_and_close.
    push_frame(io, FrameType::WINDOW_UPDATE, 0, 0, make_window_update_payload(0));
    drive(protocol, io);

    EXPECT_FALSE(protocol.ok());
    ASSERT_TRUE(protocol.get_last_error_code().has_value());
    EXPECT_EQ(*protocol.get_last_error_code(), ErrorCode::PROTOCOL_ERROR);
    // The exact next emitted frame is a GOAWAY on stream 0.
    const auto goaway = first_frame_at_or_after(io.output, FrameType::GOAWAY, before);
    ASSERT_TRUE(goaway.has_value());
    EXPECT_EQ(goaway->stream_id, 0u);
    EXPECT_EQ(io.goaway_count, 1); // server's send_goaway_and_close dispatches the event
    EXPECT_EQ(io.last_goaway_error, ErrorCode::PROTOCOL_ERROR);
}

// ---------------------------------------------------------------------------
// Error escalation: stream-level violation -> send_rst_stream (RST_STREAM
// emitted), connection stays ok.
// ---------------------------------------------------------------------------

TEST(HTTP2ServerProtocol, StreamLevelErrorEmitsRstStreamKeepsConnection) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // Finish a GET request (END_STREAM) -> stream becomes HALF_CLOSED_REMOTE and
    // end_stream_received is set, but stays in the map (no response yet).
    open_get_stream_end_stream(protocol, io, 1, "/streamerr");
    ASSERT_TRUE(protocol.ok());
    ASSERT_EQ(io.request_count, 1);

    const std::size_t before = io.output.size();

    // A DATA frame after END_STREAM is a stream-level error: on(DataFrame) calls
    // send_rst_stream(STREAM_CLOSED) but does NOT tear down the connection.
    push_frame(io, FrameType::DATA, 0, 1, {'x', 'y'});
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok()); // connection survives a stream-level reset
    const auto rst = first_frame_at_or_after(io.output, FrameType::RST_STREAM, before);
    ASSERT_TRUE(rst.has_value());
    EXPECT_EQ(rst->stream_id, 1u);
}

// ---------------------------------------------------------------------------
// Graceful shutdown: client GOAWAY(NO_ERROR) with all relevant streams already
// closed completes the shutdown (are_all_relevant_streams_closed -> connection
// becomes not ok with NO_ERROR).
// ---------------------------------------------------------------------------

TEST(HTTP2ServerProtocol, GoawayNoErrorWithClosedStreamsCompletesGracefulShutdown) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // Open and fully complete a stream (GET + no-body 204 response) so it is
    // closed/erased before the GOAWAY arrives.
    open_get_stream_end_stream(protocol, io, 1, "/done");
    ASSERT_TRUE(protocol.ok());
    qb::http::Response response;
    response.status() = qb::http::status::NO_CONTENT;
    ASSERT_TRUE(protocol.send_response(1, response));
    ASSERT_TRUE(protocol.is_stream_closed(1));

    // Client sends GOAWAY(NO_ERROR), last_stream_id=1. With no active relevant
    // streams remaining, the server completes the graceful shutdown.
    std::vector<uint8_t> payload = {0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00}; // last_stream_id=1, error=NO_ERROR
    push_frame(io, FrameType::GOAWAY, 0, 0, payload);
    drive(protocol, io);

    EXPECT_EQ(io.goaway_count, 1);
    EXPECT_EQ(io.last_goaway_error, ErrorCode::NO_ERROR);
    EXPECT_FALSE(protocol.ok()); // shutdown complete -> not ok
    ASSERT_TRUE(protocol.get_last_error_code().has_value());
    EXPECT_EQ(*protocol.get_last_error_code(), ErrorCode::NO_ERROR);
}

TEST(HTTP2ServerProtocol, GoawayNoErrorDefersShutdownUntilActiveStreamCompletes) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // Open a stream and leave it active (GET END_STREAM -> HALF_CLOSED_REMOTE,
    // awaiting our response).
    open_get_stream_end_stream(protocol, io, 1, "/inflight");
    ASSERT_TRUE(protocol.ok());
    ASSERT_EQ(io.request_count, 1);
    ASSERT_FALSE(protocol.is_stream_closed(1));

    // Client GOAWAY(NO_ERROR, last_stream_id=1). Stream 1 is still active and is
    // <= last_stream_id, so are_all_relevant_streams_closed(1) returns false and
    // the connection must NOT close yet (still ok, event dispatched).
    std::vector<uint8_t> payload = {0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00};
    push_frame(io, FrameType::GOAWAY, 0, 0, payload);
    drive(protocol, io);

    EXPECT_EQ(io.goaway_count, 1);
    EXPECT_EQ(io.last_goaway_error, ErrorCode::NO_ERROR);
    EXPECT_TRUE(protocol.ok()); // shutdown deferred: an active stream remains

    // Complete the in-flight stream with a no-body 204. The graceful shutdown
    // completes *during* send_response once the last relevant stream closes, so
    // send_response returns this->ok() == false; the response was still emitted.
    qb::http::Response response;
    response.status() = qb::http::status::NO_CONTENT;
    EXPECT_FALSE(protocol.send_response(1, response));

    EXPECT_TRUE(protocol.is_stream_closed(1)); // stream finalized
    EXPECT_FALSE(protocol.ok());               // graceful shutdown completed
    ASSERT_TRUE(protocol.get_last_error_code().has_value());
    EXPECT_EQ(*protocol.get_last_error_code(), ErrorCode::NO_ERROR);
}

// ===========================================================================
// Extended coverage wave 2: request-header validation, DATA/HEADERS/CONTINUATION
// edge branches, stream-level WINDOW_UPDATE, concurrency cap, GOAWAY stream
// cleanup. All driven through the same socket-less fake IO. These target the
// reachable error branches in server.h's frame handlers and
// process_complete_header_block that were previously uncovered.
// ===========================================================================

namespace {

// Open a POST stream (END_HEADERS, no END_STREAM) declaring content-length so a
// subsequent DATA frame is body-bearing and the stream stays OPEN.
void
open_post_stream_with_clen(ServerProtocol &protocol, Http2FakeIO &io, uint32_t stream_id, const std::string &path, const std::string &clen) {
    const auto encoded = encode_hpack_headers(
        {{":method", "POST"}, {":scheme", "https"}, {":authority", "example.test"}, {":path", path}, {"content-length", clen}});
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS, stream_id, encoded);
    drive(protocol, io);
}

} // namespace

// ---------------------------------------------------------------------------
// Request header validation -> stream-level errors (RST_STREAM, connection ok).
// Each crafts a header block that process_complete_header_block must reject.
// ---------------------------------------------------------------------------

// Each request pseudo-header comes once and is not empty, an unknown one is malformed: the server's own rule, a stream
// error each, the connection kept. HeaderValidator::validate_request_pseudo_headers(), which no source called, held
// these cases apart from the server -- and accepted what the server refuses (Huly QB-1195); they are the server's here.
TEST(HTTP2ServerProtocol, EachRequestPseudoHeaderComesOnceAndNotEmpty) {
    using Fields    = std::vector<qb::protocol::hpack::HeaderField>;
    const auto with = [](const char *name, const char *value) {
        Fields fields = default_request_headers("/p");
        for (auto &f : fields) {
            if (f.name == name) {
                f.value = value;
                return fields;
            }
        }
        fields.insert(fields.begin() + 4, qb::protocol::hpack::HeaderField{name, value});
        return fields;
    };
    const auto twice = [](const char *name, const char *value) {
        Fields fields = default_request_headers("/p");
        fields.insert(fields.begin() + 4, qb::protocol::hpack::HeaderField{name, value});
        return fields;
    };
    const std::vector<std::pair<std::string, Fields>> malformed{
        {"two :method", twice(":method", "POST")},    {"two :path", twice(":path", "/a")},          {"two :scheme", twice(":scheme", "http")},
        {"two :authority", twice(":authority", "y")}, {"empty :method", with(":method", "")},       {"empty :path", with(":path", "")},
        {"empty :scheme", with(":scheme", "")},       {"empty :authority", with(":authority", "")}, {"unknown :bogus", with(":bogus", "v")},
    };
    for (auto const &[label, fields] : malformed) {
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        do_handshake(protocol, io);
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1,
                   encode_hpack_headers(fields));
        drive(protocol, io);
        EXPECT_TRUE(protocol.ok()) << label;
        EXPECT_EQ(io.request_count, 0) << label;
        EXPECT_EQ(last_rst_stream_error(io.output, 1), ErrorCode::PROTOCOL_ERROR) << label;
    }
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1,
               encode_hpack_headers(default_request_headers("/p")));
    drive(protocol, io);
    EXPECT_EQ(io.request_count, 1) << "the four, once each, not empty";
}

// CONNECT names a tunnel by :authority alone (RFC 9113 section 8.5), and the server opens none: a CONNECT carrying
// :scheme and :path is malformed, and reached the router as a CONNECT on an ordinary path (Huly QB-1177), as did a
// `connect` (the method table reads any case); one without them is refused as missing them. A stream error each, the
// connection serving the next stream. HTTP/1.1 routes an authority-form CONNECT.
TEST(HTTP2ServerProtocol, ACONNECTRequestIsStreamError) {
    using Fields = std::vector<qb::protocol::hpack::HeaderField>;
    const std::vector<std::pair<std::string, Fields>> shapes{
        {"CONNECT with :scheme and :path", {{":method", "CONNECT"}, {":scheme", "https"}, {":authority", "example.test:443"}, {":path", "/"}}},
        {"connect with :scheme and :path", {{":method", "connect"}, {":scheme", "https"}, {":authority", "example.test:443"}, {":path", "/"}}},
        {"CONNECT, :authority alone", {{":method", "CONNECT"}, {":authority", "example.test:443"}}},
    };
    for (auto const &[label, fields] : shapes) {
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        do_handshake(protocol, io);
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1,
                   encode_hpack_headers(fields));
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 3,
                   encode_hpack_headers(default_request_headers("/next")));
        drive(protocol, io);
        EXPECT_TRUE(protocol.ok()) << label;
        EXPECT_EQ(last_rst_stream_error(io.output, 1), ErrorCode::PROTOCOL_ERROR) << label;
        ASSERT_EQ(io.request_count, 1) << label << ": only the next stream is routed";
        EXPECT_EQ(io.last_request_stream_id, 3u) << label;
    }
}

TEST(HTTP2ServerProtocol, DuplicateMethodPseudoHeaderIsStreamError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // Two ":method" pseudo-headers -> COMPRESSION-safe HPACK but PROTOCOL_ERROR
    // at the pseudo-header validation stage.
    const auto encoded = encode_hpack_headers(
        {{":method", "GET"}, {":method", "POST"}, {":scheme", "https"}, {":authority", "example.test"}, {":path", "/dup"}});
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1, encoded);
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok()); // stream-level: connection survives
    EXPECT_EQ(io.request_count, 0);
    EXPECT_EQ(io.stream_error_count, 1);
    EXPECT_EQ(io.last_stream_error, ErrorCode::PROTOCOL_ERROR);
}

TEST(HTTP2ServerProtocol, PseudoHeaderAfterRegularHeaderIsStreamError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // A regular header ("x-early") precedes the ":path" pseudo-header -> the
    // pseudo-after-regular guard fires (pseudo_headers_finished == true).
    const auto encoded =
        encode_hpack_headers({{":method", "GET"}, {":scheme", "https"}, {":authority", "example.test"}, {"x-early", "1"}, {":path", "/late"}});
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1, encoded);
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(io.request_count, 0);
    EXPECT_EQ(io.stream_error_count, 1);
    EXPECT_EQ(io.last_stream_error, ErrorCode::PROTOCOL_ERROR);
}

TEST(HTTP2ServerProtocol, UnknownPseudoHeaderIsStreamError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // ":bogus" is not a recognized request pseudo-header.
    const auto encoded =
        encode_hpack_headers({{":method", "GET"}, {":scheme", "https"}, {":authority", "example.test"}, {":path", "/x"}, {":bogus", "v"}});
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1, encoded);
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(io.stream_error_count, 1);
    EXPECT_EQ(io.last_stream_error, ErrorCode::PROTOCOL_ERROR);
}

TEST(HTTP2ServerProtocol, MissingMandatoryPseudoHeaderIsStreamError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // No ":path" -> missing-mandatory-pseudo-header path.
    const auto encoded = encode_hpack_headers({{":method", "GET"}, {":scheme", "https"}, {":authority", "example.test"}});
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1, encoded);
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(io.request_count, 0);
    EXPECT_EQ(io.stream_error_count, 1);
    EXPECT_EQ(io.last_stream_error, ErrorCode::PROTOCOL_ERROR);
}

TEST(HTTP2ServerProtocol, EmptyPathPseudoHeaderIsStreamError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // ":path" present but empty -> the empty-path guard fires.
    const auto encoded = encode_hpack_headers({{":method", "GET"}, {":scheme", "https"}, {":authority", "example.test"}, {":path", ""}});
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1, encoded);
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(io.stream_error_count, 1);
    EXPECT_EQ(io.last_stream_error, ErrorCode::PROTOCOL_ERROR);
}

// The request's URI is the one :scheme, :authority and :path name, its authority :authority's (Huly QB-1177):
// a `//evil.test/x` path stays a path, `*` is the asterisk-form of an OPTIONS request. `[`, `]` and `|`, which a
// browser sends as they are, stay in the path as they were sent (Huly QB-1187).
TEST(HTTP2ServerProtocol, TheTargetPseudoHeadersNameTheRequestUri) {
    struct Named {
        std::string method, authority, path, host, uri_path;
    };
    for (auto const &c :
         {Named{"GET", "example.test", "//evil.test/x", "example.test", "//evil.test/x"},
          Named{"GET", "example.test:8443", "/a?b=1", "example.test", "/a"}, Named{"OPTIONS", "example.test", "*", "", "*"},
          Named{"GET", "example.test", "/a|b/[c]", "example.test", "/a|b/[c]"}}) {
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        do_handshake(protocol, io);
        ASSERT_TRUE(protocol.ok());
        const auto encoded =
            encode_hpack_headers({{":method", c.method}, {":scheme", "https"}, {":authority", c.authority}, {":path", c.path}});
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1, encoded);
        drive(protocol, io);

        EXPECT_EQ(io.stream_error_count, 0) << c.path;
        ASSERT_EQ(io.request_count, 1) << c.path;
        EXPECT_EQ(io.last_request->uri().host(), c.host) << c.path;
        EXPECT_TRUE(io.last_request->uri().user_info().empty()) << c.path;
        EXPECT_EQ(io.last_request->uri().path(), c.uri_path) << c.path;
    }
}

// A :path that is no absolute path, an :authority that is no authority, a :scheme that is no scheme, or a text the
// URI parser refuses is a malformed request: a stream error, never a request whose URI names another authority --
// composed onto `example.test`, the :path `@evil.test/x` used to be one for the host evil.test (Huly QB-1177).
TEST(HTTP2ServerProtocol, AMalformedTargetPseudoHeaderIsStreamError) {
    struct Malformed {
        std::string method, scheme, authority, path;
    };
    for (auto const &c :
         {Malformed{"GET", "https", "example.test", "@evil.test/x"}, Malformed{"GET", "https", "example.test", "evil.test/x"},
          Malformed{"GET", "https", "example.test", "*"}, Malformed{"GET", "https", "user@example.test", "/x"},
          Malformed{"GET", "https", "example.test/evil", "/x"}, Malformed{"GET", "ht/tps", "example.test", "/x"},
          Malformed{"GET", "https", "example.test", "/a^b"}, Malformed{"GET", "https", ":443", "/x"}, Malformed{"GET", "https", "a:b:c", "/x"},
          Malformed{"GET", "https", "example.test:99999", "/x"}, Malformed{"GET", "https", "evil]", "/x"},
          Malformed{"GET", "https", "[127.0.0.1]", "/x"}, Malformed{"GET", "https", "example.test", "/x#f"},
          Malformed{"GET", "https", "example.test", "/x y"}, Malformed{"GET", "https", "example.test", "/a\\b"},
          Malformed{"GET", "https", "example.test", "/a{b}"}}) {
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        do_handshake(protocol, io);
        ASSERT_TRUE(protocol.ok());
        const auto encoded =
            encode_hpack_headers({{":method", c.method}, {":scheme", c.scheme}, {":authority", c.authority}, {":path", c.path}});
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1, encoded);
        drive(protocol, io);

        EXPECT_TRUE(protocol.ok()) << "stream-level: the connection survives " << c.authority << c.path;
        EXPECT_EQ(io.request_count, 0) << c.scheme << "://" << c.authority << " " << c.path << " reached the server as "
                                       << (io.last_request ? io.last_request->uri().source() : std::string{});
        EXPECT_EQ(io.stream_error_count, 1) << c.authority << c.path;
        EXPECT_EQ(io.last_stream_error, ErrorCode::PROTOCOL_ERROR) << c.authority << c.path;
    }
}

// A request that names its authority neither in :authority nor in a `host` field, or in an empty :authority, is
// malformed: a stream error, the connection kept. RFC 9114 section 4.3.1 requires one of the two for a scheme with a
// mandatory authority (http, https); qbm-http composes no URI without an authority, whatever the scheme (Huly
// QB-1195).
TEST(HTTP2ServerProtocol, ARequestWithoutAnAuthorityIsStreamError) {
    using Fields = std::vector<qb::protocol::hpack::HeaderField>;
    for (auto const &fields :
         {Fields{{":method", "GET"}, {":scheme", "https"}, {":path", "/noauth"}},
          Fields{{":method", "GET"}, {":scheme", "http"}, {":path", "/noauth"}, {"x-a", "1"}},
          Fields{{":method", "GET"}, {":scheme", "urn"}, {":path", "/noauth"}},
          Fields{{":method", "OPTIONS"}, {":scheme", "https"}, {":path", "*"}},
          Fields{{":method", "GET"}, {":scheme", "https"}, {":authority", ""}, {":path", "/empty"}},
          Fields{{":method", "GET"}, {":scheme", "https"}, {":authority", ""}, {":path", "/empty"}, {"host", ""}},
          Fields{{":method", "GET"}, {":scheme", "https"}, {":authority", ""}, {":path", "/empty"}, {"host", "example.test"}}}) {
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        do_handshake(protocol, io);
        ASSERT_TRUE(protocol.ok());
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1,
                   encode_hpack_headers(fields));
        drive(protocol, io);

        const auto label =
            fields[1].value + " " + fields[2].name + "=" + fields[2].value + " ... " + fields.back().name + "=" + fields.back().value;
        EXPECT_TRUE(protocol.ok()) << label;
        EXPECT_EQ(io.request_count, 0) << label;
        EXPECT_EQ(io.stream_error_count, 1) << label;
        EXPECT_EQ(io.last_stream_error, ErrorCode::PROTOCOL_ERROR) << label;
    }
}

// Without :authority, the one `host` field names the request's authority: RFC 9114 section 4.3.1 asks for one of the
// two, RFC 9113 section 8.3.1 sets Host aside only when :authority is present, and a user agent sends Host unless
// it sends :authority (RFC 9110 section 7.2). The request's URI is the one the same value sent as :authority
// composes -- one reader, origin::request_uri() -- and header("Host") gives it. The server required :authority and
// reset every such stream (Huly QB-1195).
TEST(HTTP2ServerProtocol, AHostFieldNamesTheAuthorityOfARequestWithoutOne) {
    using Fields = std::vector<qb::protocol::hpack::HeaderField>;
    struct Named {
        std::string method, scheme, authority, path;
    };
    const auto serve = [](Fields const &fields) {
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        do_handshake(protocol, io);
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1,
                   encode_hpack_headers(fields));
        drive(protocol, io);
        EXPECT_TRUE(protocol.ok());
        EXPECT_EQ(io.stream_error_count, 0);
        return io.last_request;
    };
    for (auto const &c :
         {Named{"GET", "https", "example.test", "/h?x=1"}, Named{"GET", "http", "EXAMPLE.Test", "/h"},
          Named{"GET", "https", "example.test:8443", "//evil.test/x"}, Named{"GET", "https", "[2001:db8::1]:8443", "/v6"},
          Named{"GET", "http", "127.0.0.1:80", "/v4"}, Named{"OPTIONS", "https", "example.test", "*"},
          Named{"POST", "https", "example.test:", "/empty-port"}}) {
        SCOPED_TRACE(c.method + " " + c.scheme + " " + c.authority + " " + c.path);
        const auto by_authority = serve({{":method", c.method}, {":scheme", c.scheme}, {":authority", c.authority}, {":path", c.path}});
        const auto by_host      = serve({{":method", c.method}, {":scheme", c.scheme}, {":path", c.path}, {"x-a", "1"}, {"host", c.authority}});
        ASSERT_TRUE(by_authority.has_value()) << "the control: the value sent as :authority is routed";
        ASSERT_TRUE(by_host.has_value()) << "the request naming its authority in its host field is routed";
        EXPECT_EQ(by_host->header("Host"), c.authority);
        EXPECT_EQ(by_host->method(), by_authority->method());
        EXPECT_EQ(by_host->uri().source(), by_authority->uri().source());
        EXPECT_EQ(by_host->uri().scheme(), by_authority->uri().scheme());
        EXPECT_EQ(by_host->uri().host(), by_authority->uri().host());
        EXPECT_EQ(by_host->uri().port(), by_authority->uri().port());
        EXPECT_EQ(by_host->uri().path(), by_authority->uri().path());
        EXPECT_TRUE(by_host->uri().user_info().empty());
    }
}

// Without :authority, a `host` field that is no authority -- empty, a userinfo, a path, no host, a port that is none,
// an IP literal that is no IPv6 address, a list of two authorities (its space) -- or a second `host` field makes the
// request malformed: a stream error, the connection kept, as an :authority of that shape does (Huly QB-1195).
TEST(HTTP2ServerProtocol, AHostFieldThatIsNoAuthorityIsStreamError) {
    using Fields = std::vector<qb::protocol::hpack::HeaderField>;
    for (auto const &host :
         {Fields{{"host", ""}}, Fields{{"host", "user@example.test"}}, Fields{{"host", "example.test/evil"}}, Fields{{"host", ":443"}},
          Fields{{"host", "a:b:c"}}, Fields{{"host", "example.test:99999"}}, Fields{{"host", "evil]"}}, Fields{{"host", "[127.0.0.1]"}},
          Fields{{"host", "example.test, evil.test"}}, Fields{{"host", "example.test"}, {"host", "example.test"}},
          Fields{{"host", "example.test"}, {"host", "evil.test"}}, Fields{{"host", "example.test"}, {"x-a", "1"}, {"host", "evil.test"}}}) {
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        do_handshake(protocol, io);
        ASSERT_TRUE(protocol.ok());
        Fields fields{{":method", "GET"}, {":scheme", "https"}, {":path", "/h"}};
        fields.insert(fields.end(), host.begin(), host.end());
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1,
                   encode_hpack_headers(fields));
        drive(protocol, io);

        const auto label = host.back().value + " (" + std::to_string(host.size()) + " fields)";
        EXPECT_TRUE(protocol.ok()) << "stream-level: the connection survives " << label;
        EXPECT_EQ(io.request_count, 0) << label << " reached the server as "
                                       << (io.last_request ? io.last_request->uri().source() : std::string{});
        EXPECT_EQ(io.stream_error_count, 1) << label;
        EXPECT_EQ(io.last_stream_error, ErrorCode::PROTOCOL_ERROR) << label;
    }
}

// A `host` field that names :authority is a request field like any other (RFC 9113 section 8.3.1: an
// intermediary MAY retain it), compared without regard to case as HTTP/3 compares it: the request is routed and
// header("Host") gives it. The server listed `host` among the connection-specific fields and reset every such
// stream (Huly QB-1189).
TEST(HTTP2ServerProtocol, AHostFieldThatNamesTheAuthorityIsAccepted) {
    struct Named {
        std::string authority, host, uri_host;
    };
    for (auto const &c :
         {Named{"example.test", "example.test", "example.test"}, Named{"example.test", "EXAMPLE.Test", "example.test"},
          Named{"example.test:8443", "example.test:8443", "example.test"}, Named{"[2001:db8::1]:8443", "[2001:DB8::1]:8443", "2001:db8::1"}}) {
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        do_handshake(protocol, io);
        ASSERT_TRUE(protocol.ok());
        const auto encoded =
            encode_hpack_headers({{":method", "GET"}, {":scheme", "https"}, {":authority", c.authority}, {":path", "/h"}, {"host", c.host}});
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1, encoded);
        drive(protocol, io);

        EXPECT_EQ(io.stream_error_count, 0) << c.host;
        ASSERT_EQ(io.request_count, 1) << c.host;
        EXPECT_EQ(io.last_request->header("Host"), c.host);
        EXPECT_EQ(io.last_request->uri().host(), c.uri_host) << "the URI's authority stays :authority's";
    }
}

// A `host` field that names another authority, another port, nothing, or that is sent twice makes the request
// malformed (RFC 9113 section 8.3.1): a stream error, never a request whose header("Host") is a second authority
// the client chose -- the rule HTTP/3 applies (Huly QB-1177, QB-1189). The two are compared as text, without regard
// to case: `example.test:443` is not `example.test` there, even under https (an origin server may normalize as it
// chooses), as on HTTP/3.
TEST(HTTP2ServerProtocol, AHostFieldThatNamesAnotherAuthorityIsStreamError) {
    using Fields = std::vector<qb::protocol::hpack::HeaderField>;
    for (auto const &host :
         {Fields{{"host", "evil.test"}}, Fields{{"host", "example.test:8443"}}, Fields{{"host", "example.test:443"}}, Fields{{"host", ""}},
          Fields{{"host", "example.test, evil.test"}}, Fields{{"host", "example.test"}, {"host", "example.test"}},
          Fields{{"host", "example.test"}, {"host", "evil.test"}}, Fields{{"host", "example.test"}, {"x-a", "1"}, {"host", "evil.test"}}}) {
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        do_handshake(protocol, io);
        ASSERT_TRUE(protocol.ok());
        Fields fields{{":method", "GET"}, {":scheme", "https"}, {":authority", "example.test"}, {":path", "/h"}};
        fields.insert(fields.end(), host.begin(), host.end());
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1,
                   encode_hpack_headers(fields));
        drive(protocol, io);

        const auto label = host.back().value + " (" + std::to_string(host.size()) + " fields)";
        EXPECT_TRUE(protocol.ok()) << "stream-level: the connection survives " << label;
        EXPECT_EQ(io.request_count, 0) << label << " reached the server as host "
                                       << (io.last_request ? io.last_request->header("Host") : std::string{});
        EXPECT_EQ(io.stream_error_count, 1) << label;
        EXPECT_EQ(io.last_stream_error, ErrorCode::PROTOCOL_ERROR) << label;
    }
}

// The connection-specific fields of RFC 9113 section 8.2.2, `te` with a value other than `trailers`, and the h2c
// upgrade's `http2-settings` make a request malformed: a stream error. `host` is not one of them (Huly QB-1189).
TEST(HTTP2ServerProtocol, ForbiddenConnectionHeaderInRequestIsStreamError) {
    for (auto const &[name, value] : std::vector<std::pair<std::string, std::string>>{
             {"connection", "keep-alive"},
             {"proxy-connection", "keep-alive"},
             {"keep-alive", "timeout=5"},
             {"transfer-encoding", "chunked"},
             {"upgrade", "h2c"},
             {"http2-settings", "AAMAAABk"},
             {"te", "gzip"}
         }) {
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        do_handshake(protocol, io);
        ASSERT_TRUE(protocol.ok());

        const auto encoded =
            encode_hpack_headers({{":method", "GET"}, {":scheme", "https"}, {":authority", "example.test"}, {":path", "/conn"}, {name, value}});
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1, encoded);
        drive(protocol, io);

        EXPECT_TRUE(protocol.ok()) << name;
        EXPECT_EQ(io.request_count, 0) << name;
        EXPECT_EQ(io.stream_error_count, 1) << name;
        EXPECT_EQ(io.last_stream_error, ErrorCode::PROTOCOL_ERROR) << name;
    }
}

// A field value that starts or ends with SP or HTAB makes the message malformed (RFC 9113 section 8.2.1), in a header
// section and in a trailer section: a stream error, the connection kept and its next stream served. It was accepted
// (Huly QB-1191), and nghttp2 resets such a stream. Whitespace inside a value is part of it.
TEST(HTTP2ServerProtocol, AFieldValueWithWhitespaceAtAnEndIsStreamError) {
    for (const char *value : {" a", "a ", "\ta", "a\t", " ", "\t", " a "}) {
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        do_handshake(protocol, io);

        auto fields = default_request_headers("/edge");
        fields.emplace_back("x-edge", value);
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1,
                   encode_hpack_headers(fields));
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 3,
                   encode_hpack_headers(default_request_headers("/next")));
        drive(protocol, io);

        EXPECT_TRUE(protocol.ok()) << "[" << value << "]";
        EXPECT_EQ(io.stream_error_count, 1) << "[" << value << "]";
        EXPECT_EQ(last_rst_stream_error(io.output, 1), ErrorCode::PROTOCOL_ERROR) << "[" << value << "]";
        ASSERT_EQ(io.request_count, 1) << "[" << value << "]: the next stream is served";
        EXPECT_EQ(io.last_request_stream_id, 3u);
    }
    { // in a trailer section
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        do_handshake(protocol, io);
        open_post_stream_open(protocol, io, 1, "/upload");
        push_frame(io, FrameType::DATA, 0, 1, std::vector<uint8_t>{'a', 'b', 'c'});
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1,
                   encode_hpack_headers({{"x-sum", "abc "}}));
        drive(protocol, io);
        EXPECT_TRUE(protocol.ok());
        EXPECT_EQ(io.request_count, 0);
        EXPECT_EQ(last_rst_stream_error(io.output, 1), ErrorCode::PROTOCOL_ERROR);
    }
    { // inside a value: part of it
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        do_handshake(protocol, io);
        auto fields = default_request_headers("/inner");
        fields.emplace_back("x-inner", "a \t b");
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1,
                   encode_hpack_headers(fields));
        drive(protocol, io);
        ASSERT_EQ(io.request_count, 1);
        EXPECT_EQ(io.last_request->header("x-inner"), "a \t b");
        EXPECT_EQ(io.stream_error_count, 0);
    }
}

// A response field value with SP or HTAB at an end is never sent: the response is refused, as a response carrying any
// field HTTP/2 cannot carry is (RFC 9113 section 8.2.1; Huly QB-1191: it was sent), in its header section and its
// trailer section alike.
TEST(HTTP2ServerProtocol, SendResponseWithWhitespaceAtTheEndOfAValueIsStreamError) {
    for (const bool trailer : {false, true}) {
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        auto           headers = make_headers_frame(1, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM,
                                                    default_request_headers("/edge"));
        protocol.on(std::move(headers));
        ASSERT_EQ(io.request_count, 1);

        qb::http::Response response;
        response.status() = qb::http::status::OK;
        if (trailer) {
            response.body() = "abc";
            response.trailers().set_header("x-sum", "abc\t");
        } else {
            response.set_header("x-edge", " a");
        }
        EXPECT_FALSE(protocol.send_response(1, response)) << (trailer ? "trailer" : "header");
        EXPECT_EQ(io.stream_error_count, 1) << (trailer ? "trailer" : "header");
        EXPECT_EQ(io.last_stream_error, ErrorCode::INTERNAL_ERROR);
        EXPECT_TRUE(emitted_header_blocks(io.output, 1).empty()) << "nothing was sent";
    }
}

TEST(HTTP2ServerProtocol, InvalidContentLengthHeaderIsStreamError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // Non-numeric content-length -> parse_content_length fails.
    const auto encoded = encode_hpack_headers(
        {{":method", "POST"}, {":scheme", "https"}, {":authority", "example.test"}, {":path", "/badclen"}, {"content-length", "not-a-number"}});
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS, 1, encoded);
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(io.request_count, 0);
    EXPECT_EQ(io.stream_error_count, 1);
    EXPECT_EQ(io.last_stream_error, ErrorCode::PROTOCOL_ERROR);
}

TEST(HTTP2ServerProtocol, ConflictingContentLengthHeadersIsStreamError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // Two differing content-length values -> conflicting-content-length guard.
    const auto encoded = encode_hpack_headers(
        {{":method", "POST"},
         {":scheme", "https"},
         {":authority", "example.test"},
         {":path", "/conflict"},
         {"content-length", "5"},
         {"content-length", "9"}});
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS, 1, encoded);
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(io.stream_error_count, 1);
    EXPECT_EQ(io.last_stream_error, ErrorCode::PROTOCOL_ERROR);
}

TEST(HTTP2ServerProtocol, RequestContentLengthBodyMismatchOnEndStreamIsStreamError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // content-length 10 but END_STREAM arrives with an empty body (0 bytes) on
    // the headers frame itself -> process_complete_header_block mismatch guard.
    const auto encoded = encode_hpack_headers(
        {{":method", "POST"}, {":scheme", "https"}, {":authority", "example.test"}, {":path", "/clenmismatch"}, {"content-length", "10"}});
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1, encoded);
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(io.request_count, 0);
    EXPECT_EQ(io.stream_error_count, 1);
    EXPECT_EQ(io.last_stream_error, ErrorCode::PROTOCOL_ERROR);
}

// ---------------------------------------------------------------------------
// DATA-frame edge branches in on(DataFrame).
// ---------------------------------------------------------------------------

TEST(HTTP2ServerProtocol, DataBeyondDeclaredContentLengthIsStreamError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // Open a POST stream declaring content-length 2.
    open_post_stream_with_clen(protocol, io, 1, "/overflow", "2");
    ASSERT_TRUE(protocol.ok());

    const std::size_t rst_before = count_frames(io.output, FrameType::RST_STREAM);

    // 5 bytes of DATA (no END_STREAM) exceeds the declared content-length (2) ->
    // body_pipe.size() > *expected_content_length -> RST_STREAM(PROTOCOL_ERROR).
    push_frame(io, FrameType::DATA, 0, 1, {'a', 'b', 'c', 'd', 'e'});
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok()); // stream-level
    EXPECT_EQ(io.request_count, 0);
    EXPECT_GT(count_frames(io.output, FrameType::RST_STREAM), rst_before);
}

TEST(HTTP2ServerProtocol, DataOnFullyClosedAndErasedStreamIsRstStreamClosed) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // Complete a stream so its context is erased but its id is recorded as a
    // past client-initiated id (1 <= _last_client_initiated_stream_id).
    open_get_stream_end_stream(protocol, io, 1, "/gone");
    ASSERT_TRUE(protocol.ok());
    qb::http::Response response;
    response.status() = qb::http::status::NO_CONTENT;
    ASSERT_TRUE(protocol.send_response(1, response));
    ASSERT_TRUE(protocol.is_stream_closed(1));

    const std::size_t rst_before = count_frames(io.output, FrameType::RST_STREAM);

    // DATA for the erased-but-known stream id 1 -> the "not in map but
    // <= last_client_initiated" branch RSTs with STREAM_CLOSED, connection ok.
    push_frame(io, FrameType::DATA, 0, 1, {'z'});
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());
    EXPECT_GT(count_frames(io.output, FrameType::RST_STREAM), rst_before);
    EXPECT_EQ(io.goaway_count, 0);
}

// ---------------------------------------------------------------------------
// HEADERS-frame edge branches.
// ---------------------------------------------------------------------------

TEST(HTTP2ServerProtocol, UnexpectedHeadersAfterEndStreamNoTrailersIsStreamError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // Finish a GET request (END_STREAM) -> HALF_CLOSED_REMOTE, no trailers
    // expected (no "Trailer" was advertised, no body pending).
    open_get_stream_end_stream(protocol, io, 1, "/done");
    ASSERT_TRUE(protocol.ok());
    ASSERT_EQ(io.request_count, 1);

    const std::size_t rst_before = count_frames(io.output, FrameType::RST_STREAM);

    // A second HEADERS on the now half-closed-remote stream -> a stream error of type
    // STREAM_CLOSED (RFC 9113 §5.1), connection survives. It used to be PROTOCOL_ERROR (Huly
    // QB-1058).
    const auto encoded = encode_hpack_headers(default_request_headers("/again"));
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1, encoded);
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());
    EXPECT_GT(count_frames(io.output, FrameType::RST_STREAM), rst_before);
    EXPECT_EQ(last_rst_stream_error(io.output, 1), ErrorCode::STREAM_CLOSED);
}

TEST(HTTP2ServerProtocol, NonContinuationFrameWhileHeaderBlockOpenIsConnectionError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    const std::size_t rst_before = count_frames(io.output, FrameType::RST_STREAM);

    // Begin an incomplete header block on stream 1 (no END_HEADERS). The base
    // framer now requires the very next frame to be a CONTINUATION for stream 1.
    const auto encoded1 = encode_hpack_headers(default_request_headers("/s1"));
    ASSERT_GE(encoded1.size(), 2u);
    const std::size_t    half = encoded1.size() / 2;
    std::vector<uint8_t> part1(encoded1.begin(), encoded1.begin() + half);
    push_frame(io, FrameType::HEADERS, 0 /* no END_HEADERS */, 1, part1);
    drive(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // A HEADERS frame for a *different* stream id (3) while stream 1's block is
    // open is NOT a CONTINUATION -> the framer's _continuation_required gate
    // fires: a connection error (RFC 9113 §6.10), which handle_framer_detected_error
    // ends with GOAWAY(PROTOCOL_ERROR). It answered with a RST_STREAM of the open
    // stream (stream 1, non-zero context) and wrote no GOAWAY (Huly QB-1270).
    const auto encoded3 = encode_hpack_headers(default_request_headers("/s3"));
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 3, encoded3);
    drive(protocol, io);

    EXPECT_FALSE(protocol.ok());
    ASSERT_TRUE(protocol.get_last_error_code().has_value());
    EXPECT_EQ(*protocol.get_last_error_code(), ErrorCode::PROTOCOL_ERROR);
    EXPECT_EQ(count_frames(io.output, FrameType::RST_STREAM), rst_before) << "a connection error reset a stream";
    EXPECT_EQ(io.goaway_count, 1);
    EXPECT_EQ(io.last_goaway_error, ErrorCode::PROTOCOL_ERROR);
}

TEST(HTTP2ServerProtocol, MaxConcurrentStreamsExceededRefusesNewStream) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // The server advertises SETTINGS_MAX_CONCURRENT_STREAMS = 50. Open 50 OPEN
    // (POST, no END_STREAM) client streams so they all stay active.
    uint32_t sid = 1;
    for (int i = 0; i < 50; ++i, sid += 2) {
        open_post_stream_open(protocol, io, sid, "/c");
        ASSERT_TRUE(protocol.ok());
    }

    const std::size_t rst_before = count_frames(io.output, FrameType::RST_STREAM);

    // The 51st new stream must be refused with RST_STREAM(REFUSED_STREAM); the
    // connection stays healthy.
    const auto encoded = encode_hpack_headers(default_request_headers("/overflow"));
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS, sid, encoded);
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());
    ASSERT_GT(count_frames(io.output, FrameType::RST_STREAM), rst_before);
    bool refused_on_new = false;
    for (const auto &f : parse_emitted_frames(io.output)) {
        if (f.type == FrameType::RST_STREAM && f.stream_id == sid) {
            refused_on_new = true;
        }
    }
    EXPECT_TRUE(refused_on_new);
}

// ---------------------------------------------------------------------------
// A header block the server REFUSES -- a stream over the concurrency cap, a
// HEADERS on a closed stream, a second block after END_STREAM -- is still
// decoded: the client's encoder added its entries to the shared dynamic table
// and later blocks reference them (RFC 9113 §4.3, §5.1). The refused request
// is never routed. The client side of these tests uses ONE encoder for the whole
// connection, as a real client does. Huly QB-534.
// ---------------------------------------------------------------------------

namespace {
struct SharedClientEncoder {
    qb::protocol::hpack::Encoder encoder;

    std::vector<uint8_t>
    block(const std::vector<qb::protocol::hpack::HeaderField> &headers) {
        std::vector<uint8_t> out;
        EXPECT_TRUE(encoder.encode(headers, out));
        return out;
    }
};

std::vector<qb::protocol::hpack::HeaderField>
request_with(const std::string &method, const std::string &path, std::vector<qb::protocol::hpack::HeaderField> extra = {}) {
    std::vector<qb::protocol::hpack::HeaderField> h = {
        {":method", method}, {":scheme", "https"}, {":authority", "example.test"}, {":path", path}
    };
    h.insert(h.end(), extra.begin(), extra.end());
    return h;
}
} // namespace

TEST(HTTP2ServerProtocol, RefusedOverCapHeaderBlockStillFeedsTheHpackTable) {
    for (const bool fragmented : {false, true}) {
        Http2FakeIO         io;
        ServerProtocol      protocol(io);
        SharedClientEncoder client;
        do_handshake(protocol, io);

        uint32_t sid = 1;
        for (int i = 0; i < 50; ++i, sid += 2) { // the server's SETTINGS_MAX_CONCURRENT_STREAMS
            push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS, sid, client.block(request_with("POST", "/c")));
        }
        drive(protocol, io);
        ASSERT_TRUE(protocol.ok());

        // Stream 101 is refused; its block indexes "x-refused: r1" on both ends.
        const auto refused = client.block(request_with("GET", "/r", {{"x-refused", "r1"}}));
        if (fragmented) {
            const std::vector<uint8_t> head(refused.begin(), refused.begin() + 3), tail(refused.begin() + 3, refused.end());
            push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_STREAM, sid, head);
            push_frame(io, FrameType::CONTINUATION, qb::protocol::http2::FLAG_END_HEADERS, sid, tail);
        } else {
            push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, sid, refused);
        }
        drive(protocol, io);
        ASSERT_TRUE(protocol.ok()) << "fragmented=" << fragmented;
        EXPECT_EQ(last_rst_stream_error(io.output, sid), ErrorCode::REFUSED_STREAM);
        EXPECT_EQ(io.request_count, 0) << "a refused request is never routed";
        sid += 2;

        // The client cancels stream 1, freeing a slot, then reuses the entry: the block is the
        // one-octet indexed field 0xBE for "x-refused: r1".
        push_frame(io, FrameType::RST_STREAM, 0, 1, {0x00, 0x00, 0x00, 0x08});
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, sid,
                   client.block(request_with("GET", "/ok", {{"x-refused", "r1"}})));
        drive(protocol, io);
        ASSERT_TRUE(protocol.ok()) << "fragmented=" << fragmented;
        ASSERT_EQ(io.request_count, 1) << "fragmented=" << fragmented;
        EXPECT_EQ(std::string(io.last_request->uri().path()), "/ok");
        EXPECT_EQ(io.last_request->header("x-refused"), "r1");
    }
}

TEST(HTTP2ServerProtocol, HeaderBlockOnAClosedOrEndedStreamStillFeedsTheHpackTable) {
    for (const bool stream_answered : {true, false}) {
        Http2FakeIO         io;
        ServerProtocol      protocol(io);
        SharedClientEncoder client;
        do_handshake(protocol, io);

        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1,
                   client.block(request_with("GET", "/first")));
        drive(protocol, io);
        ASSERT_EQ(io.request_count, 1);
        if (stream_answered) { // closed and erased: a later HEADERS on it is STREAM_CLOSED
            qb::http::Response response;
            response.status() = qb::http::status::NO_CONTENT;
            ASSERT_TRUE(protocol.send_response(1, response));
        } // else half-closed (remote) with no trailers expected: a second block is refused

        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1,
                   client.block({{"x-late", "v"}}));
        drive(protocol, io);
        ASSERT_TRUE(protocol.ok()) << "answered=" << stream_answered;
        EXPECT_EQ(last_rst_stream_error(io.output, 1), ErrorCode::STREAM_CLOSED) << "answered=" << stream_answered;

        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 3,
                   client.block(request_with("GET", "/next", {{"x-late", "v"}})));
        drive(protocol, io);
        ASSERT_TRUE(protocol.ok()) << "answered=" << stream_answered;
        ASSERT_EQ(io.request_count, 2) << "answered=" << stream_answered;
        EXPECT_EQ(io.last_request->header("x-late"), "v");
    }
}

// ---------------------------------------------------------------------------
// CONTINUATION on an unknown stream id (matches _current_header_stream_id but
// the stream was erased) -> connection PROTOCOL_ERROR. Reach it by opening a
// partial header block on a stream, then nothing else can erase it, so instead
// drive the simpler "expecting_continuation == false after END_HEADERS" guard:
// a CONTINUATION after a completed HEADERS block.
// ---------------------------------------------------------------------------

TEST(HTTP2ServerProtocol, ContinuationAfterCompletedHeadersIsConnectionError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // A complete HEADERS block (END_HEADERS) clears _current_header_stream_id to
    // 0. A following CONTINUATION then fails the stream_id == _current_header_
    // stream_id (0) guard -> send_goaway_and_close(PROTOCOL_ERROR).
    const auto encoded = encode_hpack_headers(default_request_headers("/cont"));
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS, 1, encoded);
    drive(protocol, io);
    ASSERT_TRUE(protocol.ok());

    const std::size_t goaway_before = count_frames(io.output, FrameType::GOAWAY);

    const auto extra = encode_hpack_headers({{"x-trailer", "v"}});
    push_frame(io, FrameType::CONTINUATION, qb::protocol::http2::FLAG_END_HEADERS, 1, extra);
    drive(protocol, io);

    EXPECT_FALSE(protocol.ok());
    ASSERT_TRUE(protocol.get_last_error_code().has_value());
    EXPECT_EQ(*protocol.get_last_error_code(), ErrorCode::PROTOCOL_ERROR);
    EXPECT_GT(count_frames(io.output, FrameType::GOAWAY), goaway_before);
}

// ---------------------------------------------------------------------------
// Stream-level WINDOW_UPDATE on an idle / unknown stream.
// ---------------------------------------------------------------------------

TEST(HTTP2ServerProtocol, WindowUpdateOnIdleHigherStreamIsConnectionError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    const std::size_t goaway_before = count_frames(io.output, FrameType::GOAWAY);

    // WINDOW_UPDATE for stream 7 which is > _last_client_initiated_stream_id (0)
    // and not in the map -> "WINDOW_UPDATE on idle stream" GOAWAY.
    make_window_update_frame(io, 7, 1024);
    drive(protocol, io);

    EXPECT_FALSE(protocol.ok());
    ASSERT_TRUE(protocol.get_last_error_code().has_value());
    EXPECT_EQ(*protocol.get_last_error_code(), ErrorCode::PROTOCOL_ERROR);
    EXPECT_GT(count_frames(io.output, FrameType::GOAWAY), goaway_before);
}

// Note: a zero-increment WINDOW_UPDATE on a *non-zero* stream cannot reach
// on(WindowUpdateFrame)'s stream-level send_rst_stream branch: the base framer
// (handle_window_update_frame_payload) rejects a zero increment as a connection
// PROTOCOL_ERROR before dispatch, regardless of stream id. That stream-level
// zero-increment arm in server.h is therefore unreachable from raw bytes.

// ---------------------------------------------------------------------------
// RST_STREAM on an idle (never-opened) higher stream id -> connection error.
// ---------------------------------------------------------------------------

TEST(HTTP2ServerProtocol, RstStreamOnIdleHigherStreamIsConnectionError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    const std::size_t goaway_before = count_frames(io.output, FrameType::GOAWAY);

    // RST_STREAM for stream 9 which is > _last_client_initiated_stream_id (0)
    // and not in the map -> "RST_STREAM frame received on idle stream" GOAWAY.
    push_frame(io, FrameType::RST_STREAM, 0, 9, {0x00, 0x00, 0x00, static_cast<uint8_t>(ErrorCode::CANCEL)});
    drive(protocol, io);

    EXPECT_FALSE(protocol.ok());
    ASSERT_TRUE(protocol.get_last_error_code().has_value());
    EXPECT_EQ(*protocol.get_last_error_code(), ErrorCode::PROTOCOL_ERROR);
    EXPECT_GT(count_frames(io.output, FrameType::GOAWAY), goaway_before);
}

// ---------------------------------------------------------------------------
// New HEADERS arriving during graceful shutdown is refused.
// ---------------------------------------------------------------------------

TEST(HTTP2ServerProtocol, NewStreamDuringGracefulShutdownIsRefused) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // Leave an in-flight stream so a NO_ERROR GOAWAY defers (does not close).
    open_get_stream_end_stream(protocol, io, 1, "/inflight");
    ASSERT_TRUE(protocol.ok());
    ASSERT_EQ(io.request_count, 1);

    // Client GOAWAY(NO_ERROR, last_stream_id=1) -> _graceful_shutdown_initiated,
    // connection still ok because stream 1 is active.
    std::vector<uint8_t> payload = {0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00};
    push_frame(io, FrameType::GOAWAY, 0, 0, payload);
    drive(protocol, io);
    ASSERT_TRUE(protocol.ok());

    const std::size_t rst_before = count_frames(io.output, FrameType::RST_STREAM);

    // A brand-new stream (id 3) after graceful shutdown started -> RST_STREAM(
    // REFUSED_STREAM), connection survives.
    const auto encoded = encode_hpack_headers(default_request_headers("/new"));
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 3, encoded);
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());
    ASSERT_GT(count_frames(io.output, FrameType::RST_STREAM), rst_before);
    bool refused_on_3 = false;
    for (const auto &f : parse_emitted_frames(io.output)) {
        if (f.type == FrameType::RST_STREAM && f.stream_id == 3) {
            refused_on_3 = true;
        }
    }
    EXPECT_TRUE(refused_on_3);
    EXPECT_EQ(io.request_count, 1); // new stream never dispatched
}

// ---------------------------------------------------------------------------
// GOAWAY(error) from the client ends the connection, and every stream with it:
// each active stream is closed and reported to the application (Huly QB-530).
// ---------------------------------------------------------------------------

TEST(HTTP2ServerProtocol, GoAwayErrorClosesEveryStreamAndTheConnection) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // Open three live client streams (1, 3, 5).
    open_post_stream_open(protocol, io, 1, "/a");
    open_post_stream_open(protocol, io, 3, "/b");
    open_post_stream_open(protocol, io, 5, "/c");
    ASSERT_TRUE(protocol.ok());

    // GOAWAY with an error code (INTERNAL_ERROR=0x2) and last_stream_id=1: the
    // bound concerns server-initiated streams; the error ends all three requests.
    std::vector<uint8_t> payload = {0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, static_cast<uint8_t>(ErrorCode::INTERNAL_ERROR)};
    push_frame(io, FrameType::GOAWAY, 0, 0, payload);
    drive(protocol, io);

    // The error GOAWAY tears down the connection.
    EXPECT_FALSE(protocol.ok());
    EXPECT_EQ(io.goaway_count, 1);
    EXPECT_EQ(io.last_goaway_error, ErrorCode::INTERNAL_ERROR);
    EXPECT_EQ(io.stream_error_count, 3) << "streams 1, 3 and 5 are reported closed";
    EXPECT_EQ(io.last_stream_error, ErrorCode::INTERNAL_ERROR);
}

// ---------------------------------------------------------------------------
// Client SETTINGS that change server-relevant peer parameters are applied.
// HEADER_TABLE_SIZE + MAX_CONCURRENT_STREAMS + MAX_HEADER_LIST_SIZE branches.
// ---------------------------------------------------------------------------

TEST(HTTP2ServerProtocol, ClientSettingsApplyMultipleParametersAndAck) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    push_preface(io);

    // A SETTINGS frame exercising the HEADER_TABLE_SIZE, MAX_CONCURRENT_STREAMS,
    // MAX_FRAME_SIZE and MAX_HEADER_LIST_SIZE apply-switch arms in one go.
    const auto payload = encode_settings_payload({
        {Http2SettingIdentifier::SETTINGS_HEADER_TABLE_SIZE, 8192},
        {Http2SettingIdentifier::SETTINGS_MAX_CONCURRENT_STREAMS, 7},
        {Http2SettingIdentifier::SETTINGS_MAX_FRAME_SIZE, 32768},
        {Http2SettingIdentifier::SETTINGS_MAX_HEADER_LIST_SIZE, 16384},
    });
    push_frame(io, FrameType::SETTINGS, 0, 0, payload);
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());
    // Exactly one ACK for the non-ACK client SETTINGS.
    std::size_t settings_ack = 0;
    for (const auto &f : parse_emitted_frames(io.output)) {
        if (f.type == FrameType::SETTINGS && (f.flags & qb::protocol::http2::FLAG_ACK)) {
            ++settings_ack;
        }
    }
    EXPECT_EQ(settings_ack, 1u);

    // A normal request still works after the settings exchange, proving the
    // peer-max-frame-size update kept the parser in sync.
    open_get_stream_end_stream(protocol, io, 1, "/after-settings");
    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(io.request_count, 1);
}

// ---------------------------------------------------------------------------
// A request whose ":method" decodes to an unknown verb is rejected.
// ---------------------------------------------------------------------------

TEST(HTTP2ServerProtocol, InvalidMethodValueIsStreamError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // ":method" = "BOGUSVERB" parses to Method::Value::UNINITIALIZED ->
    // send_rst_stream(PROTOCOL_ERROR). All other pseudo-headers are valid so the
    // failure is specifically the method-validity guard.
    const auto encoded =
        encode_hpack_headers({{":method", "BOGUSVERB"}, {":scheme", "https"}, {":authority", "example.test"}, {":path", "/m"}});
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1, encoded);
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(io.request_count, 0);
    EXPECT_GT(count_frames(io.output, FrameType::RST_STREAM), 0u);
}

// ---------------------------------------------------------------------------
// Trailers carrying a pseudo-header (illegal) are rejected.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// PRIORITY for a *known* (live) stream stores priority info (the existing-stream
// arm of on(PriorityFrame)); connection stays healthy.
// ---------------------------------------------------------------------------

TEST(HTTP2ServerProtocol, PriorityForExistingStreamIsStored) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // Open a live stream so the PRIORITY frame targets an existing context.
    open_post_stream_open(protocol, io, 1, "/prio");
    ASSERT_TRUE(protocol.ok());

    const std::size_t goaway_before = count_frames(io.output, FrameType::GOAWAY);

    // PRIORITY payload: 4-byte stream dependency + 1-byte weight.
    std::vector<uint8_t> payload = {0x00, 0x00, 0x00, 0x00, 0x20};
    push_frame(io, FrameType::PRIORITY, 0, 1, payload);
    drive(protocol, io);

    // The priority info is stored on the existing stream; no error, no GOAWAY.
    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(count_frames(io.output, FrameType::GOAWAY), goaway_before);
    EXPECT_EQ(io.goaway_count, 0);
    EXPECT_FALSE(protocol.is_stream_closed(1)); // stream stays live after PRIORITY
}

// ---------------------------------------------------------------------------
// A stream-level WINDOW_UPDATE that would push the stream send window past the
// 2^31-1 maximum is a stream-level FLOW_CONTROL_ERROR (RST_STREAM); connection
// survives.
// ---------------------------------------------------------------------------

TEST(HTTP2ServerProtocol, StreamWindowUpdateOverflowIsFlowControlStreamError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    // Open the stream's send (peer) window to its maximum so any positive
    // increment overflows. Advertise SETTINGS_INITIAL_WINDOW_SIZE = MAX so the
    // new stream starts with peer_window_size == 2^31-1.
    handshake_with_initial_window(protocol, io, qb::protocol::http2::MAX_WINDOW_SIZE_LIMIT);
    ASSERT_TRUE(protocol.ok());

    // Open a live OPEN stream; its peer_window_size is now MAX_WINDOW_SIZE_LIMIT.
    open_post_stream_open(protocol, io, 1, "/wuoverflow");
    ASSERT_TRUE(protocol.ok());

    const std::size_t rst_before = count_frames(io.output, FrameType::RST_STREAM);

    // Any positive increment now makes peer_window_size exceed the maximum ->
    // stream WINDOW_UPDATE overflow guard -> RST_STREAM(FLOW_CONTROL_ERROR).
    make_window_update_frame(io, 1, 1);
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok()); // stream-level; connection survives
    ASSERT_GT(count_frames(io.output, FrameType::RST_STREAM), rst_before);
    bool rst_on_1 = false;
    for (const auto &f : parse_emitted_frames(io.output)) {
        if (f.type == FrameType::RST_STREAM && f.stream_id == 1) {
            rst_on_1 = true;
        }
    }
    EXPECT_TRUE(rst_on_1);
}

TEST(HTTP2ServerProtocol, TrailersWithPseudoHeaderIsStreamError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // Main headers for a POST that stays OPEN (no END_STREAM) so a trailers
    // HEADERS block is the next thing the server processes for this stream.
    open_post_stream_open(protocol, io, 1, "/trailpseudo");
    ASSERT_TRUE(protocol.ok());

    const std::size_t rst_before = count_frames(io.output, FrameType::RST_STREAM);

    // A trailers HEADERS block (END_STREAM) containing a pseudo-header ":x" ->
    // the trailers-block guard rejects pseudo-headers -> RST_STREAM.
    const auto trailers = encode_hpack_headers({{":x", "illegal"}});
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1, trailers);
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());
    EXPECT_GT(count_frames(io.output, FrameType::RST_STREAM), rst_before);
    EXPECT_EQ(io.last_stream_error, ErrorCode::PROTOCOL_ERROR);
}

// ===========================================================================
// Extended coverage wave 3: is_hop_by_hop utility, send_push_promise failure
// matrix + pushed-stream counting, cleanup_idle_streams, DATA-after-response.
// ===========================================================================

// ---------------------------------------------------------------------------
// is_hop_by_hop (qb::http::well_known) — a documented public helper with no
// in-tree caller. Drive every short-circuit term and confirm case-insensitivity.
// ---------------------------------------------------------------------------

TEST(HTTP2ServerProtocol, IsHopByHopRecognizesAllForbiddenHeaders) {
    using qb::http::well_known::is_hop_by_hop;
    // Every hop-by-hop name the function enumerates (lowercased input).
    EXPECT_TRUE(is_hop_by_hop("connection"));
    EXPECT_TRUE(is_hop_by_hop("keep-alive"));
    EXPECT_TRUE(is_hop_by_hop("proxy-authenticate"));
    EXPECT_TRUE(is_hop_by_hop("proxy-authorization"));
    EXPECT_TRUE(is_hop_by_hop("te"));
    EXPECT_TRUE(is_hop_by_hop("trailers"));
    EXPECT_TRUE(is_hop_by_hop("transfer-encoding"));
    EXPECT_TRUE(is_hop_by_hop("upgrade"));

    // Case-insensitive: the function lowercases before comparing.
    EXPECT_TRUE(is_hop_by_hop("Connection"));
    EXPECT_TRUE(is_hop_by_hop("Transfer-Encoding"));
    EXPECT_TRUE(is_hop_by_hop("UPGRADE"));

    // End-to-end headers are NOT hop-by-hop.
    EXPECT_FALSE(is_hop_by_hop("content-type"));
    EXPECT_FALSE(is_hop_by_hop("host"));
    EXPECT_FALSE(is_hop_by_hop(""));
}

// ---------------------------------------------------------------------------
// send_push_promise failure matrix. Each crafts the precise precondition for one
// PushPromiseFailureReason return, with push enabled where needed.
// ---------------------------------------------------------------------------

namespace {

using qb::protocol::http2::PushPromiseFailureReason;

// Handshake enabling client push (SETTINGS_ENABLE_PUSH = 1), optionally setting
// SETTINGS_MAX_CONCURRENT_STREAMS so the peer concurrency cap can be forced.
void
handshake_push_enabled(ServerProtocol &protocol, Http2FakeIO &io, std::optional<uint32_t> max_concurrent = std::nullopt) {
    push_preface(io);
    std::vector<std::pair<Http2SettingIdentifier, uint32_t>> settings{{Http2SettingIdentifier::SETTINGS_ENABLE_PUSH, 1}};
    if (max_concurrent.has_value()) {
        settings.emplace_back(Http2SettingIdentifier::SETTINGS_MAX_CONCURRENT_STREAMS, *max_concurrent);
    }
    push_frame(io, FrameType::SETTINGS, 0, 0, encode_settings_payload(settings));
    drive(protocol, io);
}

qb::http::Request
make_promised_request(const std::string &uri = "https://example.test/asset.css") {
    qb::http::Request r{qb::io::uri{uri}};
    r.method() = qb::http::method::GET;
    return r;
}

} // namespace

TEST(HTTP2ServerProtocol, SendPushPromiseOnInactiveConnectionReturnsConnectionInactive) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    handshake_push_enabled(protocol, io);
    ASSERT_TRUE(protocol.ok());

    open_post_stream_open(protocol, io, 1, "/parent");
    ASSERT_TRUE(protocol.ok());

    // Tear the connection down with a client error GOAWAY -> !ok()/!active.
    std::vector<uint8_t> payload = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01};
    push_frame(io, FrameType::GOAWAY, 0, 0, payload);
    drive(protocol, io);
    ASSERT_FALSE(protocol.ok());

    auto failure = protocol.send_push_promise(1, 2, make_promised_request());
    ASSERT_TRUE(failure.has_value());
    EXPECT_EQ(*failure, PushPromiseFailureReason::CONNECTION_INACTIVE);
}

TEST(HTTP2ServerProtocol, SendPushPromiseInvalidPromisedStreamId) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    handshake_push_enabled(protocol, io);
    ASSERT_TRUE(protocol.ok());

    open_post_stream_open(protocol, io, 1, "/parent");
    ASSERT_TRUE(protocol.ok());

    // Promised stream id must be non-zero AND even (server-initiated). An odd id
    // (3) and zero both hit the invalid-promised-stream-id guard.
    auto odd = protocol.send_push_promise(1, 3, make_promised_request());
    ASSERT_TRUE(odd.has_value());
    EXPECT_EQ(*odd, PushPromiseFailureReason::INVALID_PROMISED_STREAM);

    auto zero = protocol.send_push_promise(1, 0, make_promised_request());
    ASSERT_TRUE(zero.has_value());
    EXPECT_EQ(*zero, PushPromiseFailureReason::INVALID_PROMISED_STREAM);
}

TEST(HTTP2ServerProtocol, SendPushPromiseExceedingPeerConcurrencyLimit) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    // Client advertises MAX_CONCURRENT_STREAMS = 0, so any push exceeds the cap.
    handshake_push_enabled(protocol, io, /*max_concurrent=*/0);
    ASSERT_TRUE(protocol.ok());

    open_post_stream_open(protocol, io, 1, "/parent");
    ASSERT_TRUE(protocol.ok());

    auto failure = protocol.send_push_promise(1, 2, make_promised_request());
    ASSERT_TRUE(failure.has_value());
    EXPECT_EQ(*failure, PushPromiseFailureReason::PEER_CONCURRENCY_LIMIT_REACHED);
}

TEST(HTTP2ServerProtocol, SendPushPromiseOnNonexistentAssociatedStream) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    handshake_push_enabled(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // No associated stream 9 was ever opened -> INVALID_ASSOCIATED_STREAM.
    auto failure = protocol.send_push_promise(9, 2, make_promised_request());
    ASSERT_TRUE(failure.has_value());
    EXPECT_EQ(*failure, PushPromiseFailureReason::INVALID_ASSOCIATED_STREAM);
}

TEST(HTTP2ServerProtocol, SendPushPromiseOnClosedAssociatedStreamIsInvalid) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    handshake_push_enabled(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // Open then fully close a stream so its state is no longer OPEN /
    // HALF_CLOSED_REMOTE (it is erased / closed) -> wrong-state guard.
    open_get_stream_end_stream(protocol, io, 1, "/done");
    ASSERT_TRUE(protocol.ok());
    qb::http::Response response;
    response.status() = qb::http::status::NO_CONTENT;
    ASSERT_TRUE(protocol.send_response(1, response));
    ASSERT_TRUE(protocol.is_stream_closed(1));

    auto failure = protocol.send_push_promise(1, 2, make_promised_request());
    ASSERT_TRUE(failure.has_value());
    EXPECT_EQ(*failure, PushPromiseFailureReason::INVALID_ASSOCIATED_STREAM);
}

// Associated stream EXISTS but is in a state that cannot anchor a push: a
// RESERVED_LOCAL pushed stream. This hits the wrong-state guard (not the
// not-found guard).
TEST(HTTP2ServerProtocol, SendPushPromiseOnReservedLocalAssociatedStreamIsInvalid) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    handshake_push_enabled(protocol, io);
    ASSERT_TRUE(protocol.ok());

    open_post_stream_open(protocol, io, 1, "/parent");
    ASSERT_TRUE(protocol.ok());

    // First push creates stream 2 in RESERVED_LOCAL.
    ASSERT_FALSE(protocol.send_push_promise(1, 2, make_promised_request("https://example.test/a.css")).has_value());
    ASSERT_FALSE(protocol.is_stream_closed(2)); // present, RESERVED_LOCAL

    // Using the RESERVED_LOCAL stream 2 as the association is a wrong-state error
    // (exists in the map, but not OPEN / HALF_CLOSED_REMOTE).
    auto failure = protocol.send_push_promise(2, 6, make_promised_request("https://example.test/c.css"));
    ASSERT_TRUE(failure.has_value());
    EXPECT_EQ(*failure, PushPromiseFailureReason::INVALID_ASSOCIATED_STREAM);
}

TEST(HTTP2ServerProtocol, SendPushPromiseWithUninitializedMethodIsInvalidRequest) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    handshake_push_enabled(protocol, io);
    ASSERT_TRUE(protocol.ok());

    open_post_stream_open(protocol, io, 1, "/parent");
    ASSERT_TRUE(protocol.ok());

    // A promised request whose method is UNINITIALIZED fails the
    // method/scheme/authority/path completeness guard -> INVALID_PROMISED_REQUEST
    // (and the half-built promised stream context is rolled back). The single-uri
    // Request ctor defaults to GET, so force the method back to UNINITIALIZED.
    qb::http::Request promised{qb::io::uri{"https://example.test/x.css"}};
    promised.method() = qb::http::method::UNINITIALIZED;

    auto failure = protocol.send_push_promise(1, 2, std::move(promised));
    ASSERT_TRUE(failure.has_value());
    EXPECT_EQ(*failure, PushPromiseFailureReason::INVALID_PROMISED_REQUEST);
    // The promised stream id 2 must not linger after the rollback.
    EXPECT_TRUE(protocol.is_stream_closed(2));
}

namespace {

/// The fields of the one PUSH_PROMISE header block in @p output (its CONTINUATION frames joined), decoded from a fresh
/// HPACK state: the caller resets the output before the push, and nothing else was encoded on the connection.
[[nodiscard]] std::vector<qb::protocol::hpack::HeaderField>
push_promise_fields(const qb::allocator::pipe<char> &output) {
    std::vector<uint8_t> block;
    bool                 in_block = false;
    for (const auto &f : parse_emitted_frames(output)) {
        if (f.type == FrameType::PUSH_PROMISE) {
            in_block           = true;
            const auto payload = emitted_payload(output, f);
            block.insert(block.end(), payload.begin() + 4, payload.end()); // the promised stream id first
        } else if (in_block && f.type == FrameType::CONTINUATION) {
            const auto payload = emitted_payload(output, f);
            block.insert(block.end(), payload.begin(), payload.end());
        }
    }
    qb::protocol::hpack::Decoder                  decoder;
    std::vector<qb::protocol::hpack::HeaderField> fields;
    bool                                          incomplete = false;
    EXPECT_TRUE(in_block) << "a PUSH_PROMISE was emitted";
    EXPECT_TRUE(decoder.decode(block, fields, incomplete) && !incomplete);
    return fields;
}

} // namespace

// The promised request's fields are sent as a client's request sends them (append_sent_request_fields, Huly QB-1191):
// names lowercase (RFC 9113 section 8.2.1), no connection-specific field (section 8.2.2) nor one the `connection`
// header names, no pseudo-header name, no `host` -- :authority names the authority (section 8.3.1) --, no
// `content-length`, a promised request having no content (section 8.4). They were copied as they were: `Host`, `Connection` or `HTTP2-Settings`
// made a promise the client must treat as malformed, and the `content-length` skip sat in a branch only pseudo-headers reached.
TEST(HTTP2ServerProtocol, APushPromiseSendsOnlyTheFieldsARequestMayCarry) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    handshake_push_enabled(protocol, io);
    open_post_stream_open(protocol, io, 1, "/parent");
    ASSERT_TRUE(protocol.ok());
    io.output.reset();

    auto promised = make_promised_request("https://example.test/asset.css?v=2");
    promised.set_header("Host", "other.test");
    promised.set_header("Connection", "keep-alive, X-Hop");
    promised.set_header("X-Hop", "1");
    promised.set_header(":protocol", "websocket");
    promised.set_header("Proxy-Connection", "keep-alive");
    promised.set_header("Keep-Alive", "timeout=5");
    promised.set_header("Transfer-Encoding", "chunked");
    promised.set_header("Upgrade", "h2c");
    promised.set_header("HTTP2-Settings", "AAMAAABkAAQAAP__");
    promised.set_header("Content-Length", "0");
    promised.add_header("TE", "trailers");
    promised.add_header("TE", "gzip");
    promised.set_header("Accept-Encoding", "gzip");
    promised.set_header("x-bad", std::string("a\rb"));
    ASSERT_FALSE(protocol.send_push_promise(1, 2, std::move(promised)).has_value());

    const auto                                       fields = push_promise_fields(io.output);
    std::vector<std::pair<std::string, std::string>> sent;
    for (const auto &f : fields) {
        sent.emplace_back(f.name, f.value);
    }
    ASSERT_GE(sent.size(), 4u);
    const std::vector<std::pair<std::string, std::string>> pseudo{
        {":method", "GET"}, {":scheme", "https"}, {":authority", "example.test"}, {":path", "/asset.css?v=2"}
    };
    EXPECT_TRUE(std::equal(pseudo.begin(), pseudo.end(), sent.begin())) << "the four pseudo-headers lead, in order";
    std::vector<std::pair<std::string, std::string>> regular(sent.begin() + 4, sent.end());
    std::sort(regular.begin(), regular.end());
    const std::vector<std::pair<std::string, std::string>> expected{{"accept-encoding", "gzip"}, {"te", "trailers"}};
    EXPECT_EQ(regular, expected) << "only the fields a request may carry, lowercase";
}

// A promised request is safe and cacheable -- GET or HEAD -- and carries no content or trailer section (RFC 9113
// section 8.4): a client treats any other as a stream error. Such a promise is refused before anything is sent or
// reserved; a HEAD is promised (Huly QB-1191: any method was promised, a body dropped).
TEST(HTTP2ServerProtocol, APushPromiseOfAMethodThatIsNotSafeAndCacheableIsRefused) {
    for (const qb::http::Method method :
         {qb::http::method::POST, qb::http::method::PUT, qb::http::method::DEL, qb::http::method::PATCH, qb::http::method::OPTIONS}) {
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        handshake_push_enabled(protocol, io);
        open_post_stream_open(protocol, io, 1, "/parent");
        ASSERT_TRUE(protocol.ok());
        const std::size_t before   = io.output.size();
        auto              promised = make_promised_request();
        promised.method()          = method;
        const auto failure         = protocol.send_push_promise(1, 2, std::move(promised));
        ASSERT_TRUE(failure.has_value()) << std::string(method);
        EXPECT_EQ(*failure, PushPromiseFailureReason::INVALID_PROMISED_REQUEST) << std::string(method);
        EXPECT_TRUE(protocol.is_stream_closed(2)) << "the promised stream is rolled back";
        EXPECT_FALSE(first_frame_at_or_after(io.output, FrameType::PUSH_PROMISE, before).has_value()) << std::string(method);
    }
    for (int shape = 0; shape < 3; ++shape) {
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        handshake_push_enabled(protocol, io);
        open_post_stream_open(protocol, io, 1, "/parent");
        const std::size_t before   = io.output.size();
        auto              promised = make_promised_request();
        if (shape == 0)
            promised.body() = "content";
        else if (shape == 1)
            promised.trailers().set_header("x-sum", "1");
        else
            promised.set_header("trailer", "x-sum");
        const auto failure = protocol.send_push_promise(1, 2, std::move(promised));
        ASSERT_TRUE(failure.has_value()) << "shape " << shape;
        EXPECT_EQ(*failure, PushPromiseFailureReason::INVALID_PROMISED_REQUEST) << "shape " << shape;
        EXPECT_TRUE(protocol.is_stream_closed(2));
        EXPECT_FALSE(first_frame_at_or_after(io.output, FrameType::PUSH_PROMISE, before).has_value()) << "shape " << shape;
    }
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    handshake_push_enabled(protocol, io);
    open_post_stream_open(protocol, io, 1, "/parent");
    io.output.reset();
    auto promised     = make_promised_request();
    promised.method() = qb::http::method::HEAD;
    ASSERT_FALSE(protocol.send_push_promise(1, 2, std::move(promised)).has_value());
    const auto fields = push_promise_fields(io.output);
    ASSERT_FALSE(fields.empty());
    EXPECT_EQ(fields.front().name, ":method");
    EXPECT_EQ(fields.front().value, "HEAD");
}

// A promised stream id exceeds every stream the server has promised (RFC 9113 section 5.1.1; a client treats a
// reused or smaller one as a connection error): 4 then 2, or 4 again -- closed and erased or not -- is refused before
// anything is sent; 6 is promised (Huly QB-1191: any even id was).
TEST(HTTP2ServerProtocol, APromisedStreamIdExceedsEveryStreamPromisedBefore) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    handshake_push_enabled(protocol, io);
    open_post_stream_open(protocol, io, 1, "/parent");
    ASSERT_FALSE(protocol.send_push_promise(1, 4, make_promised_request("https://example.test/a.css")).has_value());
    qb::http::Response response;
    response.status() = qb::http::status::OK;
    ASSERT_TRUE(protocol.send_response(4, response)); // the promised stream closes and is erased
    for (const uint32_t id : {2u, 4u}) {
        const std::size_t before  = io.output.size();
        const auto        failure = protocol.send_push_promise(1, id, make_promised_request("https://example.test/b.css"));
        ASSERT_TRUE(failure.has_value()) << id;
        EXPECT_EQ(*failure, PushPromiseFailureReason::INVALID_PROMISED_STREAM) << id;
        EXPECT_FALSE(first_frame_at_or_after(io.output, FrameType::PUSH_PROMISE, before).has_value()) << id;
    }
    EXPECT_FALSE(protocol.send_push_promise(1, 6, make_promised_request("https://example.test/c.css")).has_value());
    // A stream still reserved is no fresher: 6 again is refused, not an internal error.
    auto again = protocol.send_push_promise(1, 6, make_promised_request("https://example.test/d.css"));
    ASSERT_TRUE(again.has_value());
    EXPECT_EQ(*again, PushPromiseFailureReason::INVALID_PROMISED_STREAM);
    // Past 2^31-1 the id does not exist: the frame would carry it masked, a reuse.
    auto past = protocol.send_push_promise(1, 0x80000008u, make_promised_request("https://example.test/e.css"));
    ASSERT_TRUE(past.has_value());
    EXPECT_EQ(*past, PushPromiseFailureReason::INVALID_PROMISED_STREAM);
    EXPECT_FALSE(protocol.send_push_promise(1, 0x7FFFFFFEu, make_promised_request("https://example.test/f.css")).has_value())
        << "the largest even id is promised";
    EXPECT_TRUE(protocol.ok());
}

// A PUSH_PROMISE goes on a stream the client opened (RFC 9113 section 8.4): a pushed stream still answering -- half-closed
// (remote), its body waiting for credit -- is refused as the associated stream (Huly QB-1191: it was accepted).
TEST(HTTP2ServerProtocol, APushPromiseGoesOnAStreamTheClientOpened) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    push_preface(io);
    push_frame(io, FrameType::SETTINGS, 0, 0,
               encode_settings_payload(
                   {{Http2SettingIdentifier::SETTINGS_ENABLE_PUSH, 1}, {Http2SettingIdentifier::SETTINGS_INITIAL_WINDOW_SIZE, 0}}));
    drive(protocol, io);
    open_post_stream_open(protocol, io, 1, "/parent");
    ASSERT_FALSE(protocol.send_push_promise(1, 2, make_promised_request()).has_value());
    qb::http::Response response;
    response.status() = qb::http::status::OK;
    response.body()   = "pushed body";
    ASSERT_TRUE(protocol.send_response(2, response)); // no stream credit: the body waits, the stream stays open
    ASSERT_FALSE(protocol.is_stream_closed(2));
    const std::size_t before  = io.output.size();
    const auto        failure = protocol.send_push_promise(2, 4, make_promised_request("https://example.test/b.css"));
    ASSERT_TRUE(failure.has_value());
    EXPECT_EQ(*failure, PushPromiseFailureReason::INVALID_ASSOCIATED_STREAM);
    EXPECT_FALSE(first_frame_at_or_after(io.output, FrameType::PUSH_PROMISE, before).has_value());
    EXPECT_FALSE(protocol.send_push_promise(1, 4, make_promised_request("https://example.test/b.css")).has_value())
        << "the client's stream still takes it";
}

// A refused promise spends no id, and a protocol reset forgets the ids promised (Huly QB-1191).
TEST(HTTP2ServerProtocol, ARefusedPromiseSpendsNoStreamIdAndAResetForgetsThem) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    handshake_push_enabled(protocol, io);
    open_post_stream_open(protocol, io, 1, "/parent");
    auto post     = make_promised_request();
    post.method() = qb::http::method::POST;
    ASSERT_TRUE(protocol.send_push_promise(1, 2, std::move(post)).has_value());
    EXPECT_FALSE(protocol.send_push_promise(1, 2, make_promised_request()).has_value()) << "2 is still free";

    protocol.reset();
    io.input.reset();
    io.output.reset();
    handshake_push_enabled(protocol, io);
    open_post_stream_open(protocol, io, 1, "/parent");
    EXPECT_FALSE(protocol.send_push_promise(1, 2, make_promised_request()).has_value()) << "a new connection promises from 2";
}

// A GOAWAY received forbids opening a stream (RFC 9113 section 6.8), and one sent -- the shutdown notice too -- starts a
// shutdown: a push is refused with CONNECTION_INACTIVE, while the client's open request is still served (Huly QB-1191:
// it was promised).
TEST(HTTP2ServerProtocol, APushAfterAGoawayIsRefused) {
    {
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        handshake_push_enabled(protocol, io);
        open_post_stream_open(protocol, io, 1, "/parent");
        ASSERT_TRUE(protocol.begin_graceful_shutdown()) << "the notice: a GOAWAY naming the largest id, then a PING";
        const std::size_t before  = io.output.size();
        const auto        failure = protocol.send_push_promise(1, 2, make_promised_request());
        ASSERT_TRUE(failure.has_value());
        EXPECT_EQ(*failure, PushPromiseFailureReason::CONNECTION_INACTIVE);
        EXPECT_FALSE(first_frame_at_or_after(io.output, FrameType::PUSH_PROMISE, before).has_value());
        qb::http::Response response;
        response.status() = qb::http::status::OK;
        EXPECT_TRUE(protocol.send_response(1, response)) << "the open request is still answered";
    }
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    handshake_push_enabled(protocol, io);
    open_post_stream_open(protocol, io, 1, "/parent");
    push_frame(io, FrameType::GOAWAY, 0, 0, {0, 0, 0, 0, 0, 0, 0, 0}); // last-stream-id 0, NO_ERROR
    drive(protocol, io);
    ASSERT_TRUE(protocol.ok()) << "the open request keeps the connection";
    const std::size_t before  = io.output.size();
    const auto        failure = protocol.send_push_promise(1, 2, make_promised_request());
    ASSERT_TRUE(failure.has_value());
    EXPECT_EQ(*failure, PushPromiseFailureReason::CONNECTION_INACTIVE);
    EXPECT_FALSE(first_frame_at_or_after(io.output, FrameType::PUSH_PROMISE, before).has_value());
    qb::http::Response response;
    response.status() = qb::http::status::OK;
    EXPECT_TRUE(protocol.send_response(1, response)) << "the request is still answered";
}

// Two successive pushes: the second send_push_promise sees the first pushed
// (even) stream still active, exercising the server-initiated (even) branch of
// get_active_stream_count(true).
TEST(HTTP2ServerProtocol, SecondPushPromiseCountsExistingPushedStream) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    handshake_push_enabled(protocol, io);
    ASSERT_TRUE(protocol.ok());

    open_post_stream_open(protocol, io, 1, "/parent");
    ASSERT_TRUE(protocol.ok());

    ASSERT_FALSE(protocol.send_push_promise(1, 2, make_promised_request("https://example.test/a.css")).has_value());
    // Stream 2 now exists in RESERVED_LOCAL (active, even). The second push must
    // iterate it in get_active_stream_count(true) and still succeed (cap is the
    // default, far above 1).
    ASSERT_FALSE(protocol.send_push_promise(1, 4, make_promised_request("https://example.test/b.css")).has_value());

    EXPECT_EQ(count_frames(io.output, FrameType::PUSH_PROMISE), 2u);
}

// ---------------------------------------------------------------------------
// cleanup_idle_streams: a zero idle/incomplete threshold forces cleanup of every
// live stream (RST_STREAM + erase), exercising the incomplete-OPEN and the
// generic-idle branches plus the closed-stream skip.
// ---------------------------------------------------------------------------

// This test covers the no-cleanup (++it) path: a fresh stream within the
// thresholds is left alone. The force-cleanup (should_cleanup==true) path —
// including the no-double-erase contract — is covered by the regression test
// CleanupIdleStreamsReclaimsStaleStreamsNoDoubleErase above.

TEST(HTTP2ServerProtocol, CleanupIdleStreamsLeavesFreshStreamsAlone) {
    using namespace std::chrono_literals;
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    open_post_stream_open(protocol, io, 1, "/fresh");
    ASSERT_TRUE(protocol.ok());

    // Generous thresholds: the just-opened stream is well within them, so the
    // should_cleanup == false (++it) branch is taken and nothing is removed.
    EXPECT_EQ(protocol.cleanup_idle_streams(/*max_idle=*/1h, /*max_incomplete=*/1h), 0u);
    EXPECT_FALSE(protocol.is_stream_closed(1));
}

// ---------------------------------------------------------------------------
// The idle sweep measures a dispatched stream's idleness from its last real
// progress -- response HEADERS or DATA sent, a stream WINDOW_UPDATE received --
// not from its creation; an incomplete request is bounded (max_incomplete) from
// its last frame (Huly QB-1248). It used to compare every stream's AGE with the idle budget,
// so a response still progressing was cancelled like a dead one (Huly QB-531).
// The sleeps only guarantee a minimum elapsed time (steady clock): the stream
// that progressed is measured from the sweep that saw the progress, whatever the
// host load. A dispatch is progress too -- its handler's turn begins --, seen by
// the first sweep below (Huly QB-1248).
// ---------------------------------------------------------------------------

TEST(HTTP2ServerProtocol, CleanupIdleStreamsMeasuresIdleSinceTheLastProgress) {
    using namespace std::chrono_literals;
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    handshake_with_initial_window(protocol, io, 10);       // the response leaves 10 octets at a time
    open_get_stream_end_stream(protocol, io, 1, "/slow");  // answered, progressing
    open_get_stream_end_stream(protocol, io, 3, "/stuck"); // dispatched, never answered
    ASSERT_EQ(io.request_count, 2);
    ASSERT_EQ(protocol.cleanup_idle_streams(1h, 1h), 0u); // the sweep that sees the two dispatches
    std::this_thread::sleep_for(5ms);                     // both streams have now waited at least 5 ms since

    qb::http::Response response;
    response.status() = qb::http::status::OK;
    response.body()   = std::string(100, 'p');
    ASSERT_TRUE(protocol.send_response(1, response)); // HEADERS + 10 octets: progress
    ASSERT_EQ(sum_data_bytes(io.output, 1), 10u);

    // A 1 ms idle budget: stream 1 progressed since the last sweep, stream 3 never did.
    EXPECT_EQ(protocol.cleanup_idle_streams(/*max_idle=*/1ms, /*max_incomplete=*/1h), 1u);
    EXPECT_FALSE(protocol.is_stream_closed(1)) << "a progressing response is not idle";
    EXPECT_TRUE(protocol.is_stream_closed(3));

    // More progress: the client grants credit, 10 more octets leave.
    std::this_thread::sleep_for(5ms);
    make_window_update_frame(io, 1, 10);
    drive(protocol, io);
    ASSERT_EQ(sum_data_bytes(io.output, 1), 20u);
    EXPECT_EQ(protocol.cleanup_idle_streams(1ms, 1h), 0u);
    EXPECT_FALSE(protocol.is_stream_closed(1));

    // No progress since that sweep: the stream is idle now, and reclaimed.
    std::this_thread::sleep_for(5ms);
    EXPECT_EQ(protocol.cleanup_idle_streams(1ms, 1h), 1u);
    EXPECT_TRUE(protocol.is_stream_closed(1));
}

TEST(HTTP2ServerProtocol, CleanupIdleStreamsKeepsAnAgeBoundForIncompleteRequests) {
    using namespace std::chrono_literals;
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    open_post_stream_open(protocol, io, 1, "/upload"); // the request body never ends
    std::this_thread::sleep_for(5ms);
    make_window_update_frame(io, 1, 10); // activity on the stream does not extend an incomplete request
    drive(protocol, io);
    ASSERT_TRUE(protocol.ok());

    EXPECT_EQ(protocol.cleanup_idle_streams(/*max_idle=*/1h, /*max_incomplete=*/1ms), 1u);
    EXPECT_TRUE(protocol.is_stream_closed(1));
}

// The bound of a request not yet complete counts from its last frame, as the idle bound counts from the last progress
// (Huly QB-1248): a body still arriving keeps its stream past it, and a body that stops arriving -- an empty DATA brings
// nothing -- is reset once it has waited that long. It was an age: the first sweep past it reset an upload still arriving.
TEST(HTTP2ServerProtocol, CleanupIdleStreamsSparesAnIncompleteRequestWhoseBodyStillArrives) {
    using namespace std::chrono_literals;
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    open_post_stream_open(protocol, io, 1, "/upload");
    std::this_thread::sleep_for(5ms);                                    // the stream is older than the bound below
    push_frame(io, FrameType::DATA, 0, 1, std::vector<uint8_t>(1, 'a')); // a piece of its body
    drive(protocol, io);
    ASSERT_TRUE(protocol.ok());
    EXPECT_EQ(protocol.cleanup_idle_streams(/*max_idle=*/1h, /*max_incomplete=*/3ms), 0u) << "a body still arriving lost its stream";
    EXPECT_FALSE(protocol.is_stream_closed(1));

    std::this_thread::sleep_for(5ms);
    push_frame(io, FrameType::DATA, 0, 1, {}); // nothing more of it: an empty DATA brings nothing
    drive(protocol, io);
    ASSERT_TRUE(protocol.ok());
    EXPECT_EQ(protocol.cleanup_idle_streams(1h, 3ms), 1u) << "a body that stopped arriving kept its stream";
    EXPECT_TRUE(protocol.is_stream_closed(1));
    EXPECT_EQ(io.last_stream_error, ErrorCode::CANCEL);
}

// A stream WINDOW_UPDATE moves the clock of a stream whose request is dispatched -- the client reads its response -- and
// not of one whose request is not complete (Huly QB-1248): it acknowledges nothing of the request, and a peer must not
// keep an incomplete request alive by acknowledging the server's window.
TEST(HTTP2ServerProtocol, CleanupIdleStreamsAStreamWindowUpdateDoesNotSaveAnIncompleteRequest) {
    using namespace std::chrono_literals;
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    open_post_stream_open(protocol, io, 1, "/upload");
    push_frame(io, FrameType::DATA, 0, 1, std::vector<uint8_t>(1, 'a')); // a piece of its body
    drive(protocol, io);
    EXPECT_EQ(protocol.cleanup_idle_streams(/*max_idle=*/1h, /*max_incomplete=*/3ms), 0u) << "the sweep that sees the piece";
    for (int i = 0; i < 2; ++i) { // then the server's window acknowledged, and nothing of the body
        std::this_thread::sleep_for(2ms);
        make_window_update_frame(io, 1, 10);
        drive(protocol, io);
    }
    ASSERT_TRUE(protocol.ok());
    EXPECT_EQ(protocol.cleanup_idle_streams(1h, 3ms), 1u) << "a stream WINDOW_UPDATE saved an incomplete request";
    EXPECT_TRUE(protocol.is_stream_closed(1));
}

namespace {
/// The session's inactivity hook, counted (Huly QB-1248).
struct ProgressCountingHttp2FakeIO : Http2FakeIO {
    int request_progress = 0;

    void
    http2_request_progress() noexcept {
        ++request_progress;
    }
};
using ProgressCountingServerProtocol = qb::protocol::http2::ServerHttp2Protocol<ProgressCountingHttp2FakeIO>;
} // namespace

// The session's inactivity timeout restarts at what the client sends of a request (Huly QB-1248): its first HEADERS --
// the header block has the whole timeout from there, its CONTINUATION frames restart nothing -- and each DATA of a
// request not yet complete that brings octets of its body. An empty DATA restarts nothing -- the frame layer counts it
// among the frames that make no progress --, nor does the frame that completes the request (its dispatch does, in the
// session) or a frame that is no request's.
TEST(HTTP2ServerProtocol, TheInactivityTimeoutRestartsAtARequestsFirstHeadersAndAtEachDataOfItsBody) {
    ProgressCountingHttp2FakeIO    io;
    ProgressCountingServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_EQ(io.request_progress, 0) << "the handshake is no request";

    const auto block = encode_hpack_headers({{":method", "POST"}, {":scheme", "https"}, {":authority", "example.test"}, {":path", "/up"}});
    ASSERT_GE(block.size(), 3u);
    const auto third = static_cast<std::ptrdiff_t>(block.size() / 3);
    push_frame(io, FrameType::HEADERS, 0, 1, std::vector<uint8_t>(block.begin(), block.begin() + third));
    push_frame(io, FrameType::CONTINUATION, 0, 1, std::vector<uint8_t>(block.begin() + third, block.begin() + 2 * third));
    push_frame(io, FrameType::CONTINUATION, qb::protocol::http2::FLAG_END_HEADERS, 1,
               std::vector<uint8_t>(block.begin() + 2 * third, block.end()));
    drive(protocol, io);
    ASSERT_TRUE(protocol.ok());
    EXPECT_EQ(io.request_progress, 1) << "a header block in three frames: its first HEADERS, once";

    push_frame(io, FrameType::DATA, 0, 1, std::vector<uint8_t>(1, 'a'));
    push_frame(io, FrameType::DATA, 0, 1, std::vector<uint8_t>(1, 'b'));
    drive(protocol, io);
    EXPECT_EQ(io.request_progress, 3) << "each DATA of a request not yet complete";
    push_frame(io, FrameType::DATA, 0, 1, {});
    drive(protocol, io);
    EXPECT_EQ(io.request_progress, 3) << "an empty DATA, a frame that makes no progress";
    push_frame(io, FrameType::DATA, qb::protocol::http2::FLAG_END_STREAM, 1, std::vector<uint8_t>(1, 'c'));
    drive(protocol, io);
    EXPECT_EQ(io.request_progress, 3) << "the DATA that completes the request";
    EXPECT_EQ(io.request_count, 1);

    make_window_update_frame(io, 0, 10);
    drive(protocol, io);
    EXPECT_EQ(io.request_progress, 3) << "a WINDOW_UPDATE is no request's";

    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 3,
               encode_hpack_headers(default_request_headers("/next")));
    drive(protocol, io);
    EXPECT_EQ(io.request_progress, 4) << "a request in one HEADERS that ends it: its first HEADERS";
    EXPECT_EQ(io.request_count, 2);
}

// ---------------------------------------------------------------------------
// A response may finish while the request half remains open. DATA is still
// accepted on that half; only the declared content-length mismatch is an error.
// ---------------------------------------------------------------------------

TEST(HTTP2ServerProtocol, DataAfterEarlyResponseWithMismatchedContentLengthResetsProtocolError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // POST stays OPEN (declares clen but sends no body yet) so we can respond
    // while the read side is still open.
    open_post_stream_with_clen(protocol, io, 1, "/early-response", "100");
    ASSERT_TRUE(protocol.ok());

    // Server responds fully (END_STREAM sent) before the client body arrives.
    qb::http::Response response;
    response.status() = qb::http::status::OK;
    ASSERT_TRUE(protocol.send_response(1, response));

    const std::size_t rst_before = count_frames(io.output, FrameType::RST_STREAM);

    // The receive half is still open, so these four bytes are accepted first.
    // END_STREAM then exposes the 4 != 100 content-length mismatch.
    push_frame(io, FrameType::DATA, qb::protocol::http2::FLAG_END_STREAM, 1, {'l', 'a', 't', 'e'});
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());
    EXPECT_GT(count_frames(io.output, FrameType::RST_STREAM), rst_before);
    const auto reset_error = last_rst_stream_error(io.output, 1);
    ASSERT_TRUE(reset_error.has_value());
    EXPECT_EQ(*reset_error, ErrorCode::PROTOCOL_ERROR);
    EXPECT_EQ(io.goaway_count, 0);
}

TEST(HTTP2ServerProtocol, DataAfterBothStreamHalvesCloseResetsStreamClosed) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // END_STREAM on the request closes the receive half. Sending an empty
    // response closes the send half and lets the protocol reclaim stream 1.
    open_get_stream_end_stream(protocol, io, 1, "/closed");
    ASSERT_TRUE(protocol.ok());
    qb::http::Response response;
    response.status() = qb::http::status::NO_CONTENT;
    ASSERT_TRUE(protocol.send_response(1, response));
    ASSERT_TRUE(protocol.is_stream_closed(1));

    const auto rst_before = count_frames(io.output, FrameType::RST_STREAM);
    push_frame(io, FrameType::DATA, qb::protocol::http2::FLAG_END_STREAM, 1, {'x'});
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(count_frames(io.output, FrameType::RST_STREAM), rst_before + 1);
    const auto reset_error = last_rst_stream_error(io.output, 1);
    ASSERT_TRUE(reset_error.has_value());
    EXPECT_EQ(*reset_error, ErrorCode::STREAM_CLOSED);
    EXPECT_EQ(io.goaway_count, 0);
}

// ===========================================================================
// Extended protocol-internal coverage (socket-less, FakeIO-driven).
//
// These cases target the server error/edge frame paths that the happy-path
// suite above does not reach: the full SETTINGS apply matrix, GOAWAY receipt
// with server-pushed streams, connection/stream WINDOW_UPDATE overflow + the
// pending-flush loop, late/idle-stream frame handling, response-header
// validation on the send path, content-length reflow, and PRIORITY edges.
// ===========================================================================

namespace {

// GOAWAY wire payload: [last_stream_id:4][error_code:4][debug...].
[[nodiscard]] std::vector<uint8_t>
make_goaway_payload(uint32_t last_stream_id, ErrorCode error_code, const std::string &debug = {}) {
    // Sized once and written by index: no growth path for g++ 14's -Wfree-nonheap-object to misread.
    std::vector<uint8_t> p(8 + debug.size());
    const uint32_t       ec = static_cast<uint32_t>(error_code);
    p[0]                    = static_cast<uint8_t>((last_stream_id >> 24) & 0xFF);
    p[1]                    = static_cast<uint8_t>((last_stream_id >> 16) & 0xFF);
    p[2]                    = static_cast<uint8_t>((last_stream_id >> 8) & 0xFF);
    p[3]                    = static_cast<uint8_t>(last_stream_id & 0xFF);
    p[4]                    = static_cast<uint8_t>((ec >> 24) & 0xFF);
    p[5]                    = static_cast<uint8_t>((ec >> 16) & 0xFF);
    p[6]                    = static_cast<uint8_t>((ec >> 8) & 0xFF);
    p[7]                    = static_cast<uint8_t>(ec & 0xFF);
    std::copy(debug.begin(), debug.end(), p.begin() + 8);
    return p;
}

} // namespace

// ---------------------------------------------------------------------------
// SETTINGS apply matrix: every applied identifier branch in on(SettingsFrame).
// A single SETTINGS frame carrying HEADER_TABLE_SIZE, MAX_CONCURRENT_STREAMS,
// MAX_FRAME_SIZE, MAX_HEADER_LIST_SIZE and ENABLE_CONNECT_PROTOCOL exercises
// the corresponding switch arms; it is ACK'd as a whole.
// ---------------------------------------------------------------------------

TEST(HTTP2ServerProtocol, ClientSettingsAppliesHeaderTableAndFrameSizeMatrix) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    push_preface(io);
    drive(protocol, io); // server emits its initial SETTINGS

    const std::size_t ack_before = count_frames(io.output, FrameType::SETTINGS);
    push_frame(io, FrameType::SETTINGS, 0, 0,
               encode_settings_payload(
                   {{Http2SettingIdentifier::SETTINGS_HEADER_TABLE_SIZE, 8192},
                    {Http2SettingIdentifier::SETTINGS_MAX_CONCURRENT_STREAMS, 50},
                    {Http2SettingIdentifier::SETTINGS_MAX_FRAME_SIZE, 32768},
                    {Http2SettingIdentifier::SETTINGS_MAX_HEADER_LIST_SIZE, 4096},
                    {Http2SettingIdentifier::SETTINGS_ENABLE_CONNECT_PROTOCOL, 1}}));
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());
    EXPECT_GT(count_frames(io.output, FrameType::SETTINGS), ack_before); // ACK emitted
}

// Unknown SETTINGS identifier (id outside the known enum) MUST be ignored, and
// the frame is still ACK'd (default arm of the apply switch).
TEST(HTTP2ServerProtocol, ClientSettingsUnknownIdentifierIsIgnoredAndAcked) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    const std::size_t ack_before = count_frames(io.output, FrameType::SETTINGS);
    // Raw id 0xFF00 (reserved/unknown) with an arbitrary value.
    push_frame(io, FrameType::SETTINGS, 0, 0, make_settings_payload({{0xFF00u, 12345u}}));
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());
    EXPECT_GT(count_frames(io.output, FrameType::SETTINGS), ack_before);
}

// MAX_HEADER_LIST_SIZE advertised by the client is enforced on the send path:
// when the response's header list, counted uncompressed, exceeds it, the stream
// is reset with INTERNAL_ERROR before encoding (2/protocol/server.h:1403-1406).
TEST(HTTP2ServerProtocol, ResponseHeadersExceedingPeerMaxHeaderListSizeResetsStream) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    push_preface(io);
    // Tiny MAX_HEADER_LIST_SIZE forces the list-size guard to trip (Huly QB-1235).
    push_frame(io, FrameType::SETTINGS, 0, 0, encode_settings_payload({{Http2SettingIdentifier::SETTINGS_MAX_HEADER_LIST_SIZE, 1}}));
    drive(protocol, io);
    ASSERT_TRUE(protocol.ok());

    open_post_stream_open(protocol, io, 1, "/big-headers");
    ASSERT_TRUE(protocol.ok());

    qb::http::Response response;
    response.status() = qb::http::status::OK;
    response.add_header("x-large-header", std::string(512, 'a'));

    const std::size_t rst_before = count_frames(io.output, FrameType::RST_STREAM);
    EXPECT_FALSE(protocol.send_response(1, response));
    EXPECT_GT(count_frames(io.output, FrameType::RST_STREAM), rst_before);
    EXPECT_TRUE(protocol.ok()); // stream-level error, connection survives
}

// ---------------------------------------------------------------------------
// send_response: response content-length consistency on the send path.
// ---------------------------------------------------------------------------

// Declared content-length that does not match the body size is a stream error
// (2/protocol/server.h:1385-1388).
TEST(HTTP2ServerProtocol, ResponseDeclaredContentLengthMismatchIsStreamError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    open_post_stream_open(protocol, io, 1, "/cl-mismatch");
    ASSERT_TRUE(protocol.ok());

    qb::http::Response response;
    response.status() = qb::http::status::OK;
    response.add_header("content-length", "100"); // lie about the body length
    response.body() = std::string("short");

    EXPECT_FALSE(protocol.send_response(1, response));
    EXPECT_TRUE(protocol.ok());
}

// Two content-length response headers with conflicting values is a stream error
// (2/protocol/server.h:3427-3430).
TEST(HTTP2ServerProtocol, ResponseConflictingContentLengthHeadersIsStreamError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    open_post_stream_open(protocol, io, 1, "/cl-conflict");
    ASSERT_TRUE(protocol.ok());

    qb::http::Response response;
    response.status() = qb::http::status::OK;
    response.add_header("content-length", "5");
    response.add_header("content-length", "7"); // conflicting
    response.body() = std::string("hello");

    EXPECT_FALSE(protocol.send_response(1, response));
    EXPECT_TRUE(protocol.ok());
}

// A non-numeric content-length response header is rejected (2/protocol/server.h:3423-3426).
TEST(HTTP2ServerProtocol, ResponseInvalidContentLengthHeaderIsStreamError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    open_post_stream_open(protocol, io, 1, "/cl-bad");
    ASSERT_TRUE(protocol.ok());

    qb::http::Response response;
    response.status() = qb::http::status::OK;
    response.add_header("content-length", "not-a-number");

    EXPECT_FALSE(protocol.send_response(1, response));
    EXPECT_TRUE(protocol.ok());
}

// ---------------------------------------------------------------------------
// WINDOW_UPDATE overflow / flush paths.
// ---------------------------------------------------------------------------

// A connection-level WINDOW_UPDATE that would push the connection send window
// past 2^31-1 is a connection FLOW_CONTROL_ERROR (2/protocol/server.h:1190-1194).
TEST(HTTP2ServerProtocol, ConnectionWindowUpdateOverflowIsConnectionFlowControlError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // Connection send window starts at the default (65535). An increment near
    // the 2^31-1 limit overflows it.
    make_window_update_frame(io, 0, 0x7FFFFFFFu);
    drive(protocol, io);

    EXPECT_FALSE(protocol.ok());
    ASSERT_TRUE(protocol.get_last_error_code().has_value());
    EXPECT_EQ(*protocol.get_last_error_code(), ErrorCode::FLOW_CONTROL_ERROR);
}

// A connection WINDOW_UPDATE lets the streams that had data queued behind an
// exhausted connection window send: on(WindowUpdateFrame) for stream 0 serves
// them through resume_waiting_streams(), each found again by its id.
TEST(HTTP2ServerProtocol, ConnectionWindowUpdateFlushesPendingStreamData) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    // Large per-stream initial window so the STREAM window is not the limiter;
    // the connection-level window (fixed at the 65535 default) is what blocks.
    handshake_with_initial_window(protocol, io, 200000u);
    ASSERT_TRUE(protocol.ok());

    open_post_stream_open(protocol, io, 1, "/pending");
    ASSERT_TRUE(protocol.ok());

    // Exhaust the connection send window by responding with a body larger than
    // the 65535-byte default connection window. The tail queues as pending.
    qb::http::Response response;
    response.status() = qb::http::status::OK;
    response.body()   = std::string(70000, 'x');
    ASSERT_TRUE(protocol.send_response(1, response));

    const uint32_t sent_before = sum_data_bytes(io.output, 1);
    EXPECT_LT(sent_before, 70000u); // blocked by connection window

    // Grant connection window; the pending tail flushes.
    make_window_update_frame(io, 0, 100000u);
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());
    EXPECT_GT(sum_data_bytes(io.output, 1), sent_before);
}

// ---------------------------------------------------------------------------
// The last-stream-id of a GOAWAY a CLIENT sends is the highest SERVER-initiated
// stream -- a push -- the client processed (RFC 9113 §6.8). It says nothing about
// the client's own requests, which the client still expects answered. A NO_ERROR
// GOAWAY therefore closes only the pushes above that bound; every request stays
// (Huly QB-530; these two tests used to assert the inverse: requests above the
// bound closed, pushes closed with their parent). A push at or below it still
// reserved is cancelled: its HEADERS would open a stream, and "Receivers of a
// GOAWAY frame MUST NOT open additional streams" (Huly QB-1202).
// ---------------------------------------------------------------------------

namespace {
// Push-enabled handshake, requests 1 and 3 left OPEN, pushes 2 (on 1) and 4 (on 3).
void
open_requests_and_pushes(ServerProtocol &protocol, Http2FakeIO &io) {
    push_preface(io);
    push_frame(io, FrameType::SETTINGS, 0, 0, encode_settings_payload({{Http2SettingIdentifier::SETTINGS_ENABLE_PUSH, 1}}));
    drive(protocol, io);
    open_post_stream_open(protocol, io, 1, "/one");
    open_post_stream_open(protocol, io, 3, "/three");
    for (const auto &[parent, promised] : {std::pair<uint32_t, uint32_t>{1, 2}, std::pair<uint32_t, uint32_t>{3, 4}}) {
        qb::http::Request req{qb::io::uri{"https://example.test/asset-" + std::to_string(promised) + ".css"}};
        req.method() = qb::http::method::GET;
        ASSERT_FALSE(protocol.send_push_promise(parent, promised, std::move(req)).has_value());
    }
    ASSERT_TRUE(protocol.ok());
}
} // namespace

TEST(HTTP2ServerProtocol, ClientGoawayClosesOnlyPushesAboveItsLastStreamId) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    open_requests_and_pushes(protocol, io);
    const int stream_err_before = io.stream_error_count;

    // last_stream_id=2: the client processed push 2, never push 4.
    push_frame(io, FrameType::GOAWAY, 0, 0, make_goaway_payload(2, ErrorCode::NO_ERROR));
    drive(protocol, io);

    EXPECT_EQ(io.goaway_count, 1);
    EXPECT_TRUE(protocol.ok()) << "requests 1 and 3 are still to finish";
    EXPECT_EQ(io.stream_error_count - stream_err_before, 2) << "push 4, and push 2, which can no longer open";
    EXPECT_TRUE(protocol.is_stream_closed(4));
    EXPECT_FALSE(last_rst_stream_error(io.output, 4).has_value()) << "a push the client never processed is not reset";
    EXPECT_TRUE(protocol.is_stream_closed(2));
    EXPECT_EQ(last_rst_stream_error(io.output, 2), ErrorCode::CANCEL) << "a push the client may have processed is cancelled";
    EXPECT_FALSE(protocol.is_stream_closed(1));
    EXPECT_FALSE(protocol.is_stream_closed(3));
}

TEST(HTTP2ServerProtocol, ClientGoawayWithLastZeroClosesEveryPushButNoRequest) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    open_requests_and_pushes(protocol, io);
    const int stream_err_before = io.stream_error_count;

    push_frame(io, FrameType::GOAWAY, 0, 0, make_goaway_payload(0, ErrorCode::NO_ERROR));
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(io.stream_error_count - stream_err_before, 2) << "pushes 2 and 4";
    EXPECT_TRUE(protocol.is_stream_closed(2));
    EXPECT_TRUE(protocol.is_stream_closed(4));
    EXPECT_FALSE(protocol.is_stream_closed(1));
    EXPECT_FALSE(protocol.is_stream_closed(3));
}

// The witness of the ticket: no push at all, two accepted requests awaiting
// their responses, and a graceful GOAWAY(NO_ERROR, last=0). Both are answered;
// a new stream is refused; the connection closes once the last one is done.
TEST(HTTP2ServerProtocol, ClientGoawayLetsAcceptedRequestsFinishThenCloses) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    open_get_stream_end_stream(protocol, io, 1, "/a");
    open_get_stream_end_stream(protocol, io, 3, "/b");
    ASSERT_EQ(io.request_count, 2);

    push_frame(io, FrameType::GOAWAY, 0, 0, make_goaway_payload(0, ErrorCode::NO_ERROR));
    drive(protocol, io);
    ASSERT_TRUE(protocol.ok()) << "two requests are still to be answered";
    EXPECT_EQ(io.stream_error_count, 0);

    open_get_stream_end_stream(protocol, io, 5, "/late");
    EXPECT_EQ(last_rst_stream_error(io.output, 5), ErrorCode::REFUSED_STREAM) << "no new stream during the drain";
    EXPECT_EQ(io.request_count, 2);

    qb::http::Response response;
    response.status() = qb::http::status::NO_CONTENT;
    EXPECT_TRUE(protocol.send_response(1, response));
    EXPECT_TRUE(protocol.ok()) << "stream 3 is still to be answered";
    EXPECT_FALSE(protocol.send_response(3, response)) << "the last response completes the drain";
    EXPECT_TRUE(protocol.is_stream_closed(3));
    EXPECT_FALSE(protocol.ok());
    ASSERT_TRUE(protocol.get_last_error_code().has_value());
    EXPECT_EQ(*protocol.get_last_error_code(), ErrorCode::NO_ERROR);

    std::size_t headers_frames = 0;
    for (const auto &f : parse_emitted_frames(io.output)) {
        headers_frames += (f.type == FrameType::HEADERS && (f.stream_id == 1 || f.stream_id == 3)) ? 1u : 0u;
    }
    EXPECT_EQ(headers_frames, 2u) << "both responses were sent";
}

// GOAWAY(error) closes the OPEN client streams too, whatever its last-stream-id,
// dispatching a stream-error for each.
TEST(HTTP2ServerProtocol, GoAwayWithErrorClosesOpenClientStreams) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    open_post_stream_open(protocol, io, 1, "/low");
    open_post_stream_open(protocol, io, 3, "/high");
    ASSERT_TRUE(protocol.ok());

    const int stream_err_before = io.stream_error_count;
    push_frame(io, FrameType::GOAWAY, 0, 0, make_goaway_payload(1, ErrorCode::PROTOCOL_ERROR));
    drive(protocol, io);

    EXPECT_EQ(io.goaway_count, 1);
    EXPECT_EQ(io.stream_error_count - stream_err_before, 2) << "streams 1 and 3";
    EXPECT_FALSE(protocol.ok()); // error GOAWAY closes the connection
}

// ---------------------------------------------------------------------------
// SETTINGS_INITIAL_WINDOW_SIZE reflow that drives a stream window negative.
//
// This case used to assert a stream + connection FLOW_CONTROL_ERROR, mirroring what the server
// then did. That was a spec violation, and the assertion was describing the implementation rather
// than the protocol. RFC 9113 6.9.2 is explicit that the negative window is legal and must simply
// be tracked -- only EXCEEDING the maximum is a connection error -- and it works the very same
// scenario through as its example. The client half of this codebase already tracked it correctly;
// the server now matches.
// ---------------------------------------------------------------------------

TEST(HTTP2ServerProtocol, InitialWindowSizeReflowDrivingStreamWindowNegativeIsTracked) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    push_preface(io);
    // Start with a large initial window so the stream opens with a big send window.
    push_frame(io, FrameType::SETTINGS, 0, 0, encode_settings_payload({{Http2SettingIdentifier::SETTINGS_INITIAL_WINDOW_SIZE, 100000u}}));
    drive(protocol, io);
    ASSERT_TRUE(protocol.ok());

    open_post_stream_open(protocol, io, 1, "/reflow");
    ASSERT_TRUE(protocol.ok());

    // Consume most of the stream's send window by responding with a body.
    qb::http::Response response;
    response.status() = qb::http::status::OK;
    response.body()   = std::string(90000, 'x');
    ASSERT_TRUE(protocol.send_response(1, response));
    ASSERT_TRUE(protocol.ok());

    // Now the client shrinks INITIAL_WINDOW_SIZE to a tiny value: the delta is
    // strongly negative and drives stream 1's peer window below zero.
    push_frame(io, FrameType::SETTINGS, 0, 0, encode_settings_payload({{Http2SettingIdentifier::SETTINGS_INITIAL_WINDOW_SIZE, 1u}}));
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok()) << "a negative flow-control window is legal (RFC 9113 6.9.2): the connection "
                                  "must keep running and simply stop sending on that stream";
    EXPECT_FALSE(protocol.get_last_error_code().has_value()) << "no connection error may be raised for a negative window";
}

// ---------------------------------------------------------------------------
// DATA on an unknown lower-numbered stream -> RST_STREAM(
// STREAM_CLOSED) on the connection-receive-window path (qbm/http/src/qbm/http/2/protocol/server.h:490-498).
// ---------------------------------------------------------------------------

TEST(HTTP2ServerProtocol, DataOnUnknownLowerStreamIsResetClosed) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // Open stream 3 so the high-water mark is 3; stream 1 is then "old/unknown".
    open_get_stream_end_stream(protocol, io, 3, "/seed");
    ASSERT_TRUE(protocol.ok());

    const std::size_t rst_before = count_frames(io.output, FrameType::RST_STREAM);
    // DATA on stream 1 (<= the highest client id used, not in the map) -> RST_STREAM.
    push_frame(io, FrameType::DATA, 0, 1, {'x', 'y'});
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());
    EXPECT_GT(count_frames(io.output, FrameType::RST_STREAM), rst_before);
}

// DATA on an idle stream ABOVE the high-water mark is a connection PROTOCOL_ERROR
// (qbm/http/src/qbm/http/2/protocol/server.h:490-495).
TEST(HTTP2ServerProtocol, DataOnIdleHigherStreamIsConnectionProtocolError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    push_frame(io, FrameType::DATA, 0, 7, {'a'});
    drive(protocol, io);

    EXPECT_FALSE(protocol.ok());
    ASSERT_TRUE(protocol.get_last_error_code().has_value());
    EXPECT_EQ(*protocol.get_last_error_code(), ErrorCode::PROTOCOL_ERROR);
}

// ---------------------------------------------------------------------------
// PRIORITY frame referencing a not-yet-existing stream is silently ignored
// (no stream context to store into; 2/protocol/server.h:1309-1312 else arm).
// ---------------------------------------------------------------------------

TEST(HTTP2ServerProtocol, PriorityForUnknownStreamIsIgnored) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // PRIORITY payload: [exclusive+dep:4][weight:1] = 5 octets, for stream 9.
    push_frame(io, FrameType::PRIORITY, 0, 9, {0x00, 0x00, 0x00, 0x00, 0x0F});
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok()); // ignored, no error
    EXPECT_EQ(io.goaway_count, 0);
}

// ---------------------------------------------------------------------------
// WINDOW_UPDATE on a stream that is already CLOSED but with an increment that
// would overflow its window is a stream FLOW_CONTROL_ERROR (2/protocol/server.h:1216-1219);
// without overflow it is ignored.
// ---------------------------------------------------------------------------

TEST(HTTP2ServerProtocol, WindowUpdateOnClosedStreamWithoutOverflowIsIgnored) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // Fully complete stream 1 (request in + full response out -> CLOSED).
    open_get_stream_end_stream(protocol, io, 1, "/done");
    qb::http::Response response;
    response.status() = qb::http::status::OK;
    ASSERT_TRUE(protocol.send_response(1, response));

    const std::size_t rst_before = count_frames(io.output, FrameType::RST_STREAM);
    // Small increment on the closed stream: no overflow -> silently ignored.
    make_window_update_frame(io, 1, 10u);
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(count_frames(io.output, FrameType::RST_STREAM), rst_before);
}

// ---------------------------------------------------------------------------
// DoS guards: HTTP/2 Rapid Reset (CVE-2023-44487) and PING flood (CVE-2019-9512).
// Both must terminate the connection with GOAWAY(ENHANCE_YOUR_CALM) rather than
// amplify application work / grow the output pipe without bound.
// ---------------------------------------------------------------------------

TEST(HTTP2ServerProtocol, RapidResetFloodTriggersEnhanceYourCalmGoaway) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // HEADERS(END_STREAM) then an immediate RST_STREAM: each dispatches the request yet frees
    // the concurrency slot before it counts, so SETTINGS_MAX_CONCURRENT_STREAMS never bounds
    // the work. Past MAX_RAPID_RESETS, with resets outnumbering half the streams opened, the
    // server must GOAWAY(ENHANCE_YOUR_CALM).
    const std::vector<uint8_t> rst_cancel{0x00, 0x00, 0x00, 0x08}; // error_code = CANCEL (0x8)
    uint32_t                   sid = 1;
    for (int i = 0; i < 400 && io.goaway_count == 0; ++i, sid += 2) {
        const auto encoded = encode_hpack_headers(default_request_headers("/"));
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, sid, encoded);
        push_frame(io, FrameType::RST_STREAM, 0, sid, rst_cancel);
        drive(protocol, io);
    }

    EXPECT_EQ(io.goaway_count, 1);
    EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
}

TEST(HTTP2ServerProtocol, RapidResetSurvivesSynchronousResponsesThatEraseTheStream) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // The synchronous-response Rapid Reset shape: HEADERS(END_STREAM) dispatches the request; the
    // server answers IN-CALL via send_response, which completes AND ERASES the stream; the paired
    // RST_STREAM then arrives for a stream no longer resident. The guard must count the reset
    // anyway (it targets any non-idle stream id the server no longer has open, not only resident
    // ones): such a reset frees nothing and makes no progress, and only the guard bounds a client
    // that sends one beside each request (Huly QB-1282 keeps it counted when it comes young).
    const std::vector<uint8_t> rst_cancel{0x00, 0x00, 0x00, 0x08}; // error_code = CANCEL
    uint32_t                   sid = 1;
    for (int i = 0; i < 400 && io.goaway_count == 0; ++i, sid += 2) {
        const auto encoded = encode_hpack_headers(default_request_headers("/"));
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, sid, encoded);
        drive(protocol, io);

        qb::http::Response res;
        res.status() = qb::http::status::OK;
        protocol.send_response(sid, res); // completes + erases the stream before the RST arrives

        push_frame(io, FrameType::RST_STREAM, 0, sid, rst_cancel);
        drive(protocol, io);
    }

    EXPECT_EQ(io.goaway_count, 1);
    EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
}

TEST(HTTP2ServerProtocol, PingFloodTriggersEnhanceYourCalmGoaway) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // PING is exempt from HTTP/2 flow control; the flood of a peer that takes nothing -- the fake's
    // output is never drained -- must not grow the PONG output without bound. Once
    // MAX_QUEUED_CONTROL_REPLIES are queued the server GOAWAYs.
    const std::vector<uint8_t> ping_payload(8, 0x00);
    for (int i = 0; i < 1200 && io.goaway_count == 0; ++i) {
        push_frame(io, FrameType::PING, 0, 0, ping_payload);
        drive(protocol, io);
    }

    EXPECT_EQ(io.goaway_count, 1);
    EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
}

// Regression: a DATA frame on a stream the client already closed (END_STREAM) is rejected with
// RST_STREAM but keeps the connection alive — it must NOT forgive the queued control replies.
// Otherwise a peer interleaves such DATA frames with a PING flood to hold the count at zero and
// defeats the PING/SETTINGS flood guard (CVE-2019-9512/9515). No frame the client sends forgives
// them since the guard counts what the output holds (Huly QB-1270); the resets these DATA draw are
// written between the PONGs, and move the output without being counted with them.
TEST(HTTP2ServerProtocol, DataOnClosedStreamDoesNotForgiveControlReplyFloodBudget) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // Open stream 1 and close the client's send side (END_STREAM); no response is sent, so later
    // DATA on it is rejected (RST), not accepted.
    const auto encoded = encode_hpack_headers(default_request_headers("/"));
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1, encoded);
    drive(protocol, io);

    // Interleave DATA-on-closed-stream (RST, survives) with a PING flood. Pre-fix each DATA reset the
    // control-reply budget to 0 and the flood never tripped; post-fix the ping flood still GOAWAYs.
    // The reset each DATA draws is a reply the client solicits too: it is queued, and counted, with the
    // PONGs -- a thousand replies of both kinds, the handshake's SETTINGS ACK among them, and no more.
    // The first DATA is not of them: it resets stream 1 itself, a request in flight, which the Rapid
    // Reset guard counts (a reset the client provoked on a stream it opened).
    const std::vector<uint8_t> data_payload(4, 0x41);
    const std::vector<uint8_t> ping_payload(8, 0x00);
    for (int i = 0; i < 1200 && io.goaway_count == 0; ++i) {
        push_frame(io, FrameType::DATA, 0, 1, data_payload);
        push_frame(io, FrameType::PING, 0, 0, ping_payload);
        drive(protocol, io);
    }

    EXPECT_EQ(io.goaway_count, 1);
    EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
    EXPECT_EQ(solicited_reply_ends(io.output).size() + count_frames(io.output, FrameType::RST_STREAM), 1001u)
        << "a thousand replies still queued -- the handshake's SETTINGS ACK, the PONGs, the resets on the closed stream -- and the one "
           "reset that closed stream 1";
}

TEST(HTTP2ServerProtocol, ContinuationFloodTriggersEnhanceYourCalmGoaway) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // HEADERS without END_HEADERS opens a header block awaiting CONTINUATION.
    const auto encoded = encode_hpack_headers(default_request_headers("/"));
    push_frame(io, FrameType::HEADERS, 0 /* no END_HEADERS, no END_STREAM */, 1, encoded);
    drive(protocol, io);
    ASSERT_TRUE(protocol.ok());

    // Flood zero-length CONTINUATION frames that never set END_HEADERS: each adds 0 bytes, so the
    // 1 MB header-block byte cap never trips. Past MAX_CONTINUATION_FRAMES the server GOAWAYs.
    const std::vector<uint8_t> empty;
    for (int i = 0; i < 600 && io.goaway_count == 0; ++i) {
        push_frame(io, FrameType::CONTINUATION, 0 /* no END_HEADERS */, 1, empty);
        drive(protocol, io);
    }

    EXPECT_EQ(io.goaway_count, 1);
    EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
}

// ---------------------------------------------------------------------------
// RFC 9113 6.9.2 — lowering SETTINGS_INITIAL_WINDOW_SIZE after data has flowed drives a
// stream's send window NEGATIVE, and that is explicitly legal:
//
//   "A change to SETTINGS_INITIAL_WINDOW_SIZE can cause the available space in a flow-control
//    window to become negative. A sender MUST track the negative flow-control window and MUST NOT
//    send new flow-controlled frames until it receives WINDOW_UPDATE frames that cause the
//    flow-control window to become positive."
//
// Only a change that makes a window EXCEED the maximum is a connection error. The server used to
// RST_STREAM + GOAWAY(FLOW_CONTROL_ERROR) on the negative case, so any peer performing ordinary
// adaptive flow control — lowering its initial window mid-connection — had its connection killed,
// and a peer could trigger it deliberately with a single SETTINGS frame after one response body.
// The client side has always tracked it correctly; these cases pin the server to the same rule.
// ---------------------------------------------------------------------------

TEST(HTTP2ServerProtocol, LoweringInitialWindowBelowConsumedIsNotAnError) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    handshake_with_initial_window(protocol, io, 1000);
    ASSERT_TRUE(protocol.ok());

    open_post_stream_open(protocol, io, 1, "/adaptive");
    ASSERT_TRUE(protocol.ok());

    // Consume 600 of the 1000-octet stream window.
    qb::http::Response response;
    response.status() = qb::http::status::OK;
    response.body()   = std::string(600, 'a');
    ASSERT_TRUE(protocol.send_response(1, response));
    ASSERT_EQ(sum_data_bytes(io.output, 1), 600u);
    io.output.clear();

    // Peer lowers its initial window to 100: delta = 100 - 1000 = -900, so the stream's send
    // window goes 400 -> -500. Legal, and MUST be tracked rather than reported.
    push_frame(io, FrameType::SETTINGS, 0, 0, encode_settings_payload({{Http2SettingIdentifier::SETTINGS_INITIAL_WINDOW_SIZE, 100}}));
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok()) << "a negative flow-control window is legal per RFC 9113 6.9.2 — the "
                                  "connection must survive it";
    EXPECT_FALSE(frame_type_seen(io.output, FrameType::GOAWAY)) << "the server must not GOAWAY on a negative window";
    EXPECT_FALSE(frame_type_seen(io.output, FrameType::RST_STREAM)) << "the server must not RST the stream on a negative window";
}

TEST(HTTP2ServerProtocol, NegativeWindowBlocksSendsThenWindowUpdateResumesThem) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    handshake_with_initial_window(protocol, io, 1000);
    ASSERT_TRUE(protocol.ok());

    open_post_stream_open(protocol, io, 1, "/resume");
    ASSERT_TRUE(protocol.ok());

    std::string body;
    body.reserve(1600);
    for (std::size_t i = 0; i < 1600; ++i) {
        body.push_back(static_cast<char>('a' + (i % 26)));
    }

    qb::http::Response response;
    response.status() = qb::http::status::OK;
    response.body()   = body;
    ASSERT_TRUE(protocol.send_response(1, response));
    ASSERT_EQ(sum_data_bytes(io.output, 1), 1000u);
    EXPECT_EQ(data_payload_bytes(io.output, 1), body.substr(0, 1000));
    EXPECT_FALSE(data_end_stream_seen(io.output, 1));
    io.output.clear();

    // The initial send exhausted the 1000-byte window with a 600-byte suffix
    // still pending. Shrinking the initial window by 900 drives it to -900.
    push_frame(io, FrameType::SETTINGS, 0, 0, encode_settings_payload({{Http2SettingIdentifier::SETTINGS_INITIAL_WINDOW_SIZE, 100}}));
    drive(protocol, io);
    ASSERT_TRUE(protocol.ok());
    io.output.clear();

    // A WINDOW_UPDATE smaller than the deficit must not unblock the suffix.
    make_window_update_frame(io, 1, 800);
    drive(protocol, io);
    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(sum_data_bytes(io.output, 1), 0u) << "still negative — nothing may be sent";

    // Credit exactly enough to cross zero with 600 bytes available. The queued
    // suffix must resume byte-for-byte and carry the only END_STREAM.
    io.output.clear();
    make_window_update_frame(io, 1, 700);
    drive(protocol, io);
    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(sum_data_bytes(io.output, 1), 600u);
    EXPECT_EQ(data_payload_bytes(io.output, 1), body.substr(1000));
    EXPECT_TRUE(data_end_stream_seen(io.output, 1));
}

// ===========================================================================
// A request over the server's body cap is ANSWERED on its stream (Huly QB-168): 413 with END_STREAM,
// then RST_STREAM(NO_ERROR) -- a complete response before the request is complete, which asks the client
// to stop sending without an error (RFC 9113 §8.1). It used to be reset with ENHANCE_YOUR_CALM against
// the HTTP/1.1 constant. The cap is the server's `max_body_size()`, read through the session's hook
// (`http_request_limits()`, Huly QB-94).
// ===========================================================================

namespace {

/// The session's request-limits hook, set by the test.
struct CappedHttp2FakeIO : Http2FakeIO {
    qb::http::request_limits limits;

    [[nodiscard]] qb::http::request_limits const &
    http_request_limits() const noexcept {
        return limits;
    }
};
using CappedServerProtocol = qb::protocol::http2::ServerHttp2Protocol<CappedHttp2FakeIO>;

void
open_capped_post(CappedServerProtocol &protocol, CappedHttp2FakeIO &io, uint32_t stream_id, std::optional<std::size_t> content_length) {
    std::vector<qb::protocol::hpack::HeaderField> headers{
        {":method", "POST"}, {":scheme", "https"}, {":authority", "example.test"}, {":path", "/upload"}
    };
    if (content_length)
        headers.push_back({"content-length", std::to_string(*content_length)});
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS, stream_id, encode_hpack_headers(headers));
    drive(protocol, io);
}

/// The stream's one answer must be a 413 header block that ends it, followed by RST_STREAM(NO_ERROR).
void
expect_refused_413(const qb::allocator::pipe<char> &output, uint32_t stream_id) {
    const auto blocks = emitted_header_blocks(output, stream_id);
    ASSERT_EQ(blocks.size(), 1u) << "the refused request is answered with one header block";
    EXPECT_EQ(blocks.front().value(":status"), "413");
    EXPECT_NE(blocks.front().flags & qb::protocol::http2::FLAG_END_STREAM, 0) << "the 413 is the whole response";
    EXPECT_EQ(sum_data_bytes(output, stream_id), 0u);
    const auto rst = last_rst_stream_error(output, stream_id);
    ASSERT_TRUE(rst.has_value()) << "the client is asked to stop sending";
    EXPECT_EQ(*rst, ErrorCode::NO_ERROR);
}

} // namespace

TEST(HTTP2ServerProtocol, ABodyOverTheServerCapIsAnswered413ThenNoErrorReset) {
    CappedHttp2FakeIO    io;
    CappedServerProtocol protocol(io);
    io.limits.max_body_size = 8;
    do_handshake(protocol, io);

    open_capped_post(protocol, io, 1, std::nullopt);
    push_frame(io, FrameType::DATA, 0, 1, {'0', '1', '2', '3', '4', '5', '6', '7'}); // at the cap: accepted
    drive(protocol, io);
    EXPECT_TRUE(emitted_header_blocks(io.output, 1).empty()) << "8 bytes of 8: not yet";
    push_frame(io, FrameType::DATA, 0, 1, {'8'}); // the ninth byte
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok()) << "a stream is refused, not the connection";
    EXPECT_EQ(io.request_count, 0) << "a refused request is never routed";
    EXPECT_EQ(io.stream_error_count, 0) << "a NO_ERROR reset is not a stream error";
    expect_refused_413(io.output, 1);

    // What the client still had in flight for the stream is dropped, and the connection serves the next one.
    push_frame(io, FrameType::DATA, qb::protocol::http2::FLAG_END_STREAM, 1, {'9'});
    open_capped_post(protocol, io, 3, 4);
    push_frame(io, FrameType::DATA, qb::protocol::http2::FLAG_END_STREAM, 3, {'a', 'b', 'c', 'd'});
    drive(protocol, io);
    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(io.request_count, 1);
    EXPECT_EQ(io.last_request_stream_id, 3u);
}

// A declared content-length over the cap is answered before a byte of the body is read.
TEST(HTTP2ServerProtocol, AContentLengthOverTheServerCapIsAnswered413BeforeTheBody) {
    CappedHttp2FakeIO    io;
    CappedServerProtocol protocol(io);
    io.limits.max_body_size = 8;
    do_handshake(protocol, io);

    open_capped_post(protocol, io, 1, 8); // at the cap: the stream stays open, awaiting its body
    EXPECT_TRUE(emitted_header_blocks(io.output, 1).empty());
    open_capped_post(protocol, io, 3, 9);

    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(io.request_count, 0);
    EXPECT_EQ(io.stream_error_count, 0);
    expect_refused_413(io.output, 3);
    EXPECT_FALSE(last_rst_stream_error(io.output, 1).has_value()) << "the request at the cap is untouched";
}

// A request keeps the limits it began under, its body's and its trailers': a change applies to the requests that follow
// (Huly QB-1437). A body accepted on its declared length was refused half read.
TEST(HTTP2ServerProtocol, ARequestKeepsTheLimitsItBeganUnder) {
    CappedHttp2FakeIO    io;
    CappedServerProtocol protocol(io);
    io.limits.max_body_size = 8;
    do_handshake(protocol, io);

    open_capped_post(protocol, io, 1, 8);
    io.limits.max_body_size           = 4;
    io.limits.max_header_value_length = 1;
    push_frame(io, FrameType::DATA, 0, 1, {'0', '1', '2', '3', '4', '5', '6', '7'});
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1,
               encode_hpack_headers({{"x-check", "sum"}}));
    drive(protocol, io);
    EXPECT_EQ(io.request_count, 1) << "accepted on its declared length, refused half read";
    EXPECT_FALSE(last_rst_stream_error(io.output, 1).has_value());

    open_capped_post(protocol, io, 3, 5); // the next one, under the new limits
    EXPECT_EQ(io.request_count, 1);
    EXPECT_FALSE(emitted_header_blocks(io.output, 3).empty());
}

// The request begins at its first HEADERS frame, whatever CONTINUATION ends its header block (Huly QB-1437).
TEST(HTTP2ServerProtocol, ARequestBeginsAtItsFirstHeadersFrame) {
    CappedHttp2FakeIO    io;
    CappedServerProtocol protocol(io);
    io.limits.max_body_size = 8;
    do_handshake(protocol, io);

    const auto block = encode_hpack_headers(
        {{":method", "POST"}, {":scheme", "https"}, {":authority", "example.test"}, {":path", "/upload"}, {"content-length", "8"}});
    const auto half = block.begin() + static_cast<std::ptrdiff_t>(block.size() / 2);
    push_frame(io, FrameType::HEADERS, 0, 1, {block.begin(), half});
    drive(protocol, io);
    io.limits.max_body_size = 4;
    push_frame(io, FrameType::CONTINUATION, qb::protocol::http2::FLAG_END_HEADERS, 1, {half, block.end()});
    push_frame(io, FrameType::DATA, qb::protocol::http2::FLAG_END_STREAM, 1, {'0', '1', '2', '3', '4', '5', '6', '7'});
    drive(protocol, io);
    EXPECT_EQ(io.request_count, 1) << "judged under limits set after it began";
    EXPECT_FALSE(last_rst_stream_error(io.output, 1).has_value());
}

// The cap is the server's: read live, so the next request is judged under a new value; 0 means none.
TEST(HTTP2ServerProtocol, TheServerCapIsReadLiveAndZeroMeansNone) {
    CappedHttp2FakeIO    io;
    CappedServerProtocol protocol(io);
    io.limits.max_body_size = 0;
    do_handshake(protocol, io);

    open_capped_post(protocol, io, 1, qb::http::protocol_limits::MAX_BODY_SIZE + 1);
    EXPECT_TRUE(emitted_header_blocks(io.output, 1).empty()) << "no cap: past the default constant is accepted";

    io.limits.max_body_size = 4;
    open_capped_post(protocol, io, 3, 5);
    expect_refused_413(io.output, 3);
}

// ===========================================================================
// The server's request limits on HTTP/2 (Huly QB-94), each in both polarities: a request exactly at a
// limit is routed, one over is answered on its stream -- 414 for `:path`, 431 for a field name, a field
// value or a section's field count -- then RST_STREAM(NO_ERROR), the connection going on. HTTP/2 had no
// such limits but the 1 MiB HPACK header list, which stays. A malformed field stays the stream error it is.
// ===========================================================================

namespace {

/// A request on @p stream_id: GET @p path with @p fields after the pseudo-headers, ending the stream.
void
open_limited_get(CappedServerProtocol &protocol, CappedHttp2FakeIO &io, uint32_t stream_id, std::string const &path,
                 std::vector<qb::protocol::hpack::HeaderField> const &fields = {}) {
    std::vector<qb::protocol::hpack::HeaderField> headers{
        {":method", "GET"}, {":scheme", "https"}, {":authority", "example.test"}, {":path", path}
    };
    headers.insert(headers.end(), fields.begin(), fields.end());
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, stream_id,
               encode_hpack_headers(headers));
    drive(protocol, io);
}

/// The stream's one answer is a @p status header block that ends it (RST_STREAM(NO_ERROR) follows while the
/// request is still open, refuse_request()).
void
expect_refused_with(const qb::allocator::pipe<char> &output, uint32_t stream_id, std::string const &status) {
    const auto blocks = emitted_header_blocks(output, stream_id);
    ASSERT_EQ(blocks.size(), 1u) << "the refused request is answered with one header block";
    EXPECT_EQ(blocks.front().value(":status"), status);
    EXPECT_NE(blocks.front().flags & qb::protocol::http2::FLAG_END_STREAM, 0) << "the answer is the whole response";
    EXPECT_EQ(sum_data_bytes(output, stream_id), 0u);
}

} // namespace

TEST(HTTP2ServerProtocol, ThePathLimitIsAnswered414OnTheStream) {
    CappedHttp2FakeIO    io;
    CappedServerProtocol protocol(io);
    io.limits.max_url_length = 16;
    do_handshake(protocol, io);

    open_limited_get(protocol, io, 1, "/" + std::string(15, 'a'));
    EXPECT_EQ(io.request_count, 1) << "a :path of exactly 16 bytes is routed";
    EXPECT_TRUE(emitted_header_blocks(io.output, 1).empty());

    open_limited_get(protocol, io, 3, "/" + std::string(16, 'a'));
    EXPECT_TRUE(protocol.ok()) << "a stream is refused, not the connection";
    EXPECT_EQ(io.request_count, 1);
    EXPECT_EQ(io.stream_error_count, 0);
    expect_refused_with(io.output, 3, "414");
}

TEST(HTTP2ServerProtocol, TheFieldLimitsAreAnswered431OnTheStream) {
    CappedHttp2FakeIO    io;
    CappedServerProtocol protocol(io);
    io.limits.max_header_name_length  = 8;
    io.limits.max_header_value_length = 8;
    io.limits.max_headers_count       = 2;
    do_handshake(protocol, io);

    open_limited_get(protocol, io, 1, "/", {{"x-abcdef", "12345678"}, {"x-b", "2"}});
    EXPECT_EQ(io.request_count, 1) << "a name and a value of exactly 8 bytes, 2 fields: routed";

    open_limited_get(protocol, io, 3, "/", {{"x-abcdefg", "1"}});
    expect_refused_with(io.output, 3, "431");
    open_limited_get(protocol, io, 5, "/", {{"x-v", "123456789"}});
    expect_refused_with(io.output, 5, "431");
    open_limited_get(protocol, io, 7, "/", {{"x-a", "1"}, {"x-b", "2"}, {"x-c", "3"}});
    expect_refused_with(io.output, 7, "431");

    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(io.request_count, 1) << "a refused request is never routed";
    EXPECT_EQ(io.stream_error_count, 0) << "an answered refusal is not a stream error";
    for (uint32_t sid : {3u, 5u, 7u}) {
        const auto rst = last_rst_stream_error(io.output, sid);
        EXPECT_TRUE(!rst.has_value() || *rst == ErrorCode::NO_ERROR) << "stream " << sid;
    }

    open_limited_get(protocol, io, 9, "/after");
    EXPECT_EQ(io.request_count, 2) << "the connection serves the next request";
}

// The trailer section is held to the same field limits, its count its own.
TEST(HTTP2ServerProtocol, ATrailerSectionOverTheFieldLimitsIsAnswered431) {
    CappedHttp2FakeIO    io;
    CappedServerProtocol protocol(io);
    io.limits.max_headers_count = 2;
    do_handshake(protocol, io);

    open_capped_post(protocol, io, 1, std::nullopt); // no field: the header section is well under
    push_frame(io, FrameType::DATA, 0, 1, {'a', 'b', 'c'});
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1,
               encode_hpack_headers({{"x-a", "1"}, {"x-b", "2"}, {"x-c", "3"}}));
    drive(protocol, io);

    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(io.request_count, 0);
    EXPECT_EQ(io.stream_error_count, 0);
    expect_refused_with(io.output, 1, "431");

    open_capped_post(protocol, io, 3, std::nullopt);
    push_frame(io, FrameType::DATA, 0, 3, {'a'});
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 3,
               encode_hpack_headers({{"x-a", "1"}, {"x-b", "2"}}));
    drive(protocol, io);
    EXPECT_EQ(io.request_count, 1) << "2 trailer fields are at the limit";
}

// A field that is malformed AND over a limit is a malformed field: the stream error, never a 431.
TEST(HTTP2ServerProtocol, AMalformedFieldOverTheLimitsStaysAStreamError) {
    CappedHttp2FakeIO    io;
    CappedServerProtocol protocol(io);
    io.limits.max_header_name_length = 4;
    do_handshake(protocol, io);

    open_limited_get(protocol, io, 1, "/", {{"X-Upper-Case", "1"}});
    EXPECT_EQ(io.request_count, 0);
    EXPECT_EQ(io.stream_error_count, 1) << "an uppercase name is malformed (RFC 9113 section 8.2.1)";
    EXPECT_TRUE(emitted_header_blocks(io.output, 1).empty()) << "a malformed request is not answered";

    io.limits.max_header_name_length  = 64;
    io.limits.max_header_value_length = 4;
    open_limited_get(protocol, io, 3, "/", {{"host", "evil.test"}});
    EXPECT_EQ(io.request_count, 0);
    EXPECT_EQ(io.stream_error_count, 2) << "a host naming another authority is malformed, however long (Huly QB-1189)";
    EXPECT_EQ(io.last_stream_error, ErrorCode::PROTOCOL_ERROR);
    EXPECT_TRUE(emitted_header_blocks(io.output, 3).empty()) << "a malformed request is not answered";

    // The host that names :authority is a field like any other: over the value limit, the request is answered 431.
    open_limited_get(protocol, io, 5, "/", {{"host", "example.test"}});
    EXPECT_EQ(io.request_count, 0);
    EXPECT_EQ(io.stream_error_count, 2) << "a well-formed host over the limit is no stream error";
    expect_refused_with(io.output, 5, "431");

    // A host naming another authority after a field over the value limit: the malformed field, never a 431.
    open_limited_get(protocol, io, 7, "/", {{"x-v", "123456789"}, {"host", "evil.test"}});
    EXPECT_EQ(io.request_count, 0);
    EXPECT_EQ(io.stream_error_count, 3) << "the malformed host, after an over-limit field";
    EXPECT_EQ(io.last_stream_error, ErrorCode::PROTOCOL_ERROR);
    EXPECT_TRUE(emitted_header_blocks(io.output, 7).empty()) << "a malformed request is not answered";

    // A host naming another authority beside a :path over the target limit: the malformed field, never a 414.
    io.limits.max_header_value_length = 64;
    io.limits.max_url_length          = 8;
    open_limited_get(protocol, io, 9, "/" + std::string(16, 'a'), {{"host", "evil.test"}});
    EXPECT_EQ(io.request_count, 0);
    EXPECT_EQ(io.stream_error_count, 4) << "the malformed host, before the 414";
    EXPECT_EQ(io.last_stream_error, ErrorCode::PROTOCOL_ERROR);
    EXPECT_TRUE(emitted_header_blocks(io.output, 9).empty()) << "a malformed request is not answered";
}

namespace {

/// Request limits of one kind tightened, the others left as they are: the name, the value, the field count, the target,
/// the body.
struct TightLimits {
    std::size_t name = 0, value = 0, count = 0, url = 0, body = 0;

    void
    apply(qb::http::request_limits &limits) const {
        if (name)
            limits.max_header_name_length = name;
        if (value)
            limits.max_header_value_length = value;
        if (count)
            limits.max_headers_count = count;
        if (url)
            limits.max_url_length = url;
        if (body)
            limits.max_body_size = body;
    }
};

/// A malformed request shape beside a limit: its limits, its :path, its regular fields, whether its HEADERS end the stream.
struct MalformedBesideALimit {
    std::string                                   label;
    TightLimits                                   limits;
    std::string                                   path;
    std::vector<qb::protocol::hpack::HeaderField> fields;
    bool                                          end_stream   = true;
    bool                                          continuation = false; ///< the block split over HEADERS and CONTINUATION
};

} // namespace

// A HEADERS block that ends the stream ends the request with no body: a `content-length` that declares one makes it
// malformed (RFC 9113 section 8.1.1), beside every limit, in both orders, and when the `content-length` field is itself
// the one over a limit -- a stream error, never a 431 or a 414 (Huly QB-1197: the length was judged after those
// answers, and a `content-length` over the limits was skipped unread). So is a `content-length` that is no number, or
// that contradicts another, over the limits. A `content-length: 0` beside a limit, and a `content-length: 5` whose body
// may still come, are well-formed: answered 431.
TEST(HTTP2ServerProtocol, AContentLengthBesideTheLimitsIsJudgedFirst) {
    const std::string                        over_value(9, 'v'); // over a value limit of 8
    const std::string                        over_name(17, 'n'); // over a name limit of 16
    const std::string                        long_path(16, 'p'); // "/" + 16 over a target limit of 8
    const std::vector<MalformedBesideALimit> shapes{
        {"value, before", {.value = 8}, "/", {{"content-length", "5"}, {"x-v", over_value}}},
        {"value, after", {.value = 8}, "/", {{"x-v", over_value}, {"content-length", "5"}}},
        {"name, before", {.name = 16}, "/", {{"content-length", "5"}, {over_name, "1"}}},
        {"name, after", {.name = 16}, "/", {{over_name, "1"}, {"content-length", "5"}}},
        {"count, before", {.count = 2}, "/", {{"content-length", "5"}, {"x-a", "1"}, {"x-b", "2"}}},
        {"count, the content-length past it", {.count = 2}, "/", {{"x-a", "1"}, {"x-b", "2"}, {"content-length", "5"}}},
        {"target", {.url = 8}, "/" + long_path, {{"content-length", "5"}}},
        {"the content-length over the value limit", {.value = 4}, "/", {{"content-length", "00005"}}},
        {"the content-length over the name limit", {.name = 8}, "/", {{"content-length", "5"}}},
        {"no number, past the count", {.count = 2}, "/", {{"x-a", "1"}, {"x-b", "2"}, {"content-length", "abc"}}, false},
        {"two lengths, the second past the count", {.count = 2}, "/", {{"content-length", "5"}, {"x-a", "1"}, {"content-length", "6"}}, false},
        {"value, over CONTINUATION", {.value = 8}, "/", {{"x-v", over_value}, {"content-length", "5"}}, true, true},
        {"target, over CONTINUATION", {.url = 8}, "/" + long_path, {{"content-length", "5"}}, true, true},
        {"a length over the body limit (a control: malformed first already)", {.body = 16}, "/", {{"content-length", "64"}}},
    };
    for (const auto &shape : shapes) {
        SCOPED_TRACE(shape.label);
        CappedHttp2FakeIO    io;
        CappedServerProtocol protocol(io);
        shape.limits.apply(io.limits);
        do_handshake(protocol, io);
        std::vector<qb::protocol::hpack::HeaderField> headers{
            {":method", "POST"}, {":scheme", "https"}, {":authority", "example.test"}, {":path", shape.path}
        };
        headers.insert(headers.end(), shape.fields.begin(), shape.fields.end());
        const auto    block = encode_hpack_headers(headers);
        const uint8_t end   = shape.end_stream ? qb::protocol::http2::FLAG_END_STREAM : 0;
        if (shape.continuation) {
            // END_STREAM on the HEADERS frame, END_HEADERS on the CONTINUATION that completes the block (RFC 9113 6.10).
            const auto half = block.size() / 2;
            push_frame(io, FrameType::HEADERS, end, 1, std::vector<uint8_t>(block.begin(), block.begin() + half));
            push_frame(io, FrameType::CONTINUATION, qb::protocol::http2::FLAG_END_HEADERS, 1,
                       std::vector<uint8_t>(block.begin() + half, block.end()));
        } else {
            push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | end, 1, block);
        }
        drive(protocol, io);
        EXPECT_TRUE(protocol.ok()) << "a stream error, not the connection";
        EXPECT_EQ(io.request_count, 0);
        EXPECT_EQ(io.stream_error_count, 1) << "a malformed request is a stream error";
        EXPECT_EQ(io.last_stream_error, ErrorCode::PROTOCOL_ERROR);
        EXPECT_EQ(last_rst_stream_error(io.output, 1), ErrorCode::PROTOCOL_ERROR) << "the reset on the wire";
        EXPECT_TRUE(emitted_header_blocks(io.output, 1).empty()) << "a malformed request is not answered";
    }

    // Well-formed beside the limits: answered -- a `content-length` over a limit itself included, kept and judged.
    CappedHttp2FakeIO    io;
    CappedServerProtocol protocol(io);
    io.limits.max_header_value_length = 8;
    do_handshake(protocol, io);
    open_limited_get(protocol, io, 1, "/", {{"content-length", "0"}, {"x-v", over_value}});
    expect_refused_with(io.output, 1, "431");
    open_limited_get(protocol, io, 3, "/", {{"content-length", "000000000"}});
    expect_refused_with(io.output, 3, "431");
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS, 5,
               encode_hpack_headers(
                   {{":method", "POST"},
                    {":scheme", "https"},
                    {":authority", "example.test"},
                    {":path", "/upload"},
                    {"content-length", "000000005"}}));
    drive(protocol, io);
    expect_refused_with(io.output, 5, "431");
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS, 7,
               encode_hpack_headers(
                   {{":method", "POST"},
                    {":scheme", "https"},
                    {":authority", "example.test"},
                    {":path", "/upload"},
                    {"content-length", "5"},
                    {"x-v", over_value}}));
    drive(protocol, io);
    expect_refused_with(io.output, 7, "431");
    EXPECT_EQ(io.stream_error_count, 0) << "an answered refusal is not a stream error";
    EXPECT_EQ(io.request_count, 0);
}

// A trailer section's field that a trailer section must not carry (qb::http::detail::is_forbidden_trailer_field) is a
// malformed request beside every limit -- the field itself over the value or the name limit, or past the count --,
// judged before the limits as on HTTP/3 since Huly QB-1197; so is a trailer section that ends a body its
// `content-length` contradicts. HTTP/2 judged both first already: these pin the order.
TEST(HTTP2ServerProtocol, AForbiddenTrailerFieldBesideTheLimitsIsAStreamError) {
    for (const std::string name : {"host", "te", "proxy-authorization", "proxy-authenticate", "trailer", "content-length", "http2-settings"}) {
        const std::vector<std::pair<TightLimits, std::vector<qb::protocol::hpack::HeaderField>>> shapes{
            {{.value = 4}, {{name, "trailers"}}},
            {{.name = 1}, {{name, "1"}}},
            {{.count = 2}, {{"x-a", "1"}, {"x-b", "2"}, {name, "1"}}},
            {{.value = 4}, {{"x-v", "12345"}, {name, "1"}}},
        };
        for (std::size_t i = 0; i < shapes.size(); ++i) {
            SCOPED_TRACE(name + " shape " + std::to_string(i));
            CappedHttp2FakeIO    io;
            CappedServerProtocol protocol(io);
            shapes[i].first.apply(io.limits);
            do_handshake(protocol, io);
            open_capped_post(protocol, io, 1, std::nullopt);
            push_frame(io, FrameType::DATA, 0, 1, {'a', 'b', 'c'});
            push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1,
                       encode_hpack_headers(shapes[i].second));
            drive(protocol, io);
            EXPECT_TRUE(protocol.ok());
            EXPECT_EQ(io.request_count, 0);
            EXPECT_EQ(io.stream_error_count, 1);
            EXPECT_EQ(io.last_stream_error, ErrorCode::PROTOCOL_ERROR);
            EXPECT_EQ(last_rst_stream_error(io.output, 1), ErrorCode::PROTOCOL_ERROR);
            EXPECT_TRUE(emitted_header_blocks(io.output, 1).empty()) << "a malformed request is not answered";
        }
    }
    // content-length: 5, three bytes of body, then a trailer section over each limit.
    for (const auto &[tight, trailers] : std::vector<std::pair<TightLimits, std::vector<qb::protocol::hpack::HeaderField>>>{
             {{.value = 4}, {{"x-v", "12345"}}},
             {{.name = 15}, {{"x-abcdefghijklmn", "1"}}}, // content-length's own name is within it
             {{.count = 2}, {{"x-a", "1"}, {"x-b", "2"}, {"x-c", "3"}}},
         }) {
        SCOPED_TRACE(trailers.back().name);
        CappedHttp2FakeIO    io;
        CappedServerProtocol protocol(io);
        tight.apply(io.limits);
        do_handshake(protocol, io);
        open_capped_post(protocol, io, 1, std::size_t{5});
        push_frame(io, FrameType::DATA, 0, 1, {'a', 'b', 'c'});
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1,
                   encode_hpack_headers(trailers));
        drive(protocol, io);
        EXPECT_EQ(io.request_count, 0);
        EXPECT_EQ(io.stream_error_count, 1);
        EXPECT_EQ(last_rst_stream_error(io.output, 1), ErrorCode::PROTOCOL_ERROR);
        EXPECT_TRUE(emitted_header_blocks(io.output, 1).empty()) << "a malformed request is not answered";
    }
    // The control: a trailer section over the count after a body its content-length declares is answered 431.
    CappedHttp2FakeIO    io;
    CappedServerProtocol protocol(io);
    io.limits.max_headers_count = 2;
    do_handshake(protocol, io);
    open_capped_post(protocol, io, 1, std::size_t{3});
    push_frame(io, FrameType::DATA, 0, 1, {'a', 'b', 'c'});
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1,
               encode_hpack_headers({{"x-a", "1"}, {"x-b", "2"}, {"x-c", "3"}}));
    drive(protocol, io);
    EXPECT_EQ(io.stream_error_count, 0);
    expect_refused_with(io.output, 1, "431");
}

// A body past its declared content-length is malformed (RFC 9113 section 8.1.1) whatever the body limit: a DATA frame
// that passes both is a stream error, never a 413 -- it was answered 413, the limit checked first (Huly QB-1197). A body
// past the limit with no declared length is answered 413.
TEST(HTTP2ServerProtocol, ABodyPastItsContentLengthIsMalformedBesideTheBodyLimit) {
    for (const std::vector<std::size_t> &frames :
         {std::vector<std::size_t>{17}, std::vector<std::size_t>{5, 12}, std::vector<std::size_t>{6}}) {
        SCOPED_TRACE(frames.size() == 1 ? std::to_string(frames.front()) : "5 then 12");
        CappedHttp2FakeIO    io;
        CappedServerProtocol protocol(io);
        io.limits.max_body_size = 16;
        do_handshake(protocol, io);
        open_capped_post(protocol, io, 1, std::size_t{5});
        for (const auto n : frames)
            push_frame(io, FrameType::DATA, 0, 1, std::vector<uint8_t>(n, 'x'));
        drive(protocol, io);
        EXPECT_TRUE(protocol.ok());
        EXPECT_EQ(io.request_count, 0);
        EXPECT_EQ(last_rst_stream_error(io.output, 1), ErrorCode::PROTOCOL_ERROR);
        EXPECT_TRUE(emitted_header_blocks(io.output, 1).empty()) << "a malformed request is not answered 413";
    }
    CappedHttp2FakeIO    io;
    CappedServerProtocol protocol(io);
    io.limits.max_body_size = 16;
    do_handshake(protocol, io);
    open_capped_post(protocol, io, 1, std::nullopt);
    push_frame(io, FrameType::DATA, 0, 1, std::vector<uint8_t>(17, 'x'));
    drive(protocol, io);
    expect_refused_413(io.output, 1);

    // A reset overrun gives its connection credit back, as the 413 does: three overruns of 12000 bytes pass half the
    // connection window, and a connection WINDOW_UPDATE follows -- the next upload is not starved.
    CappedHttp2FakeIO    flow;
    CappedServerProtocol server(flow);
    flow.limits.max_body_size = 16;
    do_handshake(server, flow);
    const std::size_t before = flow.output.size();
    for (uint32_t sid : {1u, 3u, 5u}) {
        open_capped_post(server, flow, sid, std::size_t{1});
        push_frame(flow, FrameType::DATA, 0, sid, std::vector<uint8_t>(12000, 'x'));
        drive(server, flow);
        EXPECT_EQ(last_rst_stream_error(flow.output, sid), ErrorCode::PROTOCOL_ERROR) << sid;
    }
    bool connection_update = false;
    for (const auto &f : parse_emitted_frames(flow.output)) {
        connection_update = connection_update || (f.type == FrameType::WINDOW_UPDATE && f.stream_id == 0 && f.payload_offset > before);
    }
    EXPECT_TRUE(connection_update) << "the connection window was left to run dry";
}

// The `host` field that names the authority of a request without :authority is a field like any other: over the
// value limit, well-formed, the request is answered 431; a second one stays the stream error it is, before the
// limits (Huly QB-1195).
TEST(HTTP2ServerProtocol, AHostFieldThatStandsForTheAuthorityIsHeldToTheFieldLimits) {
    CappedHttp2FakeIO    io;
    CappedServerProtocol protocol(io);
    io.limits.max_header_value_length = 12;
    do_handshake(protocol, io);
    const auto get = [&](uint32_t stream_id, std::vector<qb::protocol::hpack::HeaderField> const &hosts) {
        std::vector<qb::protocol::hpack::HeaderField> headers{{":method", "GET"}, {":scheme", "https"}, {":path", "/"}};
        headers.insert(headers.end(), hosts.begin(), hosts.end());
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, stream_id,
                   encode_hpack_headers(headers));
        drive(protocol, io);
    };

    get(1, {{"host", "example.test"}});
    EXPECT_EQ(io.request_count, 1) << "a host of exactly the value limit is routed";
    EXPECT_TRUE(emitted_header_blocks(io.output, 1).empty());

    get(3, {{"host", "example.test:8"}});
    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(io.request_count, 1);
    EXPECT_EQ(io.stream_error_count, 0) << "a well-formed host over the value limit is no stream error";
    expect_refused_with(io.output, 3, "431");

    get(5, {{"host", "example.test"}, {"host", "example.test:8"}});
    EXPECT_EQ(io.request_count, 1);
    EXPECT_EQ(io.stream_error_count, 1) << "a second host field is malformed, over the limit or not";
    EXPECT_EQ(io.last_stream_error, ErrorCode::PROTOCOL_ERROR);
    EXPECT_TRUE(emitted_header_blocks(io.output, 5).empty()) << "a malformed request is not answered";

    // Another field over the value limit, before or after the host: the request is answered 431, its host the
    // one authority it names.
    get(7, {{"x-v", "1234567890123"}, {"host", "example.test"}});
    get(9, {{"host", "example.test"}, {"x-v", "1234567890123"}});
    EXPECT_EQ(io.request_count, 1);
    EXPECT_EQ(io.stream_error_count, 1) << "a request over the limits whose host names its authority is no stream error";
    expect_refused_with(io.output, 7, "431");
    expect_refused_with(io.output, 9, "431");

    // An empty :authority is malformed before any limit is judged: beside a field over the value limit, the request
    // is a stream error, never a 431 -- with or without a host field naming an authority.
    for (auto const &[stream_id, fields] : std::vector<std::pair<uint32_t, std::vector<qb::protocol::hpack::HeaderField>>>{
             {11, {{":authority", ""}, {"x-v", "1234567890123"}}}, {13, {{":authority", ""}, {"host", ""}, {"x-v", "1234567890123"}}}
         }) {
        get(stream_id, fields);
        EXPECT_TRUE(emitted_header_blocks(io.output, stream_id).empty()) << stream_id << ": a malformed request is not answered";
    }
    EXPECT_EQ(io.request_count, 1);
    EXPECT_EQ(io.stream_error_count, 3) << "an empty :authority is malformed, over the limits or not";
    EXPECT_EQ(io.last_stream_error, ErrorCode::PROTOCOL_ERROR);

    // A malformed request beside a field over the limits stays a stream error, whatever field makes it malformed: a
    // host that is no authority (over the limit itself, or empty), a second host (in either order), an :authority
    // that is no authority, a :path that is no absolute path. The limits are answered once the method and the URI
    // are known well-formed, as on HTTP/3 (Huly QB-1195: a malformed :authority or :path got 431 first).
    uint32_t next = 15;
    for (auto const &fields : std::vector<std::vector<qb::protocol::hpack::HeaderField>>{
             {{"host", "example.test:99999"}},
             {{"host", ""}, {"x-v", "1234567890123"}},
             {{"host", "example.test:8"}, {"host", "example.test"}},
             {{":authority", "a:b:c"}, {"x-v", "1234567890123"}}
         }) {
        const auto errors = io.stream_error_count;
        get(next, fields);
        EXPECT_EQ(io.stream_error_count, errors + 1) << next << ": malformed beside the limits";
        EXPECT_TRUE(emitted_header_blocks(io.output, next).empty()) << next << ": a malformed request is not answered";
        next += 2;
    }
    const auto errors = io.stream_error_count;
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, next,
               encode_hpack_headers(
                   {{":method", "GET"}, {":scheme", "https"}, {":authority", "example.test"}, {":path", "/a^b"}, {"x-v", "1234567890123"}}));
    drive(protocol, io);
    EXPECT_EQ(io.stream_error_count, errors + 1) << "a :path that is no absolute path, beside the limits";
    EXPECT_TRUE(emitted_header_blocks(io.output, next).empty()) << "a malformed request is not answered";

    // Another field over the value limit, then the host over it too: the host still names the authority, 431.
    get(next + 2, {{"x-v", "1234567890123"}, {"host", "example.test:8"}});
    EXPECT_EQ(io.stream_error_count, errors + 1);
    expect_refused_with(io.output, next + 2, "431");

    // A method the server does not know beside a field over the limits: reset, never 431. A :path that is no
    // absolute path over the target limit: a stream error, never 414 -- the limits are answered after the method and
    // the URI, as on HTTP/3 (Huly QB-1195).
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, next + 4,
               encode_hpack_headers(
                   {{":method", "BREW"}, {":scheme", "https"}, {":authority", "example.test"}, {":path", "/"}, {"x-v", "1234567890123"}}));
    drive(protocol, io);
    EXPECT_TRUE(emitted_header_blocks(io.output, next + 4).empty()) << "an unknown method beside the limits is not answered";
    EXPECT_EQ(last_rst_stream_error(io.output, next + 4), ErrorCode::PROTOCOL_ERROR);
    io.limits.max_url_length = 8;
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, next + 6,
               encode_hpack_headers({{":method", "GET"}, {":scheme", "https"}, {":authority", "example.test"}, {":path", "/a^bcdefghij"}}));
    drive(protocol, io);
    EXPECT_EQ(io.stream_error_count, errors + 3) << "the unknown method, then the malformed :path over the target limit";
    EXPECT_TRUE(emitted_header_blocks(io.output, next + 6).empty()) << "a malformed request is not answered 414";
    EXPECT_EQ(last_rst_stream_error(io.output, next + 6), ErrorCode::PROTOCOL_ERROR);
    // The control: the same :path, well-formed, its host the authority -- answered 414.
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, next + 8,
               encode_hpack_headers({{":method", "GET"}, {":scheme", "https"}, {":path", "/abcdefghij"}, {"host", "example.test"}}));
    drive(protocol, io);
    EXPECT_EQ(io.stream_error_count, errors + 3);
    expect_refused_with(io.output, next + 8, "414");
    EXPECT_EQ(io.request_count, 1);
}

// The default limits are the HTTP/1.1 constants, on a server that never set its own (Huly QB-94): a field value of
// exactly MAX_HEADER_VALUE_LENGTH is routed, one byte more is answered 431 on its stream. HTTP/2 had no field
// limit but the 1 MiB HPACK header list, and routed it.
TEST(HTTP2ServerProtocol, TheDefaultFieldValueLimitIsTheHttp1Constant) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    const auto get_with_value = [&](uint32_t stream_id, std::size_t size) {
        std::vector<qb::protocol::hpack::HeaderField> headers{
            {":method", "GET"}, {":scheme", "https"}, {":authority", "example.test"}, {":path", "/"}, {"x-v", std::string(size, 'v')}
        };
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, stream_id,
                   encode_hpack_headers(headers));
        drive(protocol, io);
    };

    get_with_value(1, qb::http::protocol_limits::MAX_HEADER_VALUE_LENGTH);
    EXPECT_EQ(io.request_count, 1) << "a value of exactly the limit is routed";

    get_with_value(3, qb::http::protocol_limits::MAX_HEADER_VALUE_LENGTH + 1);
    EXPECT_EQ(io.request_count, 1) << "one byte over is never routed";
    const auto blocks = emitted_header_blocks(io.output, 3);
    ASSERT_EQ(blocks.size(), 1u) << "it is answered";
    EXPECT_EQ(blocks.front().value(":status"), "431");
    EXPECT_TRUE(protocol.ok()) << "a stream is refused, not the connection";
}

// ===========================================================================
// Graceful shutdown in two phases (RFC 9113 section 6.8, Huly QB-91): the notice -- GOAWAY naming the largest
// stream id, and a PING -- then, on the PING's ACK, the final GOAWAY naming the last stream the client opened.
// ===========================================================================

namespace {

struct EmittedGoaway {
    uint32_t  last_stream_id = 0;
    ErrorCode error          = ErrorCode::NO_ERROR;
};

// The GOAWAY frames emitted at or after `from_offset`, in order.
[[nodiscard]] std::vector<EmittedGoaway>
emitted_goaways(const qb::allocator::pipe<char> &output, std::size_t from_offset = 0) {
    std::vector<EmittedGoaway> goaways;
    for (const auto &frame : parse_emitted_frames(output)) {
        if (frame.type != FrameType::GOAWAY || frame.payload_offset < from_offset || frame.payload_length < 8) {
            continue;
        }
        const auto payload = emitted_payload(output, frame);
        goaways.push_back(
            {qb::protocol::http2::extract_uint32_be(payload.data()) & 0x7FFFFFFFu,
             static_cast<ErrorCode>(qb::protocol::http2::extract_uint32_be(payload.data() + 4))});
    }
    return goaways;
}

// The payload of the first PING without ACK emitted at or after `from_offset`.
[[nodiscard]] std::optional<std::vector<uint8_t>>
emitted_ping(const qb::allocator::pipe<char> &output, std::size_t from_offset = 0) {
    for (const auto &frame : parse_emitted_frames(output)) {
        if (frame.type == FrameType::PING && frame.payload_offset >= from_offset && (frame.flags & qb::protocol::http2::FLAG_ACK) == 0) {
            return emitted_payload(output, frame);
        }
    }
    return std::nullopt;
}

} // namespace

// A stream the client opens between the two GOAWAYs is served; the final GOAWAY names it; a stream above it is
// refused; the connection closes when the last stream it names has been answered.
TEST(HTTP2ServerProtocol, GracefulShutdownServesAStreamOpenedBetweenTheTwoGoaways) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    open_get_stream_end_stream(protocol, io, 1, "/before");
    ASSERT_EQ(io.request_count, 1);

    const auto notice_at = io.output.size();
    ASSERT_TRUE(protocol.begin_graceful_shutdown());
    EXPECT_TRUE(protocol.graceful_shutdown_notice_pending());
    EXPECT_FALSE(protocol.begin_graceful_shutdown()) << "a shutdown begins once";
    const auto notice = emitted_goaways(io.output, notice_at);
    ASSERT_EQ(notice.size(), 1u);
    EXPECT_EQ(notice[0].last_stream_id, 0x7FFFFFFFu) << "the notice names the largest stream id";
    EXPECT_EQ(notice[0].error, ErrorCode::NO_ERROR);
    const auto ping = emitted_ping(io.output, notice_at);
    ASSERT_TRUE(ping.has_value()) << "the notice is followed by a PING";
    ASSERT_EQ(ping->size(), 8u);
    EXPECT_TRUE(protocol.ok());

    open_get_stream_end_stream(protocol, io, 3, "/between");
    EXPECT_EQ(io.request_count, 2) << "a stream opened after the notice, before the PING's ACK, is served";
    EXPECT_EQ(io.last_request_stream_id, 3u);
    EXPECT_FALSE(last_rst_stream_error(io.output, 3).has_value());

    const auto final_at = io.output.size();
    push_frame(io, FrameType::PING, qb::protocol::http2::FLAG_ACK, 0, *ping);
    drive(protocol, io);
    const auto final_goaway = emitted_goaways(io.output, final_at);
    ASSERT_EQ(final_goaway.size(), 1u) << "the PING's ACK sends the final GOAWAY";
    EXPECT_EQ(final_goaway[0].last_stream_id, 3u) << "it names the last stream the client opened";
    EXPECT_EQ(final_goaway[0].error, ErrorCode::NO_ERROR);
    EXPECT_FALSE(protocol.graceful_shutdown_notice_pending());
    EXPECT_TRUE(protocol.ok()) << "streams 1 and 3 are still to be answered";

    open_get_stream_end_stream(protocol, io, 5, "/after");
    EXPECT_EQ(io.request_count, 2) << "a stream above the final GOAWAY's id is never routed";
    EXPECT_EQ(last_rst_stream_error(io.output, 5), ErrorCode::REFUSED_STREAM);

    qb::http::Response response;
    response.status() = qb::http::status::NO_CONTENT;
    EXPECT_TRUE(protocol.send_response(1, response));
    EXPECT_TRUE(protocol.ok());
    EXPECT_FALSE(protocol.send_response(3, response)) << "the last answer completes the shutdown";
    EXPECT_FALSE(protocol.ok());
    ASSERT_TRUE(protocol.get_last_error_code().has_value());
    EXPECT_EQ(*protocol.get_last_error_code(), ErrorCode::NO_ERROR);
}

// A PING ACK that does not carry the notice's data answers no PING of the server's: the notice goes on.
TEST(HTTP2ServerProtocol, GracefulShutdownIgnoresAnAckOfAnotherPing) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.begin_graceful_shutdown());

    const auto before = io.output.size();
    push_frame(io, FrameType::PING, qb::protocol::http2::FLAG_ACK, 0, {1, 2, 3, 4, 5, 6, 7, 8});
    drive(protocol, io);
    EXPECT_TRUE(emitted_goaways(io.output, before).empty());
    EXPECT_TRUE(protocol.graceful_shutdown_notice_pending());
    EXPECT_TRUE(protocol.ok());
}

// A client that never answers the PING stays in the notice; the owner's deadline completes the shutdown, and the
// final GOAWAY still names the last stream it opened. Completing twice sends one final GOAWAY.
TEST(HTTP2ServerProtocol, GracefulShutdownWithoutAPingAckCompletesWhenItsOwnerSays) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.begin_graceful_shutdown());
    open_get_stream_end_stream(protocol, io, 1, "/held");
    ASSERT_EQ(io.request_count, 1);

    const auto final_at = io.output.size();
    protocol.complete_graceful_shutdown();
    protocol.complete_graceful_shutdown();
    const auto final_goaway = emitted_goaways(io.output, final_at);
    ASSERT_EQ(final_goaway.size(), 1u);
    EXPECT_EQ(final_goaway[0].last_stream_id, 1u);
    EXPECT_FALSE(protocol.graceful_shutdown_notice_pending());
    EXPECT_TRUE(protocol.ok()) << "stream 1 is still open";
}

// A connection that must serve nothing -- one that reaches HTTP/2 while its server drains -- is sent the final
// GOAWAY at once, naming stream 0, after the SETTINGS the server preface owes; with no stream open it closes.
TEST(HTTP2ServerProtocol, AFinalGoawayBeforeAnyStreamNamesStreamZeroAndCloses) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    protocol.complete_graceful_shutdown();

    const auto frames = parse_emitted_frames(io.output);
    ASSERT_GE(frames.size(), 2u);
    EXPECT_EQ(frames[0].type, FrameType::SETTINGS) << "the server preface comes first";
    const auto goaways = emitted_goaways(io.output);
    ASSERT_EQ(goaways.size(), 1u);
    EXPECT_EQ(goaways[0].last_stream_id, 0u) << "no stream of the client's was processed";
    EXPECT_EQ(goaways[0].error, ErrorCode::NO_ERROR);
    EXPECT_FALSE(protocol.ok()) << "nothing is open: the connection closes once this is delivered";
    ASSERT_TRUE(protocol.get_last_error_code().has_value());
    EXPECT_EQ(*protocol.get_last_error_code(), ErrorCode::NO_ERROR);
}

// The notice before the client preface sends the server preface first, once: the preface that arrives later does
// not send a second SETTINGS.
TEST(HTTP2ServerProtocol, AShutdownNoticeBeforeThePrefaceSendsTheSettingsOnce) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    ASSERT_TRUE(protocol.begin_graceful_shutdown());
    const auto frames = parse_emitted_frames(io.output);
    ASSERT_EQ(frames.size(), 3u);
    EXPECT_EQ(frames[0].type, FrameType::SETTINGS);
    EXPECT_EQ(frames[1].type, FrameType::GOAWAY);
    EXPECT_EQ(frames[2].type, FrameType::PING);

    do_handshake(protocol, io);
    std::size_t settings = 0;
    for (const auto &frame : parse_emitted_frames(io.output)) {
        if (frame.type == FrameType::SETTINGS && (frame.flags & qb::protocol::http2::FLAG_ACK) == 0)
            ++settings;
    }
    EXPECT_EQ(settings, 1u);
    EXPECT_TRUE(protocol.ok());
}

// ===========================================================================
// The header-list bound (Huly QB-1196, the HTTP/2 twin of HTTP/3's field-section bound): the server advertises the
// SETTINGS_MAX_HEADER_LIST_SIZE its decoder enforces, and a list past it is decoded to the end of its block -- the
// HPACK dynamic table kept in step with the client's encoder -- its fields past the bound dropped and its stream
// answered 431, the connection serving on. It advertised no bound (the unlimited default) and closed the connection
// with COMPRESSION_ERROR past 1 MiB, every multiplexed stream with it. The request limits are lifted in these tests
// so that the list bound alone is judged: under the default limits a list past 1 MiB already breaks a field limit.
// ===========================================================================

namespace {

constexpr std::size_t header_list_bound = qb::http2::protocol_limits::MAX_HEADER_LIST_SIZE;

/// A server whose request limits are lifted: no field, count or target limit.
struct UnlimitedHttp2FakeIO : CappedHttp2FakeIO {
    UnlimitedHttp2FakeIO() {
        limits.max_header_name_length  = 0;
        limits.max_header_value_length = 0;
        limits.max_headers_count       = 0;
        limits.max_url_length          = 0;
    }
};
using UnlimitedServerProtocol = qb::protocol::http2::ServerHttp2Protocol<UnlimitedHttp2FakeIO>;

/// Pushes a header block on @p stream_id: a HEADERS frame, then CONTINUATION frames, each within the default
/// SETTINGS_MAX_FRAME_SIZE.
void
push_header_block(UnlimitedHttp2FakeIO &io, uint32_t stream_id, const std::vector<uint8_t> &block, bool end_stream) {
    constexpr std::size_t frame_size = qb::protocol::http2::DEFAULT_SETTINGS_MAX_FRAME_SIZE;
    std::size_t           offset     = 0;
    bool                  first      = true;
    do {
        const std::size_t    length = std::min(frame_size, block.size() - offset);
        std::vector<uint8_t> piece(block.begin() + static_cast<std::ptrdiff_t>(offset),
                                   block.begin() + static_cast<std::ptrdiff_t>(offset + length));
        offset += length;
        uint8_t flags = offset == block.size() ? qb::protocol::http2::FLAG_END_HEADERS : 0;
        if (first && end_stream)
            flags |= qb::protocol::http2::FLAG_END_STREAM;
        push_frame(io, first ? FrameType::HEADERS : FrameType::CONTINUATION, flags, stream_id, piece);
        first = false;
    } while (offset < block.size());
}

/// The fields of a GET to @p path whose list is exactly @p total octets as RFC 9113 section 6.5.2 counts it: the
/// pseudo-headers, fields of 8000 octets of `a`, and a last field that makes up the rest.
std::vector<qb::protocol::hpack::HeaderField>
list_of_size(std::size_t total, const std::string &path) {
    auto        fields = default_request_headers(path);
    std::size_t size   = 0;
    for (const auto &f : fields)
        size += f.hpack_size();
    for (int i = 0; total - size > 8000 + 2 * 64; ++i) {
        fields.emplace_back("x-f" + std::to_string(i), std::string(8000, 'a'));
        size += fields.back().hpack_size();
    }
    fields.emplace_back("x-pad", std::string(total - size - (5 + qb::protocol::hpack::HPACK_ENTRY_OVERHEAD), 'a'));
    return fields;
}

/// The header blocks the server sent, by stream, decoded in order with one decoder (they share its HPACK state).
std::map<uint32_t, std::vector<EmittedHeaderBlock>>
emitted_header_blocks_by_stream(const qb::allocator::pipe<char> &output) {
    qb::protocol::hpack::Decoder                        decoder;
    std::map<uint32_t, std::vector<EmittedHeaderBlock>> blocks;
    for (const auto &f : parse_emitted_frames(output)) {
        if (f.type != FrameType::HEADERS) {
            continue;
        }
        EmittedHeaderBlock block;
        block.flags     = f.flags;
        bool incomplete = false;
        EXPECT_TRUE(decoder.decode(emitted_payload(output, f), block.fields, incomplete));
        blocks[f.stream_id].push_back(std::move(block));
    }
    return blocks;
}

/// The stream's one answer is a 431 header block that ends it; a reset that follows it is RST_STREAM(NO_ERROR).
void
expect_answered_431(const qb::allocator::pipe<char> &output, uint32_t stream_id) {
    const auto blocks = emitted_header_blocks_by_stream(output);
    const auto it     = blocks.find(stream_id);
    ASSERT_NE(it, blocks.end()) << "stream " << stream_id << " is answered";
    ASSERT_EQ(it->second.size(), 1u);
    EXPECT_EQ(it->second.front().value(":status"), "431");
    EXPECT_NE(it->second.front().flags & qb::protocol::http2::FLAG_END_STREAM, 0) << "the answer is the whole response";
    if (const auto rst = last_rst_stream_error(output, stream_id)) {
        EXPECT_EQ(*rst, ErrorCode::NO_ERROR);
    }
}

/// An HPACK integer (RFC 7541 section 5.1) after @p prefix_bits, in an @p n -bit prefix.
void
append_hpack_integer(std::vector<uint8_t> &block, uint8_t prefix_bits, uint8_t n, std::size_t value) {
    const std::size_t max_prefix = (std::size_t{1} << n) - 1;
    if (value < max_prefix) {
        block.push_back(static_cast<uint8_t>(prefix_bits | value));
        return;
    }
    block.push_back(static_cast<uint8_t>(prefix_bits | max_prefix));
    value -= max_prefix;
    while (value >= 128) {
        block.push_back(static_cast<uint8_t>((value % 128) | 0x80));
        value /= 128;
    }
    block.push_back(static_cast<uint8_t>(value));
}

/// A literal field with incremental indexing and a new name (RFC 7541 section 6.2.1), its strings raw.
void
append_indexed_literal(std::vector<uint8_t> &block, const std::string &name, const std::string &value) {
    block.push_back(0x40);
    append_hpack_integer(block, 0x00, 7, name.size());
    block.insert(block.end(), name.begin(), name.end());
    append_hpack_integer(block, 0x00, 7, value.size());
    block.insert(block.end(), value.begin(), value.end());
}

/// The pseudo-headers of a GET to `/` on example.test, from the static table: no dynamic entry added.
std::vector<uint8_t>
static_get_pseudo_headers() {
    std::vector<uint8_t> block{0x82, 0x87, 0x84}; // :method GET, :scheme https, :path /
    const std::string    authority = "example.test";
    block.push_back(0x01); // literal without indexing, the name of static entry 1 (:authority)
    append_hpack_integer(block, 0x00, 7, authority.size());
    block.insert(block.end(), authority.begin(), authority.end());
    return block;
}

} // namespace

TEST(HTTP2ServerProtocol, TheServerAdvertisesTheHeaderListBoundItEnforces) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    std::optional<uint32_t> advertised;
    for (const auto &frame : parse_emitted_frames(io.output)) {
        if (frame.type != FrameType::SETTINGS || (frame.flags & qb::protocol::http2::FLAG_ACK) != 0) {
            continue;
        }
        const auto payload = emitted_payload(io.output, frame);
        for (std::size_t i = 0; i + 6 <= payload.size(); i += 6) {
            const auto id = static_cast<uint16_t>((payload[i] << 8) | payload[i + 1]);
            if (id == static_cast<uint16_t>(Http2SettingIdentifier::SETTINGS_MAX_HEADER_LIST_SIZE)) {
                advertised = qb::protocol::http2::extract_uint32_be(payload.data() + i + 2);
            }
        }
    }
    ASSERT_TRUE(advertised.has_value()) << "SETTINGS_MAX_HEADER_LIST_SIZE is advertised";
    EXPECT_EQ(*advertised, header_list_bound);
}

// Exactly at the bound the request is served; a byte past it, answered 431 on its stream, the connection serving the
// next stream -- whose block references an entry the refused block indexed past the bound: the table stayed in step.
TEST(HTTP2ServerProtocol, AHeaderListPastTheBoundIsAnswered431OnItsStream) {
    UnlimitedHttp2FakeIO         io;
    UnlimitedServerProtocol      protocol(io);
    qb::protocol::hpack::Encoder encoder; // the client's: one compression context for the connection
    do_handshake(protocol, io);

    const auto block_of = [&](const std::vector<qb::protocol::hpack::HeaderField> &fields) {
        std::vector<uint8_t> block;
        EXPECT_TRUE(encoder.encode(fields, block));
        EXPECT_LE(block.size(), qb::http2::protocol_limits::MAX_HEADER_BLOCK_SIZE) << "within the encoded block cap";
        return block;
    };

    push_header_block(io, 1, block_of(list_of_size(header_list_bound, "/at")), true);
    drive(protocol, io);
    ASSERT_EQ(io.request_count, 1) << "a list of exactly the bound is served";
    EXPECT_EQ(io.last_request->uri().path(), "/at");

    auto past = list_of_size(header_list_bound + 1, "/past");
    past.emplace_back("x-late", "indexed past the bound"); // indexed by the encoder, after the bound
    push_header_block(io, 3, block_of(past), true);
    drive(protocol, io);
    EXPECT_TRUE(protocol.ok()) << "the stream is refused, not the connection";
    EXPECT_EQ(io.goaway_count, 0);
    EXPECT_EQ(io.stream_error_count, 0) << "a NO_ERROR reset is not a stream error";
    EXPECT_EQ(io.request_count, 1) << "the request past the bound is never routed";
    expect_answered_431(io.output, 3);

    auto next = default_request_headers("/next");
    next.emplace_back("x-late", "indexed past the bound"); // the encoder references its table entry
    push_header_block(io, 5, block_of(next), true);
    drive(protocol, io);
    EXPECT_TRUE(protocol.ok());
    ASSERT_EQ(io.request_count, 2) << "the next stream is served";
    EXPECT_EQ(io.last_request_stream_id, 5u);
    EXPECT_EQ(io.last_request->header("x-late"), "indexed past the bound") << "the dynamic table is the client's";
}

// The amplification shape: one 4 KiB entry indexed, then referenced 300 times in one octet each -- a list of 1.2 MiB
// from 4.3 KB of block. Answered 431 on its stream; the field the block indexes after the bound reaches the table.
// Past 16 times the bound the block is the decompression bomb the bound exists for: the connection closes.
TEST(HTTP2ServerProtocol, ADynamicTableEntryReferencedPastTheBoundIsAnswered431) {
    UnlimitedHttp2FakeIO    io;
    UnlimitedServerProtocol protocol(io);
    do_handshake(protocol, io);

    auto block = static_get_pseudo_headers();
    append_indexed_literal(block, "x-big", std::string(4000, 'v')); // dynamic index 62: 4037 octets of the table
    block.insert(block.end(), 300, 0xBE);                           // 300 references to it
    append_indexed_literal(block, "x-after", "1");                  // indexed past the bound: x-big becomes 63
    ASSERT_LT(block.size(), 4500u);
    push_header_block(io, 1, block, true);
    drive(protocol, io);
    EXPECT_TRUE(protocol.ok()) << "the stream is refused, not the connection";
    EXPECT_EQ(io.goaway_count, 0);
    EXPECT_EQ(io.request_count, 0);
    expect_answered_431(io.output, 1);

    auto next = static_get_pseudo_headers();
    next.push_back(0xBE); // x-after: 1
    next.push_back(0xBF); // x-big
    push_header_block(io, 3, next, true);
    drive(protocol, io);
    EXPECT_TRUE(protocol.ok());
    ASSERT_EQ(io.request_count, 1);
    EXPECT_EQ(io.last_request->header("x-after"), "1") << "the entry indexed past the bound is in the table";
    EXPECT_EQ(io.last_request->header("x-big").size(), 4000u);

    // 5000 references: a list of 20 MiB, past 16 times the bound.
    auto bomb = static_get_pseudo_headers();
    bomb.insert(bomb.end(), 5000, 0xBF);
    push_header_block(io, 5, bomb, true);
    drive(protocol, io);
    EXPECT_FALSE(protocol.ok()) << "a block that expands 16 times past the bound closes the connection";
    EXPECT_EQ(io.request_count, 1);
}

// ===========================================================================
// send_push_promise() refuses what can never succeed before what only has to wait (Huly QB-1202): an associated stream
// the client did not open, a promised request that is no GET or HEAD, are answered as such whatever the client's
// SETTINGS_MAX_CONCURRENT_STREAMS -- the concurrency refusal came first, and a caller that retries on it retried a
// promise that could never be made. A client that allows no pushed stream at all (zero) still gets the concurrency
// refusal for a promise that is otherwise valid, and nothing is sent.
// ===========================================================================
TEST(HTTP2ServerProtocol, APushPromiseIsRefusedForWhatCanNeverSucceedBeforeThePeerConcurrencyLimit) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    handshake_push_enabled(protocol, io, /*max_concurrent=*/0);
    open_post_stream_open(protocol, io, 1, "/parent");
    ASSERT_TRUE(protocol.ok());
    const std::size_t before = io.output.size();

    auto unopened = protocol.send_push_promise(9, 2, make_promised_request());
    ASSERT_TRUE(unopened.has_value());
    EXPECT_EQ(*unopened, PushPromiseFailureReason::INVALID_ASSOCIATED_STREAM);

    qb::http::Request post = make_promised_request();
    post.method()          = qb::http::method::POST;
    auto not_safe          = protocol.send_push_promise(1, 2, std::move(post));
    ASSERT_TRUE(not_safe.has_value());
    EXPECT_EQ(*not_safe, PushPromiseFailureReason::INVALID_PROMISED_REQUEST);

    auto odd = protocol.send_push_promise(1, 3, make_promised_request());
    ASSERT_TRUE(odd.has_value());
    EXPECT_EQ(*odd, PushPromiseFailureReason::INVALID_PROMISED_STREAM);

    auto valid = protocol.send_push_promise(1, 2, make_promised_request());
    ASSERT_TRUE(valid.has_value());
    EXPECT_EQ(*valid, PushPromiseFailureReason::PEER_CONCURRENCY_LIMIT_REACHED) << "a valid promise the client has no room for";
    EXPECT_FALSE(first_frame_at_or_after(io.output, FrameType::PUSH_PROMISE, before).has_value());
    EXPECT_TRUE(protocol.is_stream_closed(2)) << "nothing was reserved";
    EXPECT_TRUE(protocol.ok());
}

namespace {

/// The most pushed (even) streams open at once in @p output, read off the frames as a client counts them (RFC 9113
/// section 5.1.2): a HEADERS frame opens a reserved stream, an END_STREAM or a RST_STREAM closes it.
[[nodiscard]] std::size_t
most_pushed_streams_open_at_once(const qb::allocator::pipe<char> &output) {
    std::vector<uint32_t> open;
    std::size_t           most = 0;
    for (const auto &f : parse_emitted_frames(output)) {
        if (f.stream_id == 0 || (f.stream_id & 1u) != 0u) {
            continue;
        }
        const bool is_open = std::find(open.begin(), open.end(), f.stream_id) != open.end();
        if (f.type == FrameType::HEADERS && !is_open) {
            open.push_back(f.stream_id);
            most = std::max(most, open.size());
        }
        if (f.type == FrameType::RST_STREAM
            || ((f.type == FrameType::HEADERS || f.type == FrameType::DATA) && (f.flags & h2::FLAG_END_STREAM))) {
            std::erase(open, f.stream_id);
        }
    }
    return most;
}

/// Whether a HEADERS frame on @p stream_id is in @p output.
[[nodiscard]] bool
headers_sent_on(const qb::allocator::pipe<char> &output, uint32_t stream_id) {
    for (const auto &f : parse_emitted_frames(output)) {
        if (f.type == FrameType::HEADERS && f.stream_id == stream_id) {
            return true;
        }
    }
    return false;
}

/// A pushed response with a body: it holds its stream open while the client's stream window is zero.
[[nodiscard]] qb::http::Response
pushed_response(const std::string &body) {
    qb::http::Response response;
    response.status() = qb::http::status::OK;
    response.body()   = body;
    return response;
}

} // namespace

// ===========================================================================
// RFC 9113 section 5.1.2: "Streams in either of the "reserved" states do not count toward the stream limit", and
// "Endpoints MUST NOT exceed the limit set by their peer" -- a stream counts once its HEADERS open it. So a promise is
// made whatever the streams already reserved (they were counted, and the second promise refused under a limit of one),
// and a promised response waits, kept, until the client's SETTINGS_MAX_CONCURRENT_STREAMS has room for its stream: it
// goes out, in the order promised, as a pushed stream ends or the client raises its limit (Huly QB-1202). The limit a
// client lowers is honoured too: its HEADERS were sent at once, past it.
// ===========================================================================
TEST(HTTP2ServerProtocol, AReservedStreamDoesNotCountTowardThePeerConcurrencyLimitAndAPushOpensWithinIt) {
    auto handshake = [](ServerProtocol &protocol, Http2FakeIO &io, uint32_t max_concurrent) {
        push_preface(io);
        push_frame(io, FrameType::SETTINGS, 0, 0,
                   encode_settings_payload(
                       {{Http2SettingIdentifier::SETTINGS_ENABLE_PUSH, 1},
                        {Http2SettingIdentifier::SETTINGS_MAX_CONCURRENT_STREAMS, max_concurrent},
                        {Http2SettingIdentifier::SETTINGS_INITIAL_WINDOW_SIZE, 0}}));
        drive(protocol, io);
        open_post_stream_open(protocol, io, 1, "/parent");
    };

    // A limit of one: three promises, their responses one at a time, in the order promised.
    {
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        handshake(protocol, io, 1);
        ASSERT_TRUE(protocol.ok());
        for (const uint32_t id : {2u, 4u, 6u}) {
            const auto failure = protocol.send_push_promise(1, id, make_promised_request("https://example.test/" + std::to_string(id)));
            EXPECT_FALSE(failure.has_value()) << id << ": a reserved stream counted toward the limit";
        }
        EXPECT_TRUE(protocol.send_response(2, pushed_response("abc")));
        EXPECT_TRUE(protocol.send_response(4, pushed_response("def")));
        qb::http::Response empty;
        empty.status() = qb::http::status::NO_CONTENT;
        EXPECT_TRUE(protocol.send_response(6, empty));
        EXPECT_TRUE(headers_sent_on(io.output, 2));
        EXPECT_FALSE(headers_sent_on(io.output, 4)) << "a second pushed stream opened past the client's limit";
        EXPECT_FALSE(headers_sent_on(io.output, 6));

        make_window_update_frame(io, 0, 100);
        make_window_update_frame(io, 2, 100); // stream 2's body, then its end
        drive(protocol, io);
        EXPECT_TRUE(headers_sent_on(io.output, 4)) << "the next promised response once stream 2 ended";
        EXPECT_FALSE(headers_sent_on(io.output, 6));
        make_window_update_frame(io, 4, 100);
        drive(protocol, io);
        EXPECT_TRUE(headers_sent_on(io.output, 6));
        EXPECT_EQ(most_pushed_streams_open_at_once(io.output), 1u);
        for (const uint32_t id : {2u, 4u, 6u}) {
            EXPECT_TRUE(protocol.is_stream_closed(id)) << id;
        }
        EXPECT_EQ(io.stream_error_count, 0);
        EXPECT_TRUE(protocol.ok());
    }

    // A client that raises its limit makes room at once.
    {
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        handshake(protocol, io, 1);
        EXPECT_FALSE(protocol.send_push_promise(1, 2, make_promised_request("https://example.test/a")).has_value());
        EXPECT_FALSE(protocol.send_push_promise(1, 4, make_promised_request("https://example.test/b")).has_value());
        EXPECT_TRUE(protocol.send_response(2, pushed_response("abc")));
        EXPECT_TRUE(protocol.send_response(4, pushed_response("def")));
        EXPECT_FALSE(headers_sent_on(io.output, 4));
        push_frame(io, FrameType::SETTINGS, 0, 0, encode_settings_payload({{Http2SettingIdentifier::SETTINGS_MAX_CONCURRENT_STREAMS, 2}}));
        drive(protocol, io);
        EXPECT_TRUE(headers_sent_on(io.output, 4)) << "the raised limit has room for stream 4";
        EXPECT_EQ(most_pushed_streams_open_at_once(io.output), 2u);
        EXPECT_TRUE(protocol.ok());
    }

    // A client that lowers its limit below the pushed streams it has: the next one waits for the room.
    {
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        handshake(protocol, io, 2);
        EXPECT_FALSE(protocol.send_push_promise(1, 2, make_promised_request("https://example.test/a")).has_value());
        EXPECT_FALSE(protocol.send_push_promise(1, 4, make_promised_request("https://example.test/b")).has_value());
        EXPECT_TRUE(protocol.send_response(2, pushed_response("abc")));
        push_frame(io, FrameType::SETTINGS, 0, 0, encode_settings_payload({{Http2SettingIdentifier::SETTINGS_MAX_CONCURRENT_STREAMS, 1}}));
        drive(protocol, io);
        EXPECT_TRUE(protocol.send_response(4, pushed_response("def")));
        EXPECT_FALSE(headers_sent_on(io.output, 4)) << "HEADERS past the limit the client lowered";
        make_window_update_frame(io, 0, 100);
        make_window_update_frame(io, 2, 100);
        drive(protocol, io);
        EXPECT_TRUE(headers_sent_on(io.output, 4));
        EXPECT_EQ(most_pushed_streams_open_at_once(io.output), 1u);
        EXPECT_TRUE(protocol.ok());
    }
}

// A promised response that waits for room follows its stream (Huly QB-1202): a second response on it is refused, a
// stream the client resets meanwhile is never opened, and nothing opens after a client's NO_ERROR GOAWAY -- "Receivers of
// a GOAWAY frame MUST NOT open additional streams" (RFC 9113 section 6.8): the pushed streams above the last one it names
// are dropped, and a promised stream at or below it, its response waiting or not given yet, is cancelled. The waiting
// response went out, opening its stream after the GOAWAY, and a promised stream left reserved held the graceful close
// open.
TEST(HTTP2ServerProtocol, AWaitingPushedResponseFollowsItsStream) {
    auto handshake = [](ServerProtocol &protocol, Http2FakeIO &io) {
        push_preface(io);
        push_frame(io, FrameType::SETTINGS, 0, 0,
                   encode_settings_payload(
                       {{Http2SettingIdentifier::SETTINGS_ENABLE_PUSH, 1},
                        {Http2SettingIdentifier::SETTINGS_MAX_CONCURRENT_STREAMS, 1},
                        {Http2SettingIdentifier::SETTINGS_INITIAL_WINDOW_SIZE, 0}}));
        drive(protocol, io);
        open_post_stream_open(protocol, io, 1, "/parent");
        EXPECT_FALSE(protocol.send_push_promise(1, 2, make_promised_request("https://example.test/a")).has_value());
        EXPECT_FALSE(protocol.send_push_promise(1, 4, make_promised_request("https://example.test/b")).has_value());
    };

    // A second response on a waiting stream is refused; the first leaves once there is room.
    {
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        handshake(protocol, io);
        EXPECT_TRUE(protocol.send_response(2, pushed_response("abc")));
        EXPECT_TRUE(protocol.send_response(4, pushed_response("def")));
        EXPECT_FALSE(protocol.send_response(4, pushed_response("second"))) << "the stream was answered already";
        make_window_update_frame(io, 0, 100);
        make_window_update_frame(io, 2, 100);
        make_window_update_frame(io, 4, 100);
        drive(protocol, io);
        EXPECT_TRUE(headers_sent_on(io.output, 4));
        EXPECT_EQ(sum_data_bytes(io.output, 4), 3u) << "the first response, not the second";
        EXPECT_TRUE(protocol.ok());
    }

    // The client resets the waiting stream: nothing is ever sent on it.
    {
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        handshake(protocol, io);
        EXPECT_TRUE(protocol.send_response(2, pushed_response("abc")));
        EXPECT_TRUE(protocol.send_response(4, pushed_response("def")));
        push_frame(io, FrameType::RST_STREAM, 0, 4, {0x00, 0x00, 0x00, 0x08}); // CANCEL
        drive(protocol, io);
        make_window_update_frame(io, 0, 100);
        make_window_update_frame(io, 2, 100);
        drive(protocol, io);
        EXPECT_FALSE(headers_sent_on(io.output, 4)) << "a response sent on a stream the client reset";
        EXPECT_TRUE(protocol.is_stream_closed(4));
        EXPECT_TRUE(protocol.ok());
    }

    // A client's NO_ERROR GOAWAY naming stream 4: stream 6 above it is dropped, open as it is, its response under way;
    // the response waiting on stream 2 and the promised stream 4, unanswered, are cancelled; the request's response
    // completes the graceful close.
    {
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        push_preface(io);
        push_frame(io, FrameType::SETTINGS, 0, 0,
                   encode_settings_payload(
                       {{Http2SettingIdentifier::SETTINGS_ENABLE_PUSH, 1},
                        {Http2SettingIdentifier::SETTINGS_MAX_CONCURRENT_STREAMS, 1},
                        {Http2SettingIdentifier::SETTINGS_INITIAL_WINDOW_SIZE, 0}}));
        drive(protocol, io);
        open_get_stream_end_stream(protocol, io, 1, "/parent");
        for (const uint32_t id : {2u, 4u, 6u}) {
            EXPECT_FALSE(protocol.send_push_promise(1, id, make_promised_request("https://example.test/" + std::to_string(id))).has_value());
        }
        EXPECT_TRUE(protocol.send_response(6, pushed_response("ghi"))); // opens stream 6, its body held by the window
        EXPECT_TRUE(protocol.send_response(2, pushed_response("abc"))); // waits
        push_frame(io, FrameType::GOAWAY, 0, 0, make_goaway_payload(4, ErrorCode::NO_ERROR));
        drive(protocol, io);
        EXPECT_FALSE(headers_sent_on(io.output, 2)) << "a stream opened after the client's GOAWAY";
        EXPECT_EQ(last_rst_stream_error(io.output, 2), ErrorCode::CANCEL);
        EXPECT_EQ(last_rst_stream_error(io.output, 4), ErrorCode::CANCEL);
        for (const uint32_t id : {2u, 4u, 6u}) {
            EXPECT_TRUE(protocol.is_stream_closed(id)) << id;
        }
        EXPECT_FALSE(protocol.send_response(4, pushed_response("def"))) << "a promised stream answered after the GOAWAY";
        EXPECT_FALSE(headers_sent_on(io.output, 4));
        ASSERT_TRUE(protocol.ok()) << "the request is still to be answered";
        qb::http::Response done;
        done.status() = qb::http::status::NO_CONTENT;
        (void) protocol.send_response(1, done);
        EXPECT_FALSE(protocol.ok()) << "no promised stream holds the graceful close open";
        ASSERT_TRUE(protocol.get_last_error_code().has_value());
        EXPECT_EQ(*protocol.get_last_error_code(), ErrorCode::NO_ERROR);
    }
}

// ===========================================================================
// RFC 9113 section 6.5.2: SETTINGS_MAX_HEADER_LIST_SIZE "is based on the uncompressed size of field lines, including the
// length of the name and value in units of octets plus an overhead of 32 octets for each field line". A response the
// server refuses for the client's bound is refused before it is encoded: the encoder indexes fields as it encodes, so a
// block encoded and then dropped leaves the server's table ahead of the client's, and the next block that references an
// entry it added cannot be decoded -- COMPRESSION_ERROR on the client, every stream of the connection with it (RFC 9113
// section 4.3). The server compared the ENCODED size, after encoding: a response past the bound was reset and its block
// dropped, and the same field, indexed in one octet, went out on the next response, referencing an entry the client
// never saw; a response whose list passed the bound but whose encoding did not was sent (Huly QB-1235).
// ===========================================================================
TEST(HTTP2ServerProtocol, AResponsePastTheClientsHeaderListBoundIsRefusedBeforeItIsEncoded) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    push_preface(io);
    push_frame(io, FrameType::SETTINGS, 0, 0, encode_settings_payload({{Http2SettingIdentifier::SETTINGS_MAX_HEADER_LIST_SIZE, 100}}));
    drive(protocol, io);
    for (const uint32_t id : {1u, 3u, 5u, 7u}) {
        open_get_stream_end_stream(protocol, io, id, "/r" + std::to_string(id));
    }
    ASSERT_TRUE(protocol.ok());
    const std::size_t before = io.output.size();

    // :status 200 counts 7 + 3 + 32 = 42 octets. x-a: 200 octets of '{' -- a 15-bit Huffman code, so the value stays a
    // raw literal: 235 octets of list, more than 200 encoded.
    qb::http::Response wide;
    wide.status() = qb::http::status::OK;
    wide.set_header("x-a", std::string(200, '{'));
    EXPECT_FALSE(protocol.send_response(1, wide)) << "a response past the client's bound is refused";
    EXPECT_FALSE(protocol.send_response(3, wide)) << "the same response again is refused, not sent indexed";
    // x-b: 60 octets of 'a' -- 95 octets of list, 137 with :status, past the bound; Huffman-coded, under 100 encoded.
    qb::http::Response compressible;
    compressible.status() = qb::http::status::OK;
    compressible.set_header("x-b", std::string(60, 'a'));
    EXPECT_FALSE(protocol.send_response(5, compressible)) << "the list counted uncompressed, as RFC 9113 section 6.5.2 counts it";
    // x-c: 10 octets -- 45, 87 in all: within the bound.
    qb::http::Response within;
    within.status() = qb::http::status::OK;
    within.set_header("x-c", std::string(10, 'c'));
    EXPECT_TRUE(protocol.send_response(7, within)) << "a response within the bound is sent";
    EXPECT_TRUE(protocol.ok());

    // Every header block the server sent decodes, in order, with one decoder -- the client's view of the table.
    qb::protocol::hpack::Decoder decoder;
    std::vector<uint32_t>        sent_on;
    for (const auto &f : parse_emitted_frames(io.output)) {
        if (f.type != FrameType::HEADERS || f.payload_offset < before) {
            continue;
        }
        std::vector<qb::protocol::hpack::HeaderField> fields;
        bool                                          incomplete = false;
        EXPECT_TRUE(decoder.decode(emitted_payload(io.output, f), fields, incomplete) && !incomplete)
            << "the block on stream " << f.stream_id << " references a table the client never saw";
        sent_on.push_back(f.stream_id);
    }
    EXPECT_EQ(sent_on, std::vector<uint32_t>{7u}) << "only the response within the bound left";
    for (const uint32_t id : {1u, 3u, 5u}) {
        EXPECT_EQ(last_rst_stream_error(io.output, id), ErrorCode::INTERNAL_ERROR) << id;
    }
}

namespace {

/// A push-enabled client that allows one pushed stream and no stream window, its request on stream 1 complete.
void
handshake_one_push_no_window(ServerProtocol &protocol, Http2FakeIO &io, std::vector<std::pair<Http2SettingIdentifier, uint32_t>> extra = {}) {
    std::vector<std::pair<Http2SettingIdentifier, uint32_t>> settings{
        {Http2SettingIdentifier::SETTINGS_ENABLE_PUSH, 1},
        {Http2SettingIdentifier::SETTINGS_MAX_CONCURRENT_STREAMS, 1},
        {Http2SettingIdentifier::SETTINGS_INITIAL_WINDOW_SIZE, 0}
    };
    settings.insert(settings.end(), extra.begin(), extra.end());
    push_preface(io);
    push_frame(io, FrameType::SETTINGS, 0, 0, encode_settings_payload(settings));
    drive(protocol, io);
    open_get_stream_end_stream(protocol, io, 1, "/parent");
}

} // namespace

// ===========================================================================
// The idle sweep resets a pushed stream, and the room it leaves sends a response that waited (Huly QB-1202): a 204, its
// stream ended and erased at once -- the stream the sweep held an iterator to, past the reset, and read next: a
// use-after-free (ASan's heap-use-after-free; the map walks 1, 4, 2 with libc++ and libstdc++). The sweep finds each
// stream again. Stream 2's window update between the sweeps keeps it from being idle itself, so whatever order the map
// walks, the sweep resets stream 4 and the room sends stream 2.
// ===========================================================================
TEST(HTTP2ServerProtocol, TheIdleSweepSurvivesTheResponseItsResetLetsOut) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    handshake_one_push_no_window(protocol, io);
    for (const uint32_t id : {2u, 4u}) {
        EXPECT_FALSE(protocol.send_push_promise(1, id, make_promised_request("https://example.test/" + std::to_string(id))).has_value());
    }
    EXPECT_TRUE(protocol.send_response(4, pushed_response("abc"))); // opens stream 4, its body held by the window
    qb::http::Response empty;
    empty.status() = qb::http::status::NO_CONTENT;
    EXPECT_TRUE(protocol.send_response(2, empty)); // waits
    EXPECT_FALSE(headers_sent_on(io.output, 2));

    EXPECT_EQ(protocol.cleanup_idle_streams(std::chrono::hours(1), std::chrono::hours(1)), 0u) << "nothing idle yet";
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
    make_window_update_frame(io, 2, 100); // stream 2 progresses: not idle at the next sweep
    drive(protocol, io);
    EXPECT_EQ(protocol.cleanup_idle_streams(qb::duration{0}, std::chrono::hours(1)), 2u) << "stream 4 and the request reset";
    EXPECT_EQ(last_rst_stream_error(io.output, 4), ErrorCode::CANCEL);
    EXPECT_TRUE(headers_sent_on(io.output, 2)) << "the room stream 4 left sends the response that waited";
    EXPECT_FALSE(last_rst_stream_error(io.output, 2).has_value());
    for (const uint32_t id : {1u, 2u, 4u}) {
        EXPECT_TRUE(protocol.is_stream_closed(id)) << id;
    }
    EXPECT_TRUE(protocol.ok());
}

// ===========================================================================
// Responses that wait leave as long as the client's limit has room (Huly QB-1202): a client that raises it from one to
// three lets the two waiting out at once, in the order answered.
// ===========================================================================
TEST(HTTP2ServerProtocol, EveryResponseThatWaitsLeavesWhileTheLimitHasRoom) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    handshake_one_push_no_window(protocol, io);
    for (const uint32_t id : {2u, 4u, 6u}) {
        EXPECT_FALSE(protocol.send_push_promise(1, id, make_promised_request("https://example.test/" + std::to_string(id))).has_value());
    }
    for (const uint32_t id : {2u, 4u, 6u}) {
        EXPECT_TRUE(protocol.send_response(id, pushed_response("abc"))); // 2 opens; 4 and 6 wait
    }
    EXPECT_FALSE(headers_sent_on(io.output, 4));
    EXPECT_FALSE(headers_sent_on(io.output, 6));
    push_frame(io, FrameType::SETTINGS, 0, 0, encode_settings_payload({{Http2SettingIdentifier::SETTINGS_MAX_CONCURRENT_STREAMS, 3}}));
    drive(protocol, io);
    EXPECT_TRUE(headers_sent_on(io.output, 4));
    EXPECT_TRUE(headers_sent_on(io.output, 6)) << "the second response that waited, room left for it";
    EXPECT_EQ(most_pushed_streams_open_at_once(io.output), 3u);
    EXPECT_TRUE(protocol.ok());
}

// ===========================================================================
// A response that has to wait is judged first, as any response is (Huly QB-1202): one the server can never send -- a
// connection-specific field (RFC 9113 section 8.2.2), a header list past the client's SETTINGS_MAX_HEADER_LIST_SIZE --
// is refused at once, its stream reset, and nothing goes out on it once there is room. It was accepted, kept, and
// refused later, from the drain, with send_response() long since returned true.
// ===========================================================================
TEST(HTTP2ServerProtocol, AResponseThatHasToWaitIsJudgedFirst) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    // 200 octets: a promise's list, 179, fits it -- a promise is held to it too (Huly QB-1240) -- the wide response's not.
    handshake_one_push_no_window(protocol, io, {{Http2SettingIdentifier::SETTINGS_MAX_HEADER_LIST_SIZE, 200}});
    for (const uint32_t id : {2u, 4u, 6u}) {
        EXPECT_FALSE(protocol.send_push_promise(1, id, make_promised_request("https://example.test/" + std::to_string(id))).has_value());
    }
    EXPECT_TRUE(protocol.send_response(2, pushed_response("abc"))); // opens stream 2: the limit is full
    qb::http::Response connection_specific = pushed_response("def");
    connection_specific.set_header("connection", "close");
    EXPECT_FALSE(protocol.send_response(4, connection_specific)) << "a field HTTP/2 cannot carry, refused at once";
    EXPECT_EQ(last_rst_stream_error(io.output, 4), ErrorCode::INTERNAL_ERROR);
    qb::http::Response wide = pushed_response("ghi");
    wide.set_header("x-a", std::string(200, '{'));
    EXPECT_FALSE(protocol.send_response(6, wide)) << "past the client's header-list bound, refused at once";
    EXPECT_EQ(last_rst_stream_error(io.output, 6), ErrorCode::INTERNAL_ERROR);

    make_window_update_frame(io, 0, 100);
    make_window_update_frame(io, 2, 100); // stream 2 ends: room
    drive(protocol, io);
    EXPECT_FALSE(headers_sent_on(io.output, 4));
    EXPECT_FALSE(headers_sent_on(io.output, 6));
    EXPECT_TRUE(protocol.ok());
}

// ===========================================================================
// RFC 9113 section 6.5.2 bounds the header list at the client's SETTINGS_MAX_HEADER_LIST_SIZE: a list of exactly that
// size is within it and sent, a byte more is refused (Huly QB-1235).
// ===========================================================================
TEST(HTTP2ServerProtocol, AResponseExactlyAtTheClientsHeaderListBoundIsSent) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    push_preface(io);
    push_frame(io, FrameType::SETTINGS, 0, 0, encode_settings_payload({{Http2SettingIdentifier::SETTINGS_MAX_HEADER_LIST_SIZE, 100}}));
    drive(protocol, io);
    open_get_stream_end_stream(protocol, io, 1, "/at");
    open_get_stream_end_stream(protocol, io, 3, "/past");
    // :status 200 counts 7 + 3 + 32 = 42 octets, x-c and 23 octets 3 + 23 + 32 = 58: 100 in all.
    qb::http::Response at;
    at.status() = qb::http::status::OK;
    at.set_header("x-c", std::string(23, 'c'));
    qb::http::Response past = at;
    past.set_header("x-c", std::string(24, 'c'));
    EXPECT_FALSE(protocol.send_response(3, past)) << "a byte past the bound";
    EXPECT_EQ(last_rst_stream_error(io.output, 3), ErrorCode::INTERNAL_ERROR);
    EXPECT_TRUE(protocol.send_response(1, at)) << "exactly the bound";
    EXPECT_TRUE(headers_sent_on(io.output, 1));
    EXPECT_TRUE(protocol.ok());
}

// ===========================================================================
// RFC 9113 section 5.1: an endpoint that ends a stream "might receive a WINDOW_UPDATE or RST_STREAM frame from its peer
// in the time before the peer receives and processes the frame that closes the stream" (section 6.9: "A receiver MUST
// NOT treat this as an error"); section 5.1.1: a stream identifier is idle only above the largest the sender used -- for
// a pushed stream, the largest promised. A pushed stream that ended is erased, and a WINDOW_UPDATE or a
// RST_STREAM the client sent on it before it saw the end was judged against the client's own ids -- idle, GOAWAY
// (PROTOCOL_ERROR), every stream of the connection lost (Huly QB-1239). A pushed id never promised stays idle. And a
// client that cancels the pushes it does not want is no Rapid Reset: its resets of pushed streams counted toward it.
// ===========================================================================
TEST(HTTP2ServerProtocol, AFrameOnAPushedStreamThatEndedIsIgnored) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    handshake_push_enabled(protocol, io, 10);
    open_get_stream_end_stream(protocol, io, 1, "/parent");
    EXPECT_FALSE(protocol.send_push_promise(1, 2, make_promised_request("https://example.test/a")).has_value());
    qb::http::Response empty;
    empty.status() = qb::http::status::NO_CONTENT;
    EXPECT_TRUE(protocol.send_response(2, empty)); // ends at once: the stream is erased
    EXPECT_TRUE(protocol.is_stream_closed(2));
    const auto goaways_sent = [&] {
        std::size_t n = 0;
        for (const auto &f : parse_emitted_frames(io.output))
            n += f.type == FrameType::GOAWAY ? 1u : 0u;
        return n;
    };
    make_window_update_frame(io, 2, 100);
    push_frame(io, FrameType::RST_STREAM, 0, 2, {0x00, 0x00, 0x00, 0x08}); // CANCEL, crossing the end
    drive(protocol, io);
    EXPECT_TRUE(protocol.ok()) << "a frame on a pushed stream that ended closed the connection";
    EXPECT_EQ(goaways_sent(), 0u);

    make_window_update_frame(io, 4, 100); // never promised
    drive(protocol, io);
    EXPECT_FALSE(protocol.ok()) << "a pushed stream never promised is idle";
    EXPECT_EQ(goaways_sent(), 1u);

    // A RST_STREAM likewise.
    Http2FakeIO    reset_io;
    ServerProtocol reset_protocol(reset_io);
    handshake_push_enabled(reset_protocol, reset_io, 10);
    open_get_stream_end_stream(reset_protocol, reset_io, 1, "/parent");
    EXPECT_FALSE(reset_protocol.send_push_promise(1, 2, make_promised_request("https://example.test/a")).has_value());
    push_frame(reset_io, FrameType::RST_STREAM, 0, 4, {0x00, 0x00, 0x00, 0x08}); // never promised
    drive(reset_protocol, reset_io);
    EXPECT_FALSE(reset_protocol.ok()) << "a reset of a pushed stream never promised is a reset of an idle stream";
    bool goaway = false;
    for (const auto &f : parse_emitted_frames(reset_io.output))
        goaway = goaway || f.type == FrameType::GOAWAY;
    EXPECT_TRUE(goaway);
    ASSERT_TRUE(reset_protocol.get_last_error_code().has_value());
    EXPECT_EQ(*reset_protocol.get_last_error_code(), ErrorCode::PROTOCOL_ERROR);
}

TEST(HTTP2ServerProtocol, AClientCancellingPushesIsNoRapidReset) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    handshake_push_enabled(protocol, io);
    open_get_stream_end_stream(protocol, io, 1, "/parent");
    open_get_stream_end_stream(protocol, io, 401,
                               "/late"); // pushes 2..220 lie below the highest client id, so a guard counting pushed resets would count them
    ASSERT_TRUE(protocol.ok());
    constexpr uint32_t pushes = ::qb::http2::protocol_limits::MAX_RAPID_RESETS + 10;
    for (uint32_t i = 1; i <= pushes; ++i) {
        ASSERT_FALSE(protocol.send_push_promise(1, 2 * i, make_promised_request("https://example.test/" + std::to_string(i))).has_value());
    }
    for (uint32_t i = 1; i <= pushes; ++i) {
        push_frame(io, FrameType::RST_STREAM, 0, 2 * i, {0x00, 0x00, 0x00, 0x08}); // CANCEL: the client wants none
    }
    drive(protocol, io);
    EXPECT_TRUE(protocol.ok()) << pushes << " pushes cancelled by the client counted as a Rapid Reset";
    for (uint32_t i = 1; i <= pushes; ++i) {
        EXPECT_TRUE(protocol.is_stream_closed(2 * i)) << 2 * i;
    }
}

namespace qb1202_observer_test {

/// A fake IO whose observers act on the protocol while it notifies them, as an application's may.
struct ObservingIO : Http2FakeIO {
    using Http2FakeIO::on;
    std::function<void(const qb::protocol::http2::Http2StreamErrorEvent &)> on_stream_error;
    std::function<void(const qb::protocol::http2::Http2GoAwayEvent &)>      on_goaway;
    void
    on(const qb::protocol::http2::Http2StreamErrorEvent &event) {
        Http2FakeIO::on(event);
        if (on_stream_error)
            on_stream_error(event);
    }
    void
    on(const qb::protocol::http2::Http2GoAwayEvent &event) {
        Http2FakeIO::on(event);
        if (on_goaway)
            on_goaway(event);
    }
};
using ObservedProtocol = qb::protocol::http2::ServerHttp2Protocol<ObservingIO>;

/// A push-enabled client allowing @p max_concurrent pushed streams and no stream window, its GET on stream 1 complete.
void
handshake(ObservedProtocol &protocol, ObservingIO &io, uint32_t max_concurrent) {
    push_preface(io);
    push_frame(io, FrameType::SETTINGS, 0, 0,
               encode_settings_payload(
                   {{Http2SettingIdentifier::SETTINGS_ENABLE_PUSH, 1},
                    {Http2SettingIdentifier::SETTINGS_MAX_CONCURRENT_STREAMS, max_concurrent},
                    {Http2SettingIdentifier::SETTINGS_INITIAL_WINDOW_SIZE, 0}}));
    drive(protocol, io);
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1,
               encode_hpack_headers(default_request_headers("/parent")));
    drive(protocol, io);
}

} // namespace qb1202_observer_test

// ===========================================================================
// RFC 9113 section 6.8: "Receivers of a GOAWAY frame MUST NOT open additional streams" -- from an observer of the
// GOAWAY too (Huly QB-1202): the handler notified the application before it cancelled the promised streams,
// and a promised stream answered there opened, its HEADERS sent after the GOAWAY. It is refused, and closed as the GOAWAY
// says: one RST_STREAM(CANCEL) at or below its last-stream-id, no frame above it or on an error GOAWAY -- whether the
// application answers from Http2GoAwayEvent or from a stream's Http2StreamErrorEvent inside the handler's loop.
// ===========================================================================
TEST(HTTP2ServerProtocol, APromisedStreamAnsweredFromAGoawayObserverNeverOpens) {
    using namespace qb1202_observer_test;
    struct Case {
        uint32_t    answered;    // the promised stream the observer answers
        uint32_t    last_stream; // the GOAWAY's last-stream-id
        ErrorCode   code;
        const char *what;
    };
    for (const Case c :
         {Case{2, 4, ErrorCode::NO_ERROR, "at or below the bound: cancelled"},
          Case{4, 2, ErrorCode::NO_ERROR, "above the bound: dropped without a frame"},
          Case{2, 4, ErrorCode::INTERNAL_ERROR, "an error GOAWAY: no frame"}}) {
        SCOPED_TRACE(c.what);
        ObservingIO      io;
        ObservedProtocol protocol(io);
        handshake(protocol, io, 2);
        for (const uint32_t id : {2u, 4u}) {
            EXPECT_FALSE(protocol.send_push_promise(1, id, make_promised_request("https://example.test/" + std::to_string(id))).has_value());
        }
        qb::http::Response empty;
        empty.status() = qb::http::status::NO_CONTENT;
        bool answered  = true;
        io.on_goaway   = [&](const auto &) {
            answered = protocol.send_response(c.answered, empty);
        };
        push_frame(io, FrameType::GOAWAY, 0, 0, make_goaway_payload(c.last_stream, c.code));
        drive(protocol, io);
        EXPECT_FALSE(answered) << "a promised stream answered after the client's GOAWAY";
        EXPECT_FALSE(headers_sent_on(io.output, c.answered)) << "a stream opened after the client's GOAWAY";
        std::size_t resets = 0;
        for (const auto &f : parse_emitted_frames(io.output))
            resets += (f.type == FrameType::RST_STREAM && f.stream_id == c.answered) ? 1u : 0u;
        const bool cancelled = c.code == ErrorCode::NO_ERROR && c.answered <= c.last_stream;
        EXPECT_EQ(resets, cancelled ? 1u : 0u) << "the frame the GOAWAY's code and last-stream-id call for, once";
        EXPECT_TRUE(protocol.is_stream_closed(2));
        EXPECT_TRUE(protocol.is_stream_closed(4));
    }
    // From the loop: the observer of the first stream the handler cancels answers the other, still reserved -- the map
    // walks in no fixed order, so whichever comes first.
    ObservingIO      io;
    ObservedProtocol protocol(io);
    handshake(protocol, io, 2);
    for (const uint32_t id : {2u, 4u}) {
        EXPECT_FALSE(protocol.send_push_promise(1, id, make_promised_request("https://example.test/" + std::to_string(id))).has_value());
    }
    qb::http::Response empty;
    empty.status()     = qb::http::status::NO_CONTENT;
    bool     answered  = true;
    uint32_t other     = 0;
    io.on_stream_error = [&](const qb::protocol::http2::Http2StreamErrorEvent &e) {
        if (other == 0) {
            other    = e.stream_id == 2 ? 4 : 2;
            answered = protocol.send_response(other, empty);
        }
    };
    push_frame(io, FrameType::GOAWAY, 0, 0, make_goaway_payload(4, ErrorCode::NO_ERROR));
    drive(protocol, io);
    ASSERT_NE(other, 0u);
    EXPECT_FALSE(answered) << "a promised stream answered from the handler's loop";
    for (const uint32_t id : {2u, 4u}) {
        EXPECT_FALSE(headers_sent_on(io.output, id)) << id;
        std::size_t resets = 0;
        for (const auto &f : parse_emitted_frames(io.output))
            resets += (f.type == FrameType::RST_STREAM && f.stream_id == id) ? 1u : 0u;
        EXPECT_EQ(resets, 1u) << id;
    }
}

// ===========================================================================
// Promised responses that wait leave in the order they were given (Huly QB-1202): one given from an observer
// of the stream whose close makes room -- before the drain runs -- went out ahead of the one waiting. It waits behind it.
// ===========================================================================
TEST(HTTP2ServerProtocol, AResponseGivenFromAnObserverWaitsBehindTheOneWaiting) {
    using namespace qb1202_observer_test;
    ObservingIO      io;
    ObservedProtocol protocol(io);
    handshake(protocol, io, 1);
    for (const uint32_t id : {2u, 4u, 6u}) {
        EXPECT_FALSE(protocol.send_push_promise(1, id, make_promised_request("https://example.test/" + std::to_string(id))).has_value());
    }
    EXPECT_TRUE(protocol.send_response(2, pushed_response("abc"))); // opens stream 2: the limit is full
    EXPECT_TRUE(protocol.send_response(4, pushed_response("def"))); // waits
    bool answered      = false;
    io.on_stream_error = [&](const qb::protocol::http2::Http2StreamErrorEvent &e) {
        if (e.stream_id == 2)
            answered = protocol.send_response(6, pushed_response("ghi"));
    };
    push_frame(io, FrameType::RST_STREAM, 0, 2, {0x00, 0x00, 0x00, 0x08}); // the client cancels stream 2: room
    drive(protocol, io);
    EXPECT_TRUE(answered);
    EXPECT_TRUE(headers_sent_on(io.output, 4)) << "the response waiting first";
    EXPECT_FALSE(headers_sent_on(io.output, 6)) << "a response given later went out ahead of the one waiting";
    make_window_update_frame(io, 0, 100);
    make_window_update_frame(io, 4, 100); // stream 4 ends: stream 6, waiting behind it, leaves
    drive(protocol, io);
    EXPECT_TRUE(headers_sent_on(io.output, 6)) << "the response given from the observer leaves in its turn";
    EXPECT_TRUE(protocol.ok());
}

// ===========================================================================
// A response that waits is judged again when it leaves, by the bounds then in force (Huly QB-1202): a client
// that lowered its SETTINGS_MAX_HEADER_LIST_SIZE meanwhile has it refused, its stream reset, nothing encoded.
// ===========================================================================
TEST(HTTP2ServerProtocol, AResponseThatWaitedIsJudgedAgainWhenItLeaves) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    handshake_one_push_no_window(protocol, io);
    for (const uint32_t id : {2u, 4u}) {
        EXPECT_FALSE(protocol.send_push_promise(1, id, make_promised_request("https://example.test/" + std::to_string(id))).has_value());
    }
    EXPECT_TRUE(protocol.send_response(2, pushed_response("abc")));
    qb::http::Response wide = pushed_response("def");
    wide.set_header("x-b", std::string(60, 'a')); // 95 octets of list, 137 with :status
    EXPECT_TRUE(protocol.send_response(4, wide)) << "within every bound when given: it waits";
    push_frame(io, FrameType::SETTINGS, 0, 0, encode_settings_payload({{Http2SettingIdentifier::SETTINGS_MAX_HEADER_LIST_SIZE, 100}}));
    make_window_update_frame(io, 0, 100);
    make_window_update_frame(io, 2, 100); // stream 2 ends: stream 4 leaves, under the bound now in force
    drive(protocol, io);
    EXPECT_FALSE(headers_sent_on(io.output, 4));
    EXPECT_EQ(last_rst_stream_error(io.output, 4), ErrorCode::INTERNAL_ERROR);
    EXPECT_TRUE(protocol.is_stream_closed(4));
    EXPECT_TRUE(protocol.ok());
}

// ===========================================================================
// A response that waited leaves whole -- its body, then its trailer section -- sent from the copy its stream keeps,
// which the stream's close erases as its trailer section ends it (Huly QB-1202: the path ASan watches).
// ===========================================================================
TEST(HTTP2ServerProtocol, AResponseThatWaitedLeavesWithItsBodyAndTrailers) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    handshake_one_push_no_window(protocol, io);
    for (const uint32_t id : {2u, 4u}) {
        EXPECT_FALSE(protocol.send_push_promise(1, id, make_promised_request("https://example.test/" + std::to_string(id))).has_value());
    }
    EXPECT_TRUE(protocol.send_response(2, pushed_response("abc")));
    qb::http::Response trailed = pushed_response("defgh");
    trailed.trailers().set_header("x-digest", "sha-256=x");
    EXPECT_TRUE(protocol.send_response(4, trailed)); // waits
    make_window_update_frame(io, 0, 100);
    make_window_update_frame(io, 4, 100); // stream 4's window, while it is reserved
    make_window_update_frame(io, 2, 100); // stream 2 ends: stream 4 leaves
    drive(protocol, io);
    std::size_t headers_on_4 = 0;
    bool        ended        = false;
    for (const auto &f : parse_emitted_frames(io.output)) {
        if (f.stream_id == 4 && f.type == FrameType::HEADERS) {
            ++headers_on_4;
            ended = ended || (f.flags & qb::protocol::http2::FLAG_END_STREAM);
        }
    }
    EXPECT_EQ(headers_on_4, 2u) << "the leading block and the trailer section";
    EXPECT_TRUE(ended) << "the trailer section ends the stream";
    EXPECT_EQ(sum_data_bytes(io.output, 4), 5u);
    EXPECT_TRUE(protocol.is_stream_closed(4));
    EXPECT_TRUE(protocol.ok());
}

// ===========================================================================
// RFC 9113 section 6.8, a GOAWAY that carries an error: every stream ends at once and the connection with them; the
// server sends no RST_STREAM for them, a promised stream at or below the last-stream-id included (Huly QB-1202).
// ===========================================================================
TEST(HTTP2ServerProtocol, AnErrorGoawayResetsNoStream) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    handshake_push_enabled(protocol, io, 10);
    open_get_stream_end_stream(protocol, io, 1, "/parent");
    for (const uint32_t id : {2u, 4u}) {
        EXPECT_FALSE(protocol.send_push_promise(1, id, make_promised_request("https://example.test/" + std::to_string(id))).has_value());
    }
    push_frame(io, FrameType::GOAWAY, 0, 0, make_goaway_payload(4, ErrorCode::INTERNAL_ERROR));
    drive(protocol, io);
    EXPECT_FALSE(protocol.ok());
    for (const auto &f : parse_emitted_frames(io.output)) {
        EXPECT_NE(f.type, FrameType::RST_STREAM) << "a RST_STREAM on stream " << f.stream_id << " after an error GOAWAY";
    }
}

// ===========================================================================
// A SETTINGS_MAX_HEADER_LIST_SIZE of 0 is a bound like any other (RFC 9113 section 6.5.2): no response list fits it, and
// every response is refused before it is encoded; the old comparison skipped a bound of 0 (Huly QB-1235).
// ===========================================================================
TEST(HTTP2ServerProtocol, AHeaderListBoundOfZeroRefusesEveryResponse) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    push_preface(io);
    push_frame(io, FrameType::SETTINGS, 0, 0, encode_settings_payload({{Http2SettingIdentifier::SETTINGS_MAX_HEADER_LIST_SIZE, 0}}));
    drive(protocol, io);
    open_get_stream_end_stream(protocol, io, 1, "/zero");
    qb::http::Response empty;
    empty.status() = qb::http::status::NO_CONTENT;
    EXPECT_FALSE(protocol.send_response(1, empty)) << ":status alone counts 42 octets";
    EXPECT_FALSE(headers_sent_on(io.output, 1));
    EXPECT_EQ(last_rst_stream_error(io.output, 1), ErrorCode::INTERNAL_ERROR);
    EXPECT_TRUE(protocol.ok());
}

// The Rapid Reset guard measures resets against the client streams OPENED (Huly QB-1244). A client may skip ids (RFC 9113
// §5.1.1), and it was measured against the highest id over two: one that opened 2^30+1 first, then a HEADERS(END_STREAM)
// and a RST_STREAM on each id after it, was counted more than 2^29 streams opened -- the guard asked for more resets than
// the ids left, and some 5 x 10^8 requests dispatched then cancelled on one connection were the amplification it bounds. It
// now trips as for a client that starts at 1: past MAX_RAPID_RESETS, resets more than half the streams opened.
TEST(HTTP2ServerProtocol, RapidResetCountsTheStreamsOpenedNotTheHighestId) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());
    const std::vector<uint8_t> rst_cancel{0x00, 0x00, 0x00, 0x08}; // CANCEL
    uint32_t                   sid = (1u << 30) + 1u;
    open_get_stream_end_stream(protocol, io, sid, "/high"); // the first id the client uses: none below it opens a stream
    ASSERT_TRUE(protocol.ok());
    int pairs = 0;
    for (sid += 2; pairs < 400 && io.goaway_count == 0; ++pairs, sid += 2) {
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, sid,
                   encode_hpack_headers(default_request_headers("/")));
        push_frame(io, FrameType::RST_STREAM, 0, sid, rst_cancel);
        drive(protocol, io);
    }
    EXPECT_EQ(io.goaway_count, 1) << "the guard did not trip after " << pairs << " HEADERS + RST_STREAM pairs";
    EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
    EXPECT_EQ(pairs, static_cast<int>(::qb::http2::protocol_limits::MAX_RAPID_RESETS) + 1) << "trips at the first reset past the limit";
}

// The positive control: a client that cancels fewer than half of the streams it opens is served, ids skipped or not --
// 400 requests, every third one reset (133 resets, past MAX_RAPID_RESETS), from id 1 and from id 1001.
TEST(HTTP2ServerProtocol, AClientCancellingFewerThanHalfItsStreamsIsServed) {
    for (const uint32_t first : {1u, 1001u}) {
        SCOPED_TRACE(first);
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        do_handshake(protocol, io);
        ASSERT_TRUE(protocol.ok());
        const std::vector<uint8_t> rst_cancel{0x00, 0x00, 0x00, 0x08}; // CANCEL
        int                        resets = 0;
        uint32_t                   sid    = first;
        for (int i = 0; i < 400; ++i, sid += 2) {
            push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, sid,
                       encode_hpack_headers(default_request_headers("/")));
            if (i % 3 == 2) {
                push_frame(io, FrameType::RST_STREAM, 0, sid, rst_cancel);
                ++resets;
            }
            drive(protocol, io);
            if (i % 3 != 2) {
                qb::http::Response answer; // served: the stream closes, and SETTINGS_MAX_CONCURRENT_STREAMS keeps room
                answer.status() = qb::http::status::OK;
                EXPECT_TRUE(protocol.send_response(sid, answer));
            }
        }
        EXPECT_GT(resets, static_cast<int>(::qb::http2::protocol_limits::MAX_RAPID_RESETS));
        EXPECT_EQ(io.goaway_count, 0) << resets << " resets of 400 streams tripped the guard";
        EXPECT_TRUE(protocol.ok());
        EXPECT_EQ(io.request_count, 400);
    }
}

// A protocol reset starts a new connection: the streams the last one opened no longer dilute its resets (Huly QB-1244).
TEST(HTTP2ServerProtocol, AProtocolResetForgetsTheStreamsOpened) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    for (uint32_t sid = 1; sid < 800; sid += 2) { // 400 streams opened, each served
        open_get_stream_end_stream(protocol, io, sid, "/");
        qb::http::Response answer;
        answer.status() = qb::http::status::OK;
        ASSERT_TRUE(protocol.send_response(sid, answer));
    }
    ASSERT_EQ(io.request_count, 400);

    protocol.reset();
    io.input.reset();
    io.output.reset();
    do_handshake(protocol, io);
    const std::vector<uint8_t> rst_cancel{0x00, 0x00, 0x00, 0x08}; // CANCEL
    int                        pairs = 0;
    for (uint32_t sid = 1; pairs < 400 && io.goaway_count == 0; ++pairs, sid += 2) {
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, sid,
                   encode_hpack_headers(default_request_headers("/")));
        push_frame(io, FrameType::RST_STREAM, 0, sid, rst_cancel);
        drive(protocol, io);
    }
    EXPECT_EQ(io.goaway_count, 1) << "the 400 streams of the connection before the reset diluted the resets";
    EXPECT_EQ(pairs, static_cast<int>(::qb::http2::protocol_limits::MAX_RAPID_RESETS) + 1);
}

namespace qb1244_test {

constexpr int max_resets = static_cast<int>(::qb::http2::protocol_limits::MAX_RAPID_RESETS);

/// HEADERS(END_STREAM) then RST_STREAM(CANCEL) on @p sid: one Rapid Reset pair.
void
reset_pair(Http2FakeIO &io, ServerProtocol &protocol, uint32_t sid) {
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, sid,
               encode_hpack_headers(default_request_headers("/")));
    push_frame(io, FrameType::RST_STREAM, 0, sid, {0x00, 0x00, 0x00, 0x08});
    drive(protocol, io);
}

} // namespace qb1244_test

// A stream the server refuses itself -- a malformed request, reset with PROTOCOL_ERROR; one over the field limits, answered
// 431 -- is no stream the client opened for the Rapid Reset guard: a client that sent one before each HEADERS + RST_STREAM
// pair counted as many streams opened as resets and was never tripped (Huly QB-1244). It trips at the 101st pair now.
TEST(HTTP2ServerProtocol, RapidResetIsNotDilutedByStreamsTheServerRefusesItself) {
    const std::vector<std::pair<std::string, std::vector<qb::protocol::hpack::HeaderField>>> refused{
        {"malformed: no :path", {{":method", "GET"}, {":scheme", "https"}, {":authority", "example.test"}}},
        {"over the field limits: 431", [] {
             auto fields = default_request_headers("/");
             fields.emplace_back("x-big", std::string(qb::http::protocol_limits::MAX_HEADER_VALUE_LENGTH + 1, 'v'));
             return fields;
         }()},
    };
    for (auto const &[label, fields] : refused) {
        SCOPED_TRACE(label);
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        do_handshake(protocol, io);
        int      pairs = 0;
        uint32_t sid   = 1;
        for (; pairs < 400 && io.goaway_count == 0; ++pairs, sid += 4) {
            push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, sid,
                       encode_hpack_headers(fields));
            drive(protocol, io);
            qb1244_test::reset_pair(io, protocol, sid + 2);
        }
        EXPECT_EQ(io.goaway_count, 1) << "the streams the server refused diluted the resets";
        EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
        EXPECT_EQ(pairs, qb1244_test::max_resets + 1);
        EXPECT_EQ(io.request_count, pairs) << "each pair's request reached the application";
    }
}

// Past MAX_RAPID_RESETS the guard trips when the resets pass half the streams opened (Huly QB-1244): 300 requests served,
// then HEADERS + RST_STREAM pairs -- r resets of 300 + r streams pass half at the 301st, not at the 101st.
TEST(HTTP2ServerProtocol, RapidResetWeighsTheResetsAgainstHalfTheStreamsOpened) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    uint32_t sid = 1;
    for (int i = 0; i < 300; ++i, sid += 2) {
        open_get_stream_end_stream(protocol, io, sid, "/");
        qb::http::Response answer;
        answer.status() = qb::http::status::OK;
        ASSERT_TRUE(protocol.send_response(sid, answer));
    }
    int pairs = 0;
    for (; pairs < 400 && io.goaway_count == 0; ++pairs, sid += 2) {
        qb1244_test::reset_pair(io, protocol, sid);
    }
    EXPECT_EQ(io.goaway_count, 1);
    EXPECT_EQ(pairs, 301) << "300 + r streams, r resets: past half at r = 301";
}

// A HEADERS on a closed id opens no stream (RST_STREAM(STREAM_CLOSED), nothing created): sent before each pair on the
// id of a request served and gone, it does not dilute the resets (Huly QB-1244).
TEST(HTTP2ServerProtocol, RapidResetIsNotDilutedByHeadersOnAClosedId) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    int      pairs = 0;
    uint32_t sid   = 3;
    open_get_stream_end_stream(protocol, io, 1, "/");
    qb::http::Response answer;
    answer.status() = qb::http::status::OK;
    ASSERT_TRUE(protocol.send_response(1, answer)); // served: stream 1 is closed and gone
    for (; pairs < 400 && io.goaway_count == 0; ++pairs, sid += 2) {
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1,
                   encode_hpack_headers(default_request_headers("/")));
        drive(protocol, io);
        qb1244_test::reset_pair(io, protocol, sid);
    }
    EXPECT_EQ(io.goaway_count, 1);
    EXPECT_EQ(pairs, qb1244_test::max_resets + 1) << "101 resets of 102 streams opened, stream 1 among them";
}

// The positive control for uploads: a stream the client cancels before its request is complete was opened, as before
// (Huly QB-1244) -- 400 requests, three uploads cancelled half-way in every eight: 150 resets of 400 streams, served. Were
// the cancelled uploads not counted opened, 150 resets would pass half of the 250 requests served.
TEST(HTTP2ServerProtocol, AClientCancellingSomeUploadsIsServed) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    auto post = default_request_headers("/upload");
    for (auto &field : post) {
        if (field.name == ":method") {
            field.value = "POST";
        }
    }
    uint32_t sid = 1;
    for (int i = 0; i < 400; ++i, sid += 2) {
        if (i % 8 >= 5) {
            push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS, sid, encode_hpack_headers(post));
            push_frame(io, FrameType::DATA, 0, sid, std::vector<uint8_t>(16, 'x'));
            push_frame(io, FrameType::RST_STREAM, 0, sid, {0x00, 0x00, 0x00, 0x08}); // cancelled before its end
            drive(protocol, io);
        } else {
            open_get_stream_end_stream(protocol, io, sid, "/");
            qb::http::Response answer;
            answer.status() = qb::http::status::OK;
            ASSERT_TRUE(protocol.send_response(sid, answer)) << "request " << i;
        }
    }
    EXPECT_EQ(io.goaway_count, 0) << "150 uploads cancelled of 400 streams tripped the guard";
    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(io.request_count, 250);
}

namespace qb1244_test {

/// A fake IO whose application answers inside the dispatch, as a synchronous handler does -- the stream is gone when the
/// client's RST_STREAM arrives -- or throws, for the requests @c throws names.
struct AnsweringIO : Http2FakeIO {
    using Http2FakeIO::on;
    std::function<void(uint32_t)> answer;
    std::function<bool(uint32_t)> throws;
    void
    on(qb::http::Request &&request, uint32_t stream_id) {
        Http2FakeIO::on(std::move(request), stream_id);
        if (throws && throws(stream_id)) {
            throw std::runtime_error("the handler failed");
        }
        if (answer) {
            answer(stream_id);
        }
    }
};
using AnsweringProtocol = qb::protocol::http2::ServerHttp2Protocol<AnsweringIO>;

} // namespace qb1244_test

// A request answered inside its dispatch was opened (Huly QB-1244): its stream is gone when the client's reset arrives,
// and the reset is counted all the same -- 400 requests answered synchronously, every third then reset (133), served.
TEST(HTTP2ServerProtocol, AClientCancellingFewerThanHalfOfRequestsAnsweredInTheDispatchIsServed) {
    qb1244_test::AnsweringIO       io;
    qb1244_test::AnsweringProtocol protocol(io);
    io.answer = [&protocol](uint32_t sid) {
        qb::http::Response answer;
        answer.status() = qb::http::status::OK;
        EXPECT_TRUE(protocol.send_response(sid, answer));
    };
    push_preface(io);
    push_frame(io, FrameType::SETTINGS, 0, 0, {});
    drive(protocol, io);
    uint32_t sid = 1;
    for (int i = 0; i < 400; ++i, sid += 2) {
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, sid,
                   encode_hpack_headers(default_request_headers("/")));
        if (i % 3 == 2) {
            push_frame(io, FrameType::RST_STREAM, 0, sid, {0x00, 0x00, 0x00, 0x08});
        }
        drive(protocol, io);
    }
    EXPECT_EQ(io.goaway_count, 0) << "133 resets of 400 requests answered in the dispatch tripped the guard";
    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(io.request_count, 400);
}

// A request whose handler throws was dispatched, work done: it counts as opened (Huly QB-1244) -- one before each
// HEADERS + RST_STREAM pair, 400 pairs: 400 resets of 800 streams, never past half.
TEST(HTTP2ServerProtocol, ARequestWhoseHandlerThrowsCountsAsOpened) {
    qb1244_test::AnsweringIO       io;
    qb1244_test::AnsweringProtocol protocol(io);
    io.throws = [](uint32_t sid) {
        return sid % 4 == 1;
    };
    push_preface(io);
    push_frame(io, FrameType::SETTINGS, 0, 0, {});
    drive(protocol, io);
    for (uint32_t sid = 1; sid < 1600; sid += 4) {
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, sid,
                   encode_hpack_headers(default_request_headers("/throws")));
        drive(protocol, io);
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, sid + 2,
                   encode_hpack_headers(default_request_headers("/")));
        push_frame(io, FrameType::RST_STREAM, 0, sid + 2, {0x00, 0x00, 0x00, 0x08});
        drive(protocol, io);
    }
    EXPECT_EQ(io.goaway_count, 0) << "the requests whose handler threw were not counted opened";
    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(io.request_count, 800);
}

namespace qb1244_test {

/// A frame on @p sid that makes the server reset the request it dispatched there -- the MadeYouReset family
/// (CVE-2025-8671): the client sends no RST_STREAM, the server resets the stream itself. (A WINDOW_UPDATE of 0 or a short
/// PRIORITY is a stream error since Huly QB-1270: AStreamErrorOnARequestInFlightCountsAgainstTheRapidResetCeiling.)
enum class provocation { data_after_end_stream, headers_after_end_stream, window_overflow };

void
provoke(Http2FakeIO &io, provocation how, uint32_t sid) {
    switch (how) {
        case provocation::data_after_end_stream:
            push_frame(io, FrameType::DATA, 0, sid, {'x'});
            break;
        case provocation::headers_after_end_stream:
            push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, sid,
                       encode_hpack_headers({{"x-trailer", "1"}}));
            break;
        case provocation::window_overflow:
            push_frame(io, FrameType::WINDOW_UPDATE, 0, sid, {0x7f, 0xff, 0xff, 0xff}); // past 2^31-1 with the initial window
            break;
    }
}

} // namespace qb1244_test

// MadeYouReset (CVE-2025-8671): a reset the server sends on a request it dispatched, for a frame of the client's -- DATA
// or HEADERS after END_STREAM, a window overflow --, counts against the Rapid Reset ceiling as the client's own
// RST_STREAM does (Huly QB-1244). A request, then such a frame, 400 pairs at most, for each of the three frames: one
// GOAWAY(ENHANCE_YOUR_CALM), at the 101st pair (MAX_RAPID_RESETS + 1), and the request of every pair was dispatched.
TEST(HTTP2ServerProtocol, AResetTheClientProvokesCountsAgainstTheRapidResetCeiling) {
    using qb1244_test::provocation;
    for (const auto how : {provocation::data_after_end_stream, provocation::headers_after_end_stream, provocation::window_overflow}) {
        SCOPED_TRACE(static_cast<int>(how));
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        do_handshake(protocol, io);
        int      pairs = 0;
        uint32_t sid   = 1;
        for (; pairs < 400 && io.goaway_count == 0; ++pairs, sid += 2) {
            push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, sid,
                       encode_hpack_headers(default_request_headers("/")));
            drive(protocol, io);
            qb1244_test::provoke(io, how, sid);
            drive(protocol, io);
        }
        EXPECT_EQ(io.goaway_count, 1) << "the resets the client provoked were never counted";
        EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
        EXPECT_EQ(pairs, qb1244_test::max_resets + 1);
        EXPECT_EQ(io.request_count, pairs) << "each provoked reset cancelled a dispatched request";
    }
}

// The server's own resets are not the client's (Huly QB-1244): 400 requests whose handler throws (INTERNAL_ERROR), and
// 400 answered with a field HTTP/2 cannot carry (PROTOCOL_ERROR, the application's fault), close no connection.
TEST(HTTP2ServerProtocol, TheServersOwnResetsAreNotCountedAgainstTheClient) {
    {
        qb1244_test::AnsweringIO       io;
        qb1244_test::AnsweringProtocol protocol(io);
        io.throws = [](uint32_t) {
            return true;
        };
        push_preface(io);
        push_frame(io, FrameType::SETTINGS, 0, 0, {});
        drive(protocol, io);
        for (uint32_t sid = 1; sid < 800; sid += 2) {
            push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, sid,
                       encode_hpack_headers(default_request_headers("/throws")));
            drive(protocol, io);
        }
        EXPECT_EQ(io.goaway_count, 0) << "the server's INTERNAL_ERROR resets were counted against the client";
        EXPECT_EQ(io.request_count, 400);
    }
    {
        qb1244_test::AnsweringIO       io;
        qb1244_test::AnsweringProtocol protocol(io);
        io.answer = [&protocol](uint32_t sid) {
            qb::http::Response invalid;
            invalid.status() = qb::http::status::OK;
            invalid.add_header("connection", "close"); // connection-specific: refused, INTERNAL_ERROR (Huly QB-1273)
            EXPECT_FALSE(protocol.send_response(sid, invalid));
        };
        push_preface(io);
        push_frame(io, FrameType::SETTINGS, 0, 0, {});
        drive(protocol, io);
        for (uint32_t sid = 1; sid < 800; sid += 2) {
            push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, sid,
                       encode_hpack_headers(default_request_headers("/invalid")));
            drive(protocol, io);
        }
        EXPECT_EQ(io.goaway_count, 0) << "the server's resets of the application's responses were counted";
        EXPECT_EQ(io.request_count, 400);
        EXPECT_EQ(io.last_stream_error, ErrorCode::INTERNAL_ERROR);
    }
}

// The browser pattern stays GOAWAY-free (Huly QB-1244): 400 requests with WINDOW_UPDATEs of their streams, every third
// cancelled by a RST_STREAM, the others answered -- no reset is provoked, 133 are the client's, of 400 streams.
TEST(HTTP2ServerProtocol, ABrowserReadingAndCancellingIsServed) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    uint32_t sid = 1;
    for (int i = 0; i < 400; ++i, sid += 2) {
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, sid,
                   encode_hpack_headers(default_request_headers("/")));
        push_frame(io, FrameType::WINDOW_UPDATE, 0, sid, {0x00, 0x01, 0x00, 0x00}); // 65536 more octets
        drive(protocol, io);
        if (i % 3 == 2) {
            push_frame(io, FrameType::RST_STREAM, 0, sid, {0x00, 0x00, 0x00, 0x08});
            drive(protocol, io);
        } else {
            qb::http::Response answer;
            answer.status() = qb::http::status::OK;
            answer.body()   = "ok";
            ASSERT_TRUE(protocol.send_response(sid, answer));
        }
    }
    EXPECT_EQ(io.goaway_count, 0);
    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(io.request_count, 400);
}

// A PRIORITY naming its own stream is ignored, not reset (Huly QB-1244): the requests stay in flight and hold their
// slots -- the 51st stream is refused -- so it frees no concurrency slot. RFC 9113 deprecates priority signals and keeps no
// self-dependency error (section 5.3.2; RFC 7540 section 5.3.1 had one), so ignoring it is the rule (Huly QB-1270).
TEST(HTTP2ServerProtocol, APriorityOnItsOwnStreamResetsNothing) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    uint32_t sid = 1;
    for (int i = 0; i < 51; ++i, sid += 2) {
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, sid,
                   encode_hpack_headers(default_request_headers("/")));
        push_frame(io, FrameType::PRIORITY, 0, sid,
                   {static_cast<uint8_t>(sid >> 24), static_cast<uint8_t>(sid >> 16), static_cast<uint8_t>(sid >> 8), static_cast<uint8_t>(sid),
                    0x10});
        drive(protocol, io);
    }
    EXPECT_FALSE(last_rst_stream_error(io.output, 1).has_value()) << "a PRIORITY on its own stream reset it";
    EXPECT_EQ(io.request_count, 50);
    EXPECT_EQ(last_rst_stream_error(io.output, 101), ErrorCode::REFUSED_STREAM) << "the 50 requests in flight hold the slots";
    EXPECT_EQ(io.goaway_count, 0);
}

// A provoked reset is weighed as the client's own RST_STREAM is (Huly QB-1244): 300 requests served, then HEADERS(END_STREAM)
// + DATA pairs -- r provoked resets of 300 + r requests pass half at the 301st, not at the 101st.
TEST(HTTP2ServerProtocol, AProvokedResetIsWeighedAgainstHalfTheStreamsOpened) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    uint32_t sid = 1;
    for (int i = 0; i < 300; ++i, sid += 2) {
        open_get_stream_end_stream(protocol, io, sid, "/");
        qb::http::Response answer;
        answer.status() = qb::http::status::OK;
        ASSERT_TRUE(protocol.send_response(sid, answer));
    }
    int pairs = 0;
    for (; pairs < 400 && io.goaway_count == 0; ++pairs, sid += 2) {
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, sid,
                   encode_hpack_headers(default_request_headers("/")));
        drive(protocol, io);
        qb1244_test::provoke(io, qb1244_test::provocation::data_after_end_stream, sid);
        drive(protocol, io);
    }
    EXPECT_EQ(io.goaway_count, 1);
    EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
    EXPECT_EQ(pairs, 301) << "300 + r requests, r provoked resets: past half at r = 301";
}

// A reset the client provokes before its request is dispatched -- a window overflow on an upload still open -- stops no
// application work: it is not counted (Huly QB-1244), as a stream the protocol layer refuses is not, where the client's
// own prompt RST_STREAM of that upload counts a reset and a stream opened. 400 such streams, no GOAWAY.
TEST(HTTP2ServerProtocol, AResetProvokedBeforeTheRequestIsDispatchedIsNotCounted) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    auto post = default_request_headers("/upload");
    for (auto &field : post) {
        if (field.name == ":method") {
            field.value = "POST";
        }
    }
    uint32_t sid = 1;
    for (int i = 0; i < 400; ++i, sid += 2) {
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS, sid, encode_hpack_headers(post));
        qb1244_test::provoke(io, qb1244_test::provocation::window_overflow, sid);
        drive(protocol, io);
        ASSERT_EQ(last_rst_stream_error(io.output, sid), ErrorCode::FLOW_CONTROL_ERROR);
    }
    EXPECT_EQ(io.goaway_count, 0);
    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(io.request_count, 0);
}

// The client's resets and the ones it provokes share one ceiling (Huly QB-1244): RST_STREAM pairs and DATA-after-END_STREAM
// pairs in turn trip at the 101st reset of either kind, not at the 101st of each.
TEST(HTTP2ServerProtocol, TheClientsAndTheProvokedResetsShareOneCeiling) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    int      pairs = 0;
    uint32_t sid   = 1;
    for (; pairs < 400 && io.goaway_count == 0; ++pairs, sid += 2) {
        if (pairs % 2 == 0) {
            qb1244_test::reset_pair(io, protocol, sid);
        } else {
            push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, sid,
                       encode_hpack_headers(default_request_headers("/")));
            drive(protocol, io);
            qb1244_test::provoke(io, qb1244_test::provocation::data_after_end_stream, sid);
            drive(protocol, io);
        }
    }
    EXPECT_EQ(io.goaway_count, 1);
    EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
    EXPECT_EQ(pairs, qb1244_test::max_resets + 1) << "51 client resets and 50 provoked, one ceiling";
}

// ===========================================================================
// The Rapid Reset guard lets a client cancel late a request the server still has open (Huly QB-1282): a reset of an
// open stream counts only when PREMATURE -- no work done (no response begun, or a streamed one its producer still
// writes), the request dispatched (the stream created, while it is not) at most RAPID_RESET_WINDOW_SECONDS whole
// seconds before, Envoy's rule -- while one of a stream no longer open counts, but once on a stream the server ended
// when the request is past the window (the cancellation crossing the end of the stream). Counted over the connection's
// whole life, every reset cut a client that cancels the requests it gave up on. The clock is the fake io's, stepped by
// hand (Http2FakeIO::clock_seconds), and the requests go in waves of 40: the server lets a client hold 50 streams at
// once (APriorityOnItsOwnStreamResetsNothing), so each wave is reset before the next opens.
// ===========================================================================
namespace qb1282_test {

/// The requests of one wave: fewer than the 50 streams the server lets a client hold at once.
constexpr int wave = 40;

/// A wave of @ref wave GET requests on the ids from @p sid, each dispatched: @p sid is moved past them, and the first id
/// is returned.
uint32_t
open_wave(ServerProtocol &protocol, Http2FakeIO &io, uint32_t &sid) {
    const uint32_t first = sid;
    for (int i = 0; i < wave; ++i, sid += 2) {
        open_get_stream_end_stream(protocol, io, sid, "/");
    }
    return first;
}

/// A wave of @ref wave uploads on the ids from @p sid -- a POST's HEADERS without END_STREAM: a slot held, nothing
/// dispatched -- @p sid moved past them, the first id returned.
uint32_t
open_upload_wave(ServerProtocol &protocol, Http2FakeIO &io, uint32_t &sid) {
    auto post = default_request_headers("/upload");
    for (auto &field : post) {
        if (field.name == ":method") {
            field.value = "POST";
        }
    }
    const uint32_t first = sid;
    for (int i = 0; i < wave; ++i, sid += 2) {
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS, sid, encode_hpack_headers(post));
    }
    drive(protocol, io);
    return first;
}

/// RST_STREAM(CANCEL) on @p sid.
void
cancel(Http2FakeIO &io, uint32_t sid) {
    push_frame(io, FrameType::RST_STREAM, 0, sid, {0x00, 0x00, 0x00, 0x08});
}

/// An io that keeps no clock of its own -- the hook made private, so keeps_no_progress_clock does not see it -- as every
/// qb-io session: the guard reads the steady clock and the stream's created_at.
struct SteadyClockIO : Http2FakeIO {
private:
    using Http2FakeIO::no_progress_clock_seconds;
};
static_assert(!qb::protocol::http2::keeps_no_progress_clock<SteadyClockIO>);
using SteadyClockProtocol = qb::protocol::http2::ServerHttp2Protocol<SteadyClockIO>;

} // namespace qb1282_test

// The probe of the HTTP clients' destruction contract: a client that cancels the requests it gave
// up on -- Go's and Node's clients reset a stream at its deadline -- against a slow server, which answers none. Three
// waves of 40 requests, each reset two seconds after it opened. Counted over the connection's life, the 101st reset --
// more than MAX_RAPID_RESETS, more than half of the 120 streams opened -- closed the connection; none is premature now:
// served, a request after them dispatched. Not counted, and not merely deferred: they are opened streams, which license
// as many premature resets (the ratio has no decay, RAPID_RESET_WINDOW_SECONDS) -- HEADERS + RST_STREAM pairs after them
// trip the guard at the 122nd, when 122 counted resets pass half of the 243 streams opened (the 120, the request after
// them and the pairs).
TEST(HTTP2ServerProtocol, AClientCancellingTheRequestsItGaveUpOnIsServed) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    ASSERT_TRUE(protocol.ok());
    uint32_t sid = 1;
    for (int w = 0; w < 3; ++w) {
        const uint32_t first = qb1282_test::open_wave(protocol, io, sid);
        ASSERT_EQ(io.request_count, qb1282_test::wave * (w + 1)) << "a request of the wave was not dispatched";
        io.clock_seconds += 2; // the client's deadline, past the window
        for (uint32_t s = first; s < sid; s += 2) {
            qb1282_test::cancel(io, s);
        }
        drive(protocol, io);
    }
    EXPECT_EQ(io.goaway_count, 0) << "120 requests cancelled at their deadline closed the connection";
    EXPECT_TRUE(protocol.ok());
    open_get_stream_end_stream(protocol, io, sid, "/after");
    sid += 2;
    EXPECT_EQ(io.request_count, 3 * qb1282_test::wave + 1) << "a request after the cancellations was not dispatched";
    int pairs = 0;
    for (; pairs < 400 && io.goaway_count == 0; ++pairs, sid += 2) {
        qb1244_test::reset_pair(io, protocol, sid);
    }
    EXPECT_EQ(io.goaway_count, 1);
    EXPECT_EQ(pairs, 3 * qb1282_test::wave + 2) << "the late cancellations were counted, or licensed nothing";
}

// The documented window: a request at most one whole second old, less than two seconds -- Envoy's default.
static_assert(::qb::http2::protocol_limits::RAPID_RESET_WINDOW_SECONDS == 1, "the window documented and tested below");

// A stream the CLIENT reset is not one the server ended: its second RST_STREAM crosses nothing. Three waves of 40 requests
// cancelled two seconds after their dispatch (late, not counted), then a second RST_STREAM on each of the 120 ids: each a
// frame on a closed stream that frees nothing, counted -- the 101st trips the guard.
TEST(HTTP2ServerProtocol, ASecondResetOfAStreamTheClientResetCounts) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    uint32_t sid = 1;
    for (int w = 0; w < 3; ++w) {
        const uint32_t first = qb1282_test::open_wave(protocol, io, sid);
        io.clock_seconds += 2;
        for (uint32_t s = first; s < sid; s += 2) {
            qb1282_test::cancel(io, s);
        }
        drive(protocol, io);
    }
    ASSERT_EQ(io.goaway_count, 0) << "late cancellations were counted";
    int again = 0;
    for (uint32_t s = 1; s < sid && io.goaway_count == 0; s += 2, ++again) {
        qb1282_test::cancel(io, s);
        drive(protocol, io);
    }
    EXPECT_EQ(io.goaway_count, 1) << "second resets of streams the client reset were spared";
    EXPECT_EQ(again, qb1244_test::max_resets + 1);
}

// The streams the server ended are remembered per class of client ids, ERASED_STREAMS (64) of them: 100 HEADERS +
// RST_STREAM pairs (100 resets counted), then 50 requests the server answers two seconds after their dispatch, all 50
// erased before the client's 50 RST_STREAMs land -- each spared, no GOAWAY; then a second RST_STREAM on the first of them
// counts, the 101st: GOAWAY. Fewer slots, or a slot by the id itself, forget some of the 50; a slot not forgotten, or
// an id not checked, spares the second reset too.
TEST(HTTP2ServerProtocol, AnOldStreamTheServerEndedIsRememberedAmongTheLast64) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    uint32_t sid = 1;
    for (int i = 0; i < qb1244_test::max_resets; ++i, sid += 2) {
        qb1244_test::reset_pair(io, protocol, sid);
    }
    ASSERT_EQ(io.goaway_count, 0);
    const uint32_t first = sid;
    for (int i = 0; i < 50; ++i, sid += 2) {
        open_get_stream_end_stream(protocol, io, sid, "/");
    }
    io.clock_seconds += 2;
    for (uint32_t s = first; s < sid; s += 2) {
        qb::http::Response timeout;
        timeout.status() = qb::http::status::GATEWAY_TIMEOUT;
        ASSERT_TRUE(protocol.send_response(s, timeout));
    }
    for (uint32_t s = first; s < sid && io.goaway_count == 0; s += 2) {
        qb1282_test::cancel(io, s);
        drive(protocol, io);
    }
    EXPECT_EQ(io.goaway_count, 0) << "a reset crossing the end of one of the last 50 streams the server ended was counted";
    qb1282_test::cancel(io, first);
    drive(protocol, io);
    EXPECT_EQ(io.goaway_count, 1) << "a second reset of a stream already spared was spared";
    EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
}

// A stream the server refused after creating it -- a malformed request, reset before its dispatch (PROTOCOL_ERROR) -- is
// one the server ended. 100 HEADERS + RST_STREAM pairs (100 counted), then 50 malformed requests, each refused: a client
// RST_STREAM on each two seconds after its creation is spared (no GOAWAY), and a second one on the first counts, the
// 101st (GOAWAY); in the same second, the first reset counts, the 101st.
TEST(HTTP2ServerProtocol, AResetCrossingTheRefusalOfAStreamIsSparedWhenLate) {
    for (const bool late : {true, false}) {
        SCOPED_TRACE(late ? "late" : "young");
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        do_handshake(protocol, io);
        uint32_t sid = 1;
        for (int i = 0; i < qb1244_test::max_resets; ++i, sid += 2) {
            qb1244_test::reset_pair(io, protocol, sid);
        }
        const auto     malformed = encode_hpack_headers({{":method", "GET"}, {":scheme", "https"}, {":authority", "example.test"}}); // no :path
        const uint32_t first     = sid;
        for (int i = 0; i < 50; ++i, sid += 2) {
            push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, sid, malformed);
            drive(protocol, io);
            ASSERT_EQ(last_rst_stream_error(io.output, sid), ErrorCode::PROTOCOL_ERROR) << "refused before its dispatch";
        }
        ASSERT_EQ(io.request_count, qb1244_test::max_resets);
        ASSERT_EQ(io.goaway_count, 0);
        if (late) {
            io.clock_seconds += 2;
        }
        int resets = 0;
        for (uint32_t s = first; s < sid && io.goaway_count == 0; s += 2, ++resets) {
            qb1282_test::cancel(io, s);
            drive(protocol, io);
        }
        if (late) {
            EXPECT_EQ(io.goaway_count, 0) << "late resets of streams the server refused were counted";
            qb1282_test::cancel(io, first);
            drive(protocol, io);
            EXPECT_EQ(io.goaway_count, 1) << "a second reset of a refused stream already spared was spared";
        } else {
            EXPECT_EQ(io.goaway_count, 1) << "young resets of streams the server refused were not counted";
            EXPECT_EQ(resets, 1);
        }
    }
}

// A slot holds the LAST stream of its class the server erased: 100 HEADERS + RST_STREAM pairs (100 counted), then stream
// 201 held open, 63 requests answered at once (203 to 327, one per other class), stream 329 held open -- the class of
// 201. Two seconds later the server answers 201, then 329, which takes the slot: the client's late RST_STREAM on 329 is
// spared, the one on 201 -- replaced -- counts, the 101st: GOAWAY.
TEST(HTTP2ServerProtocol, AStreamTheServerEndedIsForgottenWhenTheLastOfItsClassReplacesIt) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    uint32_t sid = 1;
    for (int i = 0; i < qb1244_test::max_resets; ++i, sid += 2) {
        qb1244_test::reset_pair(io, protocol, sid);
    }
    ASSERT_EQ(sid, 201u);
    open_get_stream_end_stream(protocol, io, 201, "/held");
    for (sid = 203; sid <= 327; sid += 2) {
        open_get_stream_end_stream(protocol, io, sid, "/");
        qb::http::Response answer;
        answer.status() = qb::http::status::OK;
        ASSERT_TRUE(protocol.send_response(sid, answer));
    }
    open_get_stream_end_stream(protocol, io, 329, "/held");
    io.clock_seconds += 2;
    for (const uint32_t s : {201u, 329u}) {
        qb::http::Response timeout;
        timeout.status() = qb::http::status::GATEWAY_TIMEOUT;
        ASSERT_TRUE(protocol.send_response(s, timeout));
    }
    qb1282_test::cancel(io, 329);
    drive(protocol, io);
    EXPECT_EQ(io.goaway_count, 0) << "the late reset of the last stream of its class was counted";
    qb1282_test::cancel(io, 201);
    drive(protocol, io);
    EXPECT_EQ(io.goaway_count, 1) << "the reset of a stream its class's last replaced was spared";
}

// The slots remember the CLIENT's streams (odd ids), never a stream the server pushed: push enabled, 100 HEADERS +
// RST_STREAM pairs (100 counted), then stream 201 held open and stream 200 promised on it -- the class of 201, slot 36.
// Two seconds later the server answers 201, then the pushed 200, ended after it: the client's late RST_STREAM on 201 is
// spared. Remembering the push too would replace 201 in its slot, and that reset would count, the 101st: GOAWAY.
TEST(HTTP2ServerProtocol, AStreamTheServerPushedReplacesNoClientStreamInItsSlot) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    handshake_push_enabled(protocol, io);
    ASSERT_TRUE(protocol.ok());
    uint32_t sid = 1;
    for (int i = 0; i < qb1244_test::max_resets; ++i, sid += 2) {
        qb1244_test::reset_pair(io, protocol, sid);
    }
    ASSERT_EQ(sid, 201u);
    ASSERT_EQ(io.goaway_count, 0);
    open_get_stream_end_stream(protocol, io, 201, "/held");
    ASSERT_FALSE(protocol.send_push_promise(201, 200, make_promised_request()).has_value());
    io.clock_seconds += 2;
    for (const uint32_t s : {201u, 200u}) {
        qb::http::Response answer;
        answer.status() = qb::http::status::OK;
        ASSERT_TRUE(protocol.send_response(s, answer));
    }
    ASSERT_FALSE(protocol.has_streams()) << "201 or the pushed 200 was not ended and erased";
    qb1282_test::cancel(io, 201);
    drive(protocol, io);
    EXPECT_EQ(io.goaway_count, 0) << "a pushed stream the server ended replaced the client stream of its class";
    EXPECT_TRUE(protocol.ok());
}

// A crossing is weighed once: 99 HEADERS + RST_STREAM pairs (99 counted), then a request the server answers at once and
// the client's RST_STREAM on it in the same second -- young, counted (100), the stream forgotten -- and two seconds later
// a second RST_STREAM on the same id: no longer remembered, it counts, the 101st: GOAWAY.
TEST(HTTP2ServerProtocol, AYoungCrossingIsCountedAndForgotten) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    uint32_t sid = 1;
    for (int i = 0; i < qb1244_test::max_resets - 1; ++i, sid += 2) {
        qb1244_test::reset_pair(io, protocol, sid);
    }
    open_get_stream_end_stream(protocol, io, sid, "/");
    qb::http::Response answer;
    answer.status() = qb::http::status::OK;
    ASSERT_TRUE(protocol.send_response(sid, answer));
    qb1282_test::cancel(io, sid);
    drive(protocol, io);
    ASSERT_EQ(io.goaway_count, 0) << "100 resets counted: not past the floor";
    io.clock_seconds += 2;
    qb1282_test::cancel(io, sid);
    drive(protocol, io);
    EXPECT_EQ(io.goaway_count, 1) << "a young crossing left the stream remembered, its second reset spared";
}

// The same client when its cancellation crosses the end of the request (RFC 9113 §5.1): the server answers each one -- a
// 504 at its own timeout -- or resets it, as the client gives up at its deadline two seconds after the dispatch, and
// each RST_STREAM lands on a stream already erased. Spared, once: three waves, no GOAWAY -- and a second RST_STREAM on
// each of the 120 ids, a frame that frees nothing, counts: the guard trips at the 101st. The same crossing within the
// window (the server answering and the client resetting 0 or 1 whole second after the dispatch) counts: the 101st trips
// the guard. The clock starts at 10 s: a stream's remembered start is its own, not the clock's origin.
TEST(HTTP2ServerProtocol, AClientCancellingAtItsDeadlineAsTheServerGivesUpIsServed) {
    for (const bool reset_by_the_server : {false, true}) {
        for (const std::int64_t after : {std::int64_t{2}, std::int64_t{0}, std::int64_t{1}}) {
            const bool late = after >= 2;
            SCOPED_TRACE(std::string(reset_by_the_server ? "reset by the server, " : "answered 504, ") + std::to_string(after) + " s");
            Http2FakeIO    io;
            ServerProtocol protocol(io);
            io.clock_seconds = 10;
            do_handshake(protocol, io);
            uint32_t sid    = 1;
            int      resets = 0;
            for (int w = 0; w < 3 && io.goaway_count == 0; ++w) {
                const uint32_t first = qb1282_test::open_wave(protocol, io, sid);
                ASSERT_EQ(io.request_count, qb1282_test::wave * (w + 1));
                io.clock_seconds += after;
                for (uint32_t s = first; s < sid && io.goaway_count == 0; s += 2, ++resets) {
                    if (reset_by_the_server) {
                        protocol.send_rst_stream(s, ErrorCode::CANCEL, "the server's own timeout");
                    } else {
                        qb::http::Response timeout;
                        timeout.status() = qb::http::status::GATEWAY_TIMEOUT;
                        ASSERT_TRUE(protocol.send_response(s, timeout));
                    }
                    ASSERT_TRUE(protocol.is_stream_closed(s)) << "the stream ended before the client's reset";
                    qb1282_test::cancel(io, s);
                    drive(protocol, io);
                }
            }
            if (!late) {
                EXPECT_EQ(io.goaway_count, 1) << "young resets crossing the end of their stream were not counted";
                EXPECT_EQ(resets, qb1244_test::max_resets + 1);
                continue;
            }
            EXPECT_EQ(io.goaway_count, 0) << "resets crossing the end of requests past the window were counted";
            EXPECT_TRUE(protocol.ok());
            int again = 0;
            for (uint32_t s = 1; s < sid && io.goaway_count == 0; s += 2, ++again) {
                qb1282_test::cancel(io, s);
                drive(protocol, io);
            }
            EXPECT_EQ(io.goaway_count, 1) << "a second reset of a stream already spared was not counted";
            EXPECT_EQ(again, qb1244_test::max_resets + 1);
        }
    }
}

// The window's edges (RAPID_RESET_WINDOW_SECONDS whole seconds, as Envoy counts a stream's lifetime), on the fake io's
// whole seconds: waves of 40 requests, each reset `after` seconds after it was dispatched. Within the window -- 0 or 1
// whole second, less than two, or a clock that reads earlier than the dispatch (-5) -- the resets are premature and the
// guard trips at the 101st: more than MAX_RAPID_RESETS, more than half of the 120 streams then opened; two seconds
// after, none is, and four waves are reset.
TEST(HTTP2ServerProtocol, AResetCountsWithinTheWindowOfItsRequestsDispatch) {
    for (const std::int64_t after : {std::int64_t{-5}, std::int64_t{0}, std::int64_t{1}, std::int64_t{2}}) {
        SCOPED_TRACE(after);
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        do_handshake(protocol, io);
        uint32_t sid    = 1;
        int      resets = 0;
        for (int w = 0; w < 4 && io.goaway_count == 0; ++w) {
            const uint32_t first = qb1282_test::open_wave(protocol, io, sid);
            ASSERT_EQ(io.request_count, qb1282_test::wave * (w + 1));
            io.clock_seconds += after;
            for (uint32_t s = first; s < sid && io.goaway_count == 0; s += 2, ++resets) {
                qb1282_test::cancel(io, s);
                drive(protocol, io);
            }
        }
        if (after < 2) {
            EXPECT_EQ(io.goaway_count, 1);
            EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
            EXPECT_EQ(resets, qb1244_test::max_resets + 1);
        } else {
            EXPECT_EQ(io.goaway_count, 0) << "resets two seconds after their requests' dispatch were counted";
            EXPECT_TRUE(protocol.ok());
            EXPECT_EQ(resets, 4 * qb1282_test::wave);
        }
    }
}

// The window opens at the request's DISPATCH, not at its stream's creation: an upload held open two seconds -- its slot
// held, nothing dispatched -- then completed by its last DATA and reset in the same write abandons a request the moment it
// is dispatched, the attack itself. Waves of 40 such uploads: the guard trips at the 101st reset. A request whose header
// block a CONTINUATION ends two seconds after its HEADERS (END_STREAM on the HEADERS) is dispatched by the CONTINUATION:
// the same, one block at a time. Reset two seconds after the dispatch instead, both are late cancellations (the
// control): 160 resets, no GOAWAY.
TEST(HTTP2ServerProtocol, AResetCountsFromTheRequestsDispatchNotItsStreamsCreation) {
    for (const bool continuation : {false, true}) {
        for (const bool late : {false, true}) {
            SCOPED_TRACE(std::string(continuation ? "a CONTINUATION, " : "an upload, ") + (late ? "late" : "at once"));
            Http2FakeIO    io;
            ServerProtocol protocol(io);
            do_handshake(protocol, io);
            uint32_t sid    = 1;
            int      resets = 0;
            if (continuation) {
                const auto block = encode_hpack_headers(default_request_headers("/"));
                for (; resets < 4 * qb1282_test::wave && io.goaway_count == 0; ++resets, sid += 2) {
                    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_STREAM, sid, block); // no END_HEADERS
                    drive(protocol, io);
                    io.clock_seconds += 2; // the block held past the window
                    push_frame(io, FrameType::CONTINUATION, qb::protocol::http2::FLAG_END_HEADERS, sid, {});
                    drive(protocol, io);
                    ASSERT_EQ(io.request_count, resets + 1) << "the CONTINUATION dispatches the request";
                    if (late) {
                        io.clock_seconds += 2;
                    }
                    qb1282_test::cancel(io, sid);
                    drive(protocol, io);
                }
            } else {
                for (int w = 0; w < 4 && io.goaway_count == 0; ++w) {
                    const uint32_t first = qb1282_test::open_upload_wave(protocol, io, sid);
                    ASSERT_EQ(io.request_count, qb1282_test::wave * w) << "an upload was dispatched before its body ended";
                    io.clock_seconds += 2; // the slots held past the window
                    for (uint32_t s = first; s < sid; s += 2) {
                        push_frame(io, FrameType::DATA, qb::protocol::http2::FLAG_END_STREAM, s, std::vector<uint8_t>(16, 'x'));
                    }
                    drive(protocol, io);
                    ASSERT_EQ(io.request_count, qb1282_test::wave * (w + 1)) << "the last DATA dispatches each upload";
                    if (late) {
                        io.clock_seconds += 2;
                    }
                    for (uint32_t s = first; s < sid && io.goaway_count == 0; s += 2, ++resets) {
                        qb1282_test::cancel(io, s);
                        drive(protocol, io);
                    }
                }
            }
            if (late) {
                EXPECT_EQ(io.goaway_count, 0) << "resets two seconds after the dispatch were counted";
                EXPECT_TRUE(protocol.ok());
                EXPECT_EQ(resets, 4 * qb1282_test::wave);
            } else {
                EXPECT_EQ(io.goaway_count, 1) << "requests reset as their dispatch came were not counted";
                EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
                EXPECT_EQ(resets, qb1244_test::max_resets + 1);
            }
        }
    }
}

// A stream never dispatched is aged from its creation: an upload's HEADERS and its RST_STREAM in one write -- a slot
// taken and freed, nothing dispatched -- is a premature reset, counted with the stream opened, on the fake io's clock
// read at 10 s and on the steady clock: the 101st closes the connection, as it did when every reset counted.
TEST(HTTP2ServerProtocol, APromptCancellationOfAnUploadIsCountedFromItsCreation) {
    const auto run = [](auto &protocol, auto &io) {
        do_handshake(protocol, io);
        auto post = default_request_headers("/upload");
        for (auto &field : post) {
            if (field.name == ":method") {
                field.value = "POST";
            }
        }
        const auto block = encode_hpack_headers(post);
        int        pairs = 0;
        for (uint32_t sid = 1; pairs < 400 && io.goaway_count == 0; ++pairs, sid += 2) {
            push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS, sid, block);
            qb1282_test::cancel(io, sid);
            drive(protocol, io);
        }
        EXPECT_EQ(io.goaway_count, 1) << "prompt cancellations of uploads were not counted";
        EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
        EXPECT_EQ(pairs, qb1244_test::max_resets + 1);
        EXPECT_EQ(io.request_count, 0);
    };
    {
        SCOPED_TRACE("the fake io's clock at 10 s");
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        io.clock_seconds = 10;
        run(protocol, io);
    }
    {
        SCOPED_TRACE("the steady clock");
        qb1282_test::SteadyClockIO       io;
        qb1282_test::SteadyClockProtocol protocol(io);
        run(protocol, io);
    }
}

// A stream never dispatched counts as opened only with its counted reset: a late cancellation of an upload frees no
// application work and is not counted, so it must not dilute the ratio either. Ten rounds of 40 uploads held two
// seconds and then cancelled, and 20 HEADERS + RST_STREAM pairs: the pairs alone are weighed -- the guard trips at the
// 101st, as with no upload at all. Counted opened, each round's 40 cancellations licensed 40 more pairs, for ever.
TEST(HTTP2ServerProtocol, ALateCancellationOfAnUploadDilutesNoRapidReset) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    uint32_t sid   = 1;
    int      pairs = 0;
    for (int round = 0; round < 10 && io.goaway_count == 0; ++round) {
        const uint32_t first = qb1282_test::open_upload_wave(protocol, io, sid);
        io.clock_seconds += 2;
        for (uint32_t s = first; s < sid; s += 2) {
            qb1282_test::cancel(io, s);
        }
        drive(protocol, io);
        ASSERT_EQ(io.goaway_count, 0) << "late cancellations of uploads were counted";
        for (int i = 0; i < 20 && io.goaway_count == 0; ++i, ++pairs, sid += 2) {
            qb1244_test::reset_pair(io, protocol, sid);
        }
    }
    EXPECT_EQ(io.goaway_count, 1) << "the late cancellations diluted the pairs";
    EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
    EXPECT_EQ(pairs, qb1244_test::max_resets + 1);
}

// A reset after the response began is no Rapid Reset (Envoy: the stream has a response code): the server answered and
// its HEADERS left, the DATA waiting for the client's window (0) -- the stream still open. Waves of 40 such requests,
// each then reset within the window, by the client's RST_STREAM or by the server for a DATA the client sent after its
// END_STREAM (provoked, MadeYouReset): four waves, no GOAWAY. The same requests left unanswered trip the guard at the
// 101st reset (the control).
TEST(HTTP2ServerProtocol, AResetAfterTheResponseBeganIsNoRapidReset) {
    for (const bool provoked : {false, true}) {
        for (const bool answered : {true, false}) {
            SCOPED_TRACE(std::string(provoked ? "provoked, " : "the client's, ") + (answered ? "answered" : "unanswered"));
            Http2FakeIO    io;
            ServerProtocol protocol(io);
            handshake_with_initial_window(protocol, io, 0);
            uint32_t sid    = 1;
            int      resets = 0;
            for (int w = 0; w < 4 && io.goaway_count == 0; ++w) {
                const uint32_t first = qb1282_test::open_wave(protocol, io, sid);
                ASSERT_EQ(io.request_count, qb1282_test::wave * (w + 1));
                for (uint32_t s = first; answered && s < sid; s += 2) {
                    qb::http::Response response;
                    response.status() = qb::http::status::OK;
                    response.body()   = std::string(64, 'x');
                    ASSERT_TRUE(protocol.send_response(s, response));
                    ASSERT_TRUE(headers_sent_on(io.output, s)) << "the response began";
                    ASSERT_FALSE(protocol.is_stream_closed(s)) << "its DATA waits: the stream is still open";
                }
                for (uint32_t s = first; s < sid && io.goaway_count == 0; s += 2, ++resets) {
                    if (provoked) {
                        qb1244_test::provoke(io, qb1244_test::provocation::data_after_end_stream, s);
                    } else {
                        qb1282_test::cancel(io, s);
                    }
                    drive(protocol, io);
                    if (provoked) {
                        ASSERT_EQ(last_rst_stream_error(io.output, s), ErrorCode::STREAM_CLOSED) << "the DATA provoked no reset";
                    }
                }
            }
            if (answered) {
                EXPECT_EQ(io.goaway_count, 0) << "resets of requests whose response began were counted";
                EXPECT_TRUE(protocol.ok());
                EXPECT_EQ(resets, 4 * qb1282_test::wave);
            } else {
                EXPECT_EQ(io.goaway_count, 1) << "the control";
                EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
                EXPECT_EQ(resets, qb1244_test::max_resets + 1);
            }
        }
    }
}

// A streamed response its producer still writes is work going on: abandoning it young is abandoning work, as the attack
// does -- waves of 40 requests whose streamed response's HEADERS left, the stream open, each reset at once: the guard
// trips at the 101st. Reset two seconds after the dispatch, or once the producer ended the stream (its last piece
// waiting for the client's window, 0), they are not counted: four waves, no GOAWAY. The same, the reset provoked by a
// DATA after the client's END_STREAM (MadeYouReset).
TEST(HTTP2ServerProtocol, AResetOfAStreamedResponseCountsWhileItsProducerWrites) {
    enum class shape { writing_at_once, writing_late, ended_at_once, provoked_writing_at_once, provoked_ended_at_once };
    for (const auto how :
         {shape::writing_at_once, shape::writing_late, shape::ended_at_once, shape::provoked_writing_at_once, shape::provoked_ended_at_once}) {
        const bool provoked = how == shape::provoked_writing_at_once || how == shape::provoked_ended_at_once;
        const bool ended    = how == shape::ended_at_once || how == shape::provoked_ended_at_once;
        SCOPED_TRACE(static_cast<int>(how));
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        handshake_with_initial_window(protocol, io, 0);
        uint32_t sid    = 1;
        int      resets = 0;
        for (int w = 0; w < 4 && io.goaway_count == 0; ++w) {
            const uint32_t first = qb1282_test::open_wave(protocol, io, sid);
            ASSERT_EQ(io.request_count, qb1282_test::wave * (w + 1));
            for (uint32_t s = first; s < sid; s += 2) {
                qb::http::Response head;
                head.status() = qb::http::status::OK;
                ASSERT_TRUE(protocol.begin_streamed_response(s, head, false));
                if (ended) {
                    ASSERT_TRUE(protocol.write_streamed_body(s, std::string(64, 'x')));
                    ASSERT_TRUE(protocol.end_streamed_response(s, nullptr));
                }
                ASSERT_FALSE(protocol.is_stream_closed(s)) << "the streamed response goes on: the stream is still open";
            }
            if (how == shape::writing_late) {
                io.clock_seconds += 2;
            }
            for (uint32_t s = first; s < sid && io.goaway_count == 0; s += 2, ++resets) {
                if (provoked) {
                    qb1244_test::provoke(io, qb1244_test::provocation::data_after_end_stream, s);
                } else {
                    qb1282_test::cancel(io, s);
                }
                drive(protocol, io);
                if (provoked) {
                    ASSERT_EQ(last_rst_stream_error(io.output, s), ErrorCode::STREAM_CLOSED) << "the DATA provoked no reset";
                }
            }
        }
        if (how == shape::writing_at_once || how == shape::provoked_writing_at_once) {
            EXPECT_EQ(io.goaway_count, 1) << "resets of streamed responses still written were not counted";
            EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
            EXPECT_EQ(resets, qb1244_test::max_resets + 1);
        } else {
            EXPECT_EQ(io.goaway_count, 0) << "late resets, or resets of streams their producer ended, were counted";
            EXPECT_TRUE(protocol.ok());
            EXPECT_EQ(resets, 4 * qb1282_test::wave);
        }
    }
}

// On an io that keeps no clock of its own -- every qb-io session -- a request's age is its time on the steady clock since
// its dispatch (the stream's created_at for a request its creating HEADERS completed), truncated to whole seconds as
// Envoy truncates a stream's lifetime. 25 GETs reset 2.05 s after their dispatch are late, not counted; 15 GETs reset
// about 1.4 s after theirs are within the window (one whole second), counted; 9 uploads created with the 25, then
// completed by their last DATA and reset in the same write, are reset as their dispatch comes, counted. So HEADERS +
// RST_STREAM pairs after them trip the guard at the 77th, the 101st reset counted (15 + 9 + 77) of 126 streams opened
// -- the 25 counted, it trips at the 52nd; the uploads aged from their creation, at the 86th; the 15 read as late, at
// the 92nd. The test measures the 15's age on the steady clock itself: a host stalled long enough to make some of them
// two seconds old moves the trip to 92 less the number still counted, and only that range is let through.
TEST(HTTP2ServerProtocol, OnTheSteadyClockAResetTwoSecondsAfterTheDispatchIsLate) {
    qb1282_test::SteadyClockIO       io;
    qb1282_test::SteadyClockProtocol protocol(io);
    do_handshake(protocol, io);
    const auto get  = encode_hpack_headers(default_request_headers("/"));
    auto       post = default_request_headers("/upload");
    for (auto &field : post) {
        if (field.name == ":method") {
            field.value = "POST";
        }
    }
    const auto upload = encode_hpack_headers(post);
    using steady      = std::chrono::steady_clock;
    // A request is dispatched and reset inside one of these calls: one that a stop held for two seconds may have been
    // reset late, and stands for one premature reset fewer.
    int        held          = 0;
    const auto drive_at_once = [&] {
        const auto from = steady::now();
        drive(protocol, io);
        held += steady::now() - from >= std::chrono::seconds(2) ? 1 : 0;
    };
    const auto pair = [&](uint32_t sid) {
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, sid, get);
        qb1282_test::cancel(io, sid);
        drive_at_once();
    };
    uint32_t sid = 1;
    for (int i = 0; i < 25; ++i, sid += 2) {
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, sid, get);
    }
    const uint32_t first_upload = sid;
    for (int i = 0; i < 9; ++i, sid += 2) {
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS, sid, upload);
    }
    drive(protocol, io);
    std::this_thread::sleep_for(std::chrono::milliseconds(650));
    const uint32_t first_young = sid;
    for (int i = 0; i < 15; ++i, sid += 2) { // 49 streams held, under the 50 the server lets a client hold
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, sid, get);
    }
    const auto young_created_from = steady::now();
    drive(protocol, io);
    const auto young_created_until = steady::now();
    ASSERT_EQ(io.request_count, 40);
    std::this_thread::sleep_for(std::chrono::milliseconds(1400)); // the 25 and the 9: 2.05 s; the 15: some 1.4 s
    for (uint32_t s = 1; s < first_upload; s += 2) {
        qb1282_test::cancel(io, s);
    }
    drive(protocol, io);
    const auto young_reset_from = steady::now();
    for (uint32_t s = first_young; s < sid; s += 2) {
        qb1282_test::cancel(io, s);
    }
    drive(protocol, io);
    const auto young_reset_until = steady::now();
    for (uint32_t s = first_upload; s < first_young; s += 2) {
        push_frame(io, FrameType::DATA, qb::protocol::http2::FLAG_END_STREAM, s, std::vector<uint8_t>(16, 'x'));
        qb1282_test::cancel(io, s);
        drive_at_once();
    }
    ASSERT_EQ(io.request_count, 49) << "the last DATA dispatches each upload";
    EXPECT_EQ(io.goaway_count, 0);
    int pairs = 0;
    for (; pairs < 400 && io.goaway_count == 0; ++pairs, sid += 2) {
        pair(sid);
    }
    EXPECT_EQ(io.goaway_count, 1) << "premature resets on the steady clock were not counted";
    EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
    // The 15's age lies between these two: surely below two seconds, they were premature; surely at two or more, late.
    const auto at_least = young_reset_from - young_created_until, at_most = young_reset_until - young_created_from;
    if (at_most < std::chrono::seconds(2)) {
        EXPECT_TRUE(pairs >= 77 && pairs <= 77 + held)
            << pairs << " and not 77 -- 52: the late resets counted; 86: the uploads aged from their creation; 92: the 15 read as late";
    } else if (at_least >= std::chrono::seconds(2)) {
        EXPECT_TRUE(pairs >= 92 && pairs <= 92 + held) << pairs << ": a stalled host made the 15 late: 92 expected";
    } else {
        EXPECT_TRUE(pairs >= 77 && pairs <= 92 + held) << pairs << ": a stall split the 15 across two seconds";
    }
}

// A production io's age, without waiting (qb::protocol::http2::detail::steady_whole_seconds): the steady clock's elapsed
// time truncated toward zero to whole seconds, as Envoy truncates a stream's lifetime -- 1.999 s is 1 (premature), 2 s is
// 2 (late), a reading less than a second earlier than the start is 0 (truncated toward zero: earlier still, below 0),
// and the start's own value does not matter.
TEST(HTTP2ServerProtocol, AnAgeOnTheSteadyClockIsTruncatedToWholeSeconds) {
    using namespace std::chrono_literals;
    const auto ticks = [](std::chrono::nanoseconds d) {
        return static_cast<std::int64_t>(std::chrono::duration_cast<std::chrono::steady_clock::duration>(d).count());
    };
    for (const std::int64_t start : {std::int64_t{0}, ticks(3600s), ticks(-7s)}) {
        SCOPED_TRACE(start);
        EXPECT_EQ(qb::protocol::http2::detail::steady_whole_seconds(start, start), 0);
        EXPECT_EQ(qb::protocol::http2::detail::steady_whole_seconds(start, start + ticks(999ms)), 0);
        EXPECT_EQ(qb::protocol::http2::detail::steady_whole_seconds(start, start + ticks(1s)), 1);
        EXPECT_EQ(qb::protocol::http2::detail::steady_whole_seconds(start, start + ticks(1999ms)), 1);
        EXPECT_EQ(qb::protocol::http2::detail::steady_whole_seconds(start, start + ticks(2s)), 2);
        EXPECT_EQ(qb::protocol::http2::detail::steady_whole_seconds(start, start + ticks(2001ms)), 2);
        EXPECT_EQ(qb::protocol::http2::detail::steady_whole_seconds(start, start - ticks(500ms)), 0);
    }
}

// A response begun INSIDE the dispatch is a response begun: a handler that answers in the call with a body the client's
// window (0) holds back leaves its stream open, its HEADERS sent -- 400 such requests each reset at once draw no GOAWAY
// (the work is done). A handler that begins a STREAMED response in the call and goes on writing it is work going on: the
// same pairs trip the guard at the 101st, as they do answered and gone in the dispatch
// (RapidResetSurvivesSynchronousResponsesThatEraseTheStream).
TEST(HTTP2ServerProtocol, AResetOfAResponseBegunInTheDispatchCountsOnlyWhileItsProducerWrites) {
    for (const bool streamed : {false, true}) {
        SCOPED_TRACE(streamed ? "streamed, its producer writing" : "buffered, its body waiting");
        qb1244_test::AnsweringIO       io;
        qb1244_test::AnsweringProtocol protocol(io);
        io.answer = [&protocol, streamed](uint32_t sid) {
            qb::http::Response response;
            response.status() = qb::http::status::OK;
            if (streamed) {
                EXPECT_TRUE(protocol.begin_streamed_response(sid, response, false));
            } else {
                response.body() = std::string(64, 'x');
                EXPECT_TRUE(protocol.send_response(sid, response));
            }
            EXPECT_FALSE(protocol.is_stream_closed(sid)) << "the response goes on: the stream is still open";
        };
        push_preface(io);
        push_frame(io, FrameType::SETTINGS, 0, 0, encode_settings_payload({{Http2SettingIdentifier::SETTINGS_INITIAL_WINDOW_SIZE, 0}}));
        drive(protocol, io);
        const auto get   = encode_hpack_headers(default_request_headers("/"));
        int        pairs = 0;
        for (uint32_t sid = 1; pairs < 400 && io.goaway_count == 0; ++pairs, sid += 2) {
            push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, sid, get);
            qb1282_test::cancel(io, sid);
            drive(protocol, io);
        }
        EXPECT_TRUE(headers_sent_on(io.output, 1)) << "the response began in the dispatch";
        if (streamed) {
            EXPECT_EQ(io.goaway_count, 1) << "resets of streamed responses still written were not counted";
            EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
            EXPECT_EQ(pairs, qb1244_test::max_resets + 1);
        } else {
            EXPECT_EQ(io.goaway_count, 0) << "resets of responses begun in the dispatch were counted";
            EXPECT_TRUE(protocol.ok());
            EXPECT_EQ(io.request_count, 400);
        }
    }
}

// A response begun is one begun (Huly QB-1282, Http2ServerStream::response_sent): its HEADERS left and its DATA waits for
// the client's window (0), and no other response begins on the stream -- a streamed one, or a second send_response(),
// sent a second HEADERS on a stream whose response had begun, the second replacing the body still leaving.
TEST(HTTP2ServerProtocol, NoSecondResponseBeginsWhereAResponseBegan) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    handshake_with_initial_window(protocol, io, 0);
    open_get_stream_end_stream(protocol, io, 1, "/");
    qb::http::Response response;
    response.status() = qb::http::status::OK;
    response.body()   = std::string(64, 'x');
    ASSERT_TRUE(protocol.send_response(1, response));
    ASSERT_FALSE(protocol.is_stream_closed(1)) << "its DATA waits: the stream is still open";
    EXPECT_FALSE(protocol.can_begin_streamed_response(1));
    qb::http::Response head;
    head.status() = qb::http::status::OK;
    EXPECT_FALSE(protocol.begin_streamed_response(1, head, false));
    qb::http::Response second;
    second.status() = qb::http::status::NOT_FOUND;
    second.body()   = "other";
    EXPECT_FALSE(protocol.send_response(1, second));
    std::size_t headers = 0;
    for (const auto &f : parse_emitted_frames(io.output)) {
        headers += f.type == FrameType::HEADERS && f.stream_id == 1u ? 1u : 0u;
    }
    EXPECT_EQ(headers, 1u) << "a second HEADERS left on a stream whose response had begun";
    make_window_update_frame(io, 1, 64); // the first response's body leaves, whole
    drive(protocol, io);
    EXPECT_EQ(sum_data_bytes(io.output, 1), 64u);
    EXPECT_TRUE(protocol.is_stream_closed(1));
    EXPECT_TRUE(protocol.ok());
}

// A reset the client provokes (MadeYouReset) is held to the same window: waves of 40 requests, each made to reset by a
// DATA after its END_STREAM `after` seconds after it was dispatched. One second after, the resets are premature and the
// guard trips at the 101st (AResetTheClientProvokesCountsAgainstTheRapidResetCeiling provokes them at once); two seconds
// after, none is, and four waves are reset.
TEST(HTTP2ServerProtocol, AProvokedResetCountsWithinTheWindowOfItsRequestsDispatch) {
    for (const std::int64_t after : {std::int64_t{1}, std::int64_t{2}}) {
        SCOPED_TRACE(after);
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        do_handshake(protocol, io);
        uint32_t sid      = 1;
        int      provoked = 0;
        for (int w = 0; w < 4 && io.goaway_count == 0; ++w) {
            const uint32_t first = qb1282_test::open_wave(protocol, io, sid);
            ASSERT_EQ(io.request_count, qb1282_test::wave * (w + 1));
            io.clock_seconds += after;
            for (uint32_t s = first; s < sid && io.goaway_count == 0; s += 2, ++provoked) {
                qb1244_test::provoke(io, qb1244_test::provocation::data_after_end_stream, s);
                drive(protocol, io);
                ASSERT_EQ(last_rst_stream_error(io.output, s), ErrorCode::STREAM_CLOSED) << "the DATA provoked no reset";
            }
        }
        if (after <= ::qb::http2::protocol_limits::RAPID_RESET_WINDOW_SECONDS) {
            EXPECT_EQ(io.goaway_count, 1);
            EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
            EXPECT_EQ(provoked, qb1244_test::max_resets + 1);
        } else {
            EXPECT_EQ(io.goaway_count, 0) << "provoked resets past the window were counted";
            EXPECT_TRUE(protocol.ok());
            EXPECT_EQ(provoked, 4 * qb1282_test::wave);
        }
    }
}

// A protocol reset starts a new connection: the streams the last one erased are forgotten with it (Huly QB-1282). 40
// requests answered and erased, two seconds pass, the protocol is reset; the new connection opens stream 401 first and
// resets ids below it it never opened -- each a frame on a closed stream, counted: the 101st trips the guard. Remembered
// from the last connection, ids 1 to 79 would be spared as crossings of old streams, the guard tripping at the 141st.
TEST(HTTP2ServerProtocol, AProtocolResetForgetsTheStreamsErased) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    uint32_t sid = 1;
    qb1282_test::open_wave(protocol, io, sid);
    for (uint32_t s = 1; s < sid; s += 2) {
        qb::http::Response answer;
        answer.status() = qb::http::status::OK;
        ASSERT_TRUE(protocol.send_response(s, answer));
        ASSERT_TRUE(protocol.is_stream_closed(s));
    }
    io.clock_seconds += 2;
    protocol.reset();
    io.input.reset();
    io.output.reset();
    do_handshake(protocol, io);
    open_get_stream_end_stream(protocol, io, 401, "/");
    int resets = 0;
    for (uint32_t s = 1; s < 401 && io.goaway_count == 0; s += 2, ++resets) {
        qb1282_test::cancel(io, s);
        drive(protocol, io);
    }
    EXPECT_EQ(io.goaway_count, 1);
    EXPECT_EQ(resets, qb1244_test::max_resets + 1) << "the streams the last connection erased were remembered";
}

// A reset the client provokes on a request past its window is neither counted nor budgeted (send_provoked_rst_stream()):
// one RST_STREAM per request it had dispatched -- 26 waves of 40 requests each made to reset by a DATA after its
// END_STREAM two seconds after its dispatch, the client reading none of the 1040 resets: no GOAWAY. Counted while queued
// with the replies the client solicited (the fake io never drains its output), the 1001st would close the connection;
// the closed-stream budget would not, each wave's dispatches forgiving it.
TEST(HTTP2ServerProtocol, ALateProvokedResetIsNeitherCountedNorBudgeted) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    uint32_t sid      = 1;
    int      provoked = 0;
    for (int w = 0; w < 26 && io.goaway_count == 0; ++w) {
        const uint32_t first = qb1282_test::open_wave(protocol, io, sid);
        ASSERT_EQ(io.request_count, qb1282_test::wave * (w + 1));
        io.clock_seconds += 2;
        for (uint32_t s = first; s < sid && io.goaway_count == 0; s += 2, ++provoked) {
            qb1244_test::provoke(io, qb1244_test::provocation::data_after_end_stream, s);
            drive(protocol, io);
        }
    }
    EXPECT_EQ(io.goaway_count, 0) << "late provoked resets were counted or budgeted";
    EXPECT_TRUE(protocol.ok());
    EXPECT_EQ(provoked, 26 * qb1282_test::wave);
    EXPECT_EQ(last_rst_stream_error(io.output, sid - 2), ErrorCode::STREAM_CLOSED) << "the last DATA provoked no reset";
}

// A reset that crosses the end of a stream the server reset itself counts when the stream was young (Huly QB-1282): waves
// of 40 requests whose handler throws -- the server resets each (INTERNAL_ERROR) and erases it -- then the client's
// RST_STREAM on each in the same second: counted, the 101st closes the connection. Two seconds later it crosses the end
// of a request past the window, and is spared: four waves, no GOAWAY. On a GET, dispatched by its HEADERS, and on an
// upload, dispatched by its last DATA.
TEST(HTTP2ServerProtocol, AResetCrossingTheServersOwnResetCountsWhenTheStreamWasYoung) {
    for (const bool upload : {false, true}) {
        for (const bool late : {false, true}) {
            SCOPED_TRACE(std::string(upload ? "an upload, " : "a GET, ") + (late ? "late" : "young"));
            qb1244_test::AnsweringIO       io;
            qb1244_test::AnsweringProtocol protocol(io);
            io.throws = [](uint32_t) {
                return true;
            };
            push_preface(io);
            push_frame(io, FrameType::SETTINGS, 0, 0, {});
            drive(protocol, io);
            auto fields = default_request_headers("/throws");
            for (auto &field : fields) {
                if (upload && field.name == ":method") {
                    field.value = "POST";
                }
            }
            uint32_t sid    = 1;
            int      resets = 0;
            for (int w = 0; w < 4 && io.goaway_count == 0; ++w) {
                const uint32_t first = sid;
                for (int i = 0; i < qb1282_test::wave; ++i, sid += 2) {
                    push_frame(io, FrameType::HEADERS,
                               qb::protocol::http2::FLAG_END_HEADERS | (upload ? 0 : qb::protocol::http2::FLAG_END_STREAM), sid,
                               encode_hpack_headers(fields));
                    if (upload) {
                        push_frame(io, FrameType::DATA, qb::protocol::http2::FLAG_END_STREAM, sid, std::vector<uint8_t>(16, 'x'));
                    }
                    drive(protocol, io);
                    ASSERT_EQ(last_rst_stream_error(io.output, sid), ErrorCode::INTERNAL_ERROR) << "the handler threw";
                }
                ASSERT_EQ(io.request_count, qb1282_test::wave * (w + 1));
                if (late) {
                    io.clock_seconds += 2; // past the window
                }
                for (uint32_t s = first; s < sid && io.goaway_count == 0; s += 2, ++resets) {
                    qb1282_test::cancel(io, s);
                    drive(protocol, io);
                }
            }
            if (late) {
                EXPECT_EQ(io.goaway_count, 0) << "resets crossing the end of requests past the window were counted";
                EXPECT_TRUE(protocol.ok());
                EXPECT_EQ(resets, 4 * qb1282_test::wave);
            } else {
                EXPECT_EQ(io.goaway_count, 1) << "young resets crossing the server's own were not counted";
                EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
                EXPECT_EQ(resets, qb1244_test::max_resets + 1);
            }
        }
    }
}

// ===========================================================================
// RFC 9113 section 6.5.2: SETTINGS_MAX_HEADER_LIST_SIZE announces "the maximum size of field section that the sender is
// prepared to accept". The server held a response's header list to it (Huly QB-1235), not the two other blocks it
// encodes: a PUSH_PROMISE's and a trailer section left past it (Huly QB-1240). Each is now judged before it is encoded,
// so the HPACK table stays in step with the client's: a promise past the bound is refused before anything is reserved --
// ahead of the refusal that only has to wait -- and a trailer section past it resets its stream, by the bound in force
// when it leaves.
// ===========================================================================
namespace qb1240_test {

using qb::protocol::http2::PushPromiseFailureReason;

/// Handshake with push enabled, the client's header list bound and, optionally, its concurrency limit.
void
handshake_bounded(ServerProtocol &protocol, Http2FakeIO &io, uint32_t max_header_list, std::optional<uint32_t> max_concurrent = std::nullopt) {
    push_preface(io);
    std::vector<std::pair<Http2SettingIdentifier, uint32_t>> settings{
        {Http2SettingIdentifier::SETTINGS_ENABLE_PUSH, 1}, {Http2SettingIdentifier::SETTINGS_MAX_HEADER_LIST_SIZE, max_header_list}
    };
    if (max_concurrent.has_value()) {
        settings.emplace_back(Http2SettingIdentifier::SETTINGS_MAX_CONCURRENT_STREAMS, *max_concurrent);
    }
    push_frame(io, FrameType::SETTINGS, 0, 0, encode_settings_payload(settings));
    drive(protocol, io);
}

/// The list a promise of https://example.test<path> carries, counted as RFC 9113 section 6.5.2 counts it.
[[nodiscard]] uint32_t
promised_list_size(const std::string &path) {
    const std::vector<qb::protocol::hpack::HeaderField> fields{
        {":method", "GET"}, {":scheme", "https"}, {":authority", "example.test"}, {":path", path}
    };
    std::size_t size = 0;
    for (const auto &f : fields) {
        size += f.hpack_size();
    }
    return static_cast<uint32_t>(size);
}

/// A promise of https://example.test<path> carrying `accept: text/css`, a field the encoder indexes: a block encoded and
/// dropped would leave it in the server's table alone, and the next block that carries it would reference it.
[[nodiscard]] qb::http::Request
indexed_promise(const std::string &path) {
    auto request = make_promised_request("https://example.test" + path);
    request.set_header("accept", "text/css");
    return request;
}

/// One header block the server sent, as the client decodes it.
struct SentBlock {
    FrameType                                     type;
    uint32_t                                      stream_id;
    std::vector<qb::protocol::hpack::HeaderField> fields;

    [[nodiscard]] std::string
    value(std::string_view name) const {
        for (const auto &f : fields) {
            if (f.name == name) {
                return f.value;
            }
        }
        return {};
    }
};

/// Every header block the server sent -- HEADERS and PUSH_PROMISE, in order -- decoded with one decoder, as the client
/// decodes them: a block encoded and never sent leaves the server's table ahead, and the blocks after it decode wrong.
[[nodiscard]] std::vector<SentBlock>
sent_blocks_decoded(const qb::allocator::pipe<char> &output) {
    qb::protocol::hpack::Decoder decoder;
    std::vector<SentBlock>       blocks;
    for (const auto &f : parse_emitted_frames(output)) {
        if (f.type != FrameType::HEADERS && f.type != FrameType::PUSH_PROMISE) {
            continue;
        }
        EXPECT_EQ(f.flags & qb::protocol::http2::FLAG_PADDED, 0) << "a padded block";
        auto payload = emitted_payload(output, f);
        if (f.type == FrameType::PUSH_PROMISE) {
            payload.erase(payload.begin(), payload.begin() + 4); // the promised stream id
        }
        SentBlock block{f.type, f.stream_id, {}};
        bool      incomplete = false;
        EXPECT_TRUE(decoder.decode(payload, block.fields, incomplete));
        blocks.push_back(std::move(block));
    }
    return blocks;
}

/// A response whose trailer section is one field, x-c, of @p octets octets: 3 + octets + 32 in the list.
[[nodiscard]] qb::http::Response
trailed_response(std::size_t octets, std::string body = {}) {
    qb::http::Response response;
    response.status() = qb::http::status::OK;
    response.body()   = std::move(body);
    response.trailers().set_header("x-c", std::string(octets, 'c'));
    return response;
}

/// The HEADERS blocks sent on @p stream_id.
[[nodiscard]] std::size_t
headers_count(const qb::allocator::pipe<char> &output, uint32_t stream_id) {
    std::size_t n = 0;
    for (const auto &f : parse_emitted_frames(output)) {
        n += f.type == FrameType::HEADERS && f.stream_id == stream_id ? 1u : 0u;
    }
    return n;
}

} // namespace qb1240_test

// A promise of exactly the client's bound is sent, a byte more is refused before its stream is reserved or its block
// encoded: the id is promised at the bound right after, with the field the refused one carried, and the client decodes
// every block that follows -- had the refused block been encoded, that field would be a reference it never saw.
TEST(HTTP2ServerProtocol, APromisePastTheClientsHeaderListBoundIsRefusedBeforeAnythingIsReserved) {
    const uint32_t at = qb1240_test::promised_list_size("/asset.css") + 6 + 8 + 32; // and accept: text/css
    ASSERT_EQ(at, 233u) << "42 + 44 + 54 + 47 + 46";
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    qb1240_test::handshake_bounded(protocol, io, at, 10);
    open_get_stream_end_stream(protocol, io, 1, "/parent");

    const auto past = protocol.send_push_promise(1, 2, qb1240_test::indexed_promise("/asset.cssx"));
    ASSERT_TRUE(past.has_value()) << "a byte past the bound was promised";
    EXPECT_EQ(*past, qb1240_test::PushPromiseFailureReason::PEER_HEADER_LIST_SIZE_EXCEEDED);
    EXPECT_FALSE(frame_type_seen(io.output, FrameType::PUSH_PROMISE));

    EXPECT_FALSE(protocol.send_push_promise(1, 2, qb1240_test::indexed_promise("/asset.css")).has_value()) << "the bound, the same id";
    qb::http::Response pushed;
    pushed.status() = qb::http::status::NO_CONTENT;
    EXPECT_TRUE(protocol.send_response(2, pushed));
    EXPECT_TRUE(protocol.send_response(1, pushed));

    const auto blocks = qb1240_test::sent_blocks_decoded(io.output);
    ASSERT_EQ(blocks.size(), 3u);
    EXPECT_EQ(blocks[0].type, FrameType::PUSH_PROMISE);
    EXPECT_EQ(blocks[0].value(":path"), "/asset.css");
    EXPECT_EQ(blocks[0].value(":authority"), "example.test");
    EXPECT_EQ(blocks[0].value("accept"), "text/css");
    EXPECT_EQ(blocks[1].value(":status"), "204");
    EXPECT_EQ(blocks[2].value(":status"), "204");
    EXPECT_TRUE(protocol.ok());
}

// A promise past the bound is a refusal a retry cannot change: it comes before the one that only has to wait, as the
// other definitive refusals do (Huly QB-1202), or a caller that waits for room retries a promise that can never be made.
TEST(HTTP2ServerProtocol, APromisePastTheHeaderListBoundIsRefusedAheadOfTheConcurrencyLimit) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    qb1240_test::handshake_bounded(protocol, io, qb1240_test::promised_list_size("/asset.css"), 0); // no room for a push
    open_get_stream_end_stream(protocol, io, 1, "/parent");
    const auto past = protocol.send_push_promise(1, 2, make_promised_request("https://example.test/asset.cssx"));
    ASSERT_TRUE(past.has_value());
    EXPECT_EQ(*past, qb1240_test::PushPromiseFailureReason::PEER_HEADER_LIST_SIZE_EXCEEDED);
    const auto at = protocol.send_push_promise(1, 2, make_promised_request());
    ASSERT_TRUE(at.has_value());
    EXPECT_EQ(*at, qb1240_test::PushPromiseFailureReason::PEER_CONCURRENCY_LIMIT_REACHED) << "the one that only has to wait";
    EXPECT_FALSE(frame_type_seen(io.output, FrameType::PUSH_PROMISE));
    EXPECT_TRUE(protocol.ok());
}

// A trailer section of exactly the client's bound leaves and ends its stream; a byte more refuses the response at
// send_response() -- RST_STREAM(INTERNAL_ERROR), false, nothing sent on the stream -- as a leading block past it does
// (Huly QB-1235); the client decodes what follows.
TEST(HTTP2ServerProtocol, ATrailerSectionPastTheClientsHeaderListBoundRefusesTheResponse) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    push_preface(io);
    push_frame(io, FrameType::SETTINGS, 0, 0, encode_settings_payload({{Http2SettingIdentifier::SETTINGS_MAX_HEADER_LIST_SIZE, 100}}));
    drive(protocol, io);
    open_get_stream_end_stream(protocol, io, 1, "/past");
    open_get_stream_end_stream(protocol, io, 3, "/at");
    // The leading block, :status 200 and `trailer: x-c`, counts 42 + 42; x-c and 65 octets 3 + 65 + 32 = 100.
    // No body: no content-length joins the leading block, which stays within the bound -- the trailer section refuses.
    EXPECT_FALSE(protocol.send_response(1, qb1240_test::trailed_response(66))) << "a byte past the bound";
    EXPECT_EQ(last_rst_stream_error(io.output, 1), ErrorCode::INTERNAL_ERROR);
    EXPECT_EQ(qb1240_test::headers_count(io.output, 1), 0u) << "the leading block was sent";

    EXPECT_TRUE(protocol.send_response(3, qb1240_test::trailed_response(65)));
    EXPECT_FALSE(last_rst_stream_error(io.output, 3).has_value()) << "exactly the bound";
    const auto blocks = qb1240_test::sent_blocks_decoded(io.output);
    ASSERT_EQ(blocks.size(), 2u);
    EXPECT_EQ(blocks[0].value("trailer"), "x-c");
    EXPECT_EQ(blocks[1].stream_id, 3u);
    EXPECT_EQ(blocks[1].value("x-c"), std::string(65, 'c'));
    EXPECT_TRUE(protocol.is_stream_closed(3)) << "the trailer section ends the stream";
    EXPECT_TRUE(protocol.ok());
}

// The trailer section is judged again when it leaves, by the bound then in force: a response whose body waits for credit
// keeps its trailer section, and a bound the client lowers meanwhile holds it -- never encoded: the next response carries
// one of its fields, which the client decodes.
TEST(HTTP2ServerProtocol, ATrailerSectionIsJudgedByTheBoundInForceWhenItLeaves) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    push_preface(io);
    push_frame(io, FrameType::SETTINGS, 0, 0, encode_settings_payload({{Http2SettingIdentifier::SETTINGS_INITIAL_WINDOW_SIZE, 0}}));
    drive(protocol, io);
    open_get_stream_end_stream(protocol, io, 1, "/waits");
    open_get_stream_end_stream(protocol, io, 3, "/next");
    qb::http::Response waits;
    waits.status() = qb::http::status::OK;
    waits.body()   = "abc";
    waits.trailers().set_header("x-c", "c");                  // 3 + 1 + 32 = 36
    waits.trailers().set_header("x-d", std::string(20, 'd')); // 3 + 20 + 32 = 55: 91 in all
    EXPECT_TRUE(protocol.send_response(1, waits));
    EXPECT_EQ(sum_data_bytes(io.output, 1), 0u) << "the body waits for credit";
    push_frame(io, FrameType::SETTINGS, 0, 0, encode_settings_payload({{Http2SettingIdentifier::SETTINGS_MAX_HEADER_LIST_SIZE, 90}}));
    make_window_update_frame(io, 1, 100);
    drive(protocol, io);
    EXPECT_EQ(sum_data_bytes(io.output, 1), 3u);
    EXPECT_EQ(last_rst_stream_error(io.output, 1), ErrorCode::INTERNAL_ERROR) << "judged by the bound the client lowered";
    EXPECT_EQ(qb1240_test::headers_count(io.output, 1), 1u);

    qb::http::Response next; // :status 200 and x-c: c, 42 + 36 = 78, within the bound
    next.status() = qb::http::status::OK;
    next.set_header("x-c", "c");
    EXPECT_TRUE(protocol.send_response(3, next));
    const auto blocks = qb1240_test::sent_blocks_decoded(io.output);
    ASSERT_EQ(blocks.size(), 2u);
    EXPECT_EQ(blocks[1].stream_id, 3u);
    EXPECT_EQ(blocks[1].value("x-c"), "c") << "a field of the refused section, decoded as the client saw the table";
    EXPECT_TRUE(protocol.ok());
}

// A response to HEAD sends no trailer section (RFC 9110 §9.3.2): its trailers() are not judged against the client's
// bound, and the HEADERS end the stream (Huly QB-1240: no test held the HEAD exemption).
TEST(HTTP2ServerProtocol, AResponseToHeadIsNotJudgedByATrailerSectionItNeverSends) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    push_preface(io);
    push_frame(io, FrameType::SETTINGS, 0, 0, encode_settings_payload({{Http2SettingIdentifier::SETTINGS_MAX_HEADER_LIST_SIZE, 100}}));
    drive(protocol, io);
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1,
               encode_hpack_headers({{":method", "HEAD"}, {":scheme", "https"}, {":authority", "example.test"}, {":path", "/head"}}));
    drive(protocol, io);
    EXPECT_TRUE(protocol.send_response(1, qb1240_test::trailed_response(66))) << "a trailer section a HEAD response never sends";
    EXPECT_FALSE(last_rst_stream_error(io.output, 1).has_value());
    const auto blocks = qb1240_test::sent_blocks_decoded(io.output);
    ASSERT_EQ(blocks.size(), 1u);
    EXPECT_EQ(blocks[0].value(":status"), "200");
    bool ended = false;
    for (const auto &f : parse_emitted_frames(io.output))
        ended = ended || (f.type == FrameType::HEADERS && f.stream_id == 1 && (f.flags & qb::protocol::http2::FLAG_END_STREAM));
    EXPECT_TRUE(ended) << "the HEADERS end the stream";
    EXPECT_TRUE(protocol.ok());
}

// A pushed response that has to wait for room is judged first, its trailer section included (Huly QB-1202, QB-1240):
// past the client's bound it is refused at once, its stream reset, and nothing goes out on it once there is room.
TEST(HTTP2ServerProtocol, AWaitingResponsesTrailerSectionIsJudgedFirst) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    // 200 octets: a promise's list, 179, fits it; a trailer section of x-c and 170 octets, 205, does not.
    handshake_one_push_no_window(protocol, io, {{Http2SettingIdentifier::SETTINGS_MAX_HEADER_LIST_SIZE, 200}});
    for (const uint32_t id : {2u, 4u}) {
        EXPECT_FALSE(protocol.send_push_promise(1, id, make_promised_request("https://example.test/" + std::to_string(id))).has_value());
    }
    EXPECT_TRUE(protocol.send_response(2, pushed_response("abc"))); // opens stream 2: the limit is full
    EXPECT_FALSE(protocol.send_response(4, qb1240_test::trailed_response(170, "def"))) << "refused at once, not kept";
    EXPECT_EQ(last_rst_stream_error(io.output, 4), ErrorCode::INTERNAL_ERROR);
    make_window_update_frame(io, 0, 100);
    make_window_update_frame(io, 2, 100); // stream 2 ends: room
    drive(protocol, io);
    EXPECT_FALSE(headers_sent_on(io.output, 4)) << "nothing goes out on a refused stream";
    EXPECT_TRUE(protocol.ok());
}

// ===========================================================================
// HTTP/2 server residuals of QB-1244 (Huly QB-1270).
// ===========================================================================
namespace qb1270_test {

constexpr int control_budget = static_cast<int>(::qb::http2::protocol_limits::MAX_QUEUED_CONTROL_REPLIES);

/// A POST stream left open (HEADERS without END_STREAM) on @p sid: a slot held, nothing dispatched.
void
open_upload(Http2FakeIO &io, uint32_t sid) {
    auto post = default_request_headers("/upload");
    for (auto &field : post) {
        if (field.name == ":method") {
            field.value = "POST";
        }
    }
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS, sid, encode_hpack_headers(post));
}

/// The RST_STREAM frames the server sent.
[[nodiscard]] std::size_t
resets_sent(const qb::allocator::pipe<char> &output) {
    std::size_t n = 0;
    for (const auto &f : parse_emitted_frames(output)) {
        n += f.type == FrameType::RST_STREAM ? 1u : 0u;
    }
    return n;
}

/// A frame a client sends on a stream that is closed for the server: each one draws a RST_STREAM.
/// `data_of_an_octet` draws the same reset and takes no token of the empty-frame bucket (Huly QB-1270): for a flood longer
/// than NO_PROGRESS_FRAME_BURST that must meet another guard first.
enum class closed_frame { data, headers, window_update_of_zero, priority_of_four_octets, data_of_an_octet };

void
send_on_closed(Http2FakeIO &io, closed_frame kind, uint32_t sid) {
    switch (kind) {
        case closed_frame::data:
            push_frame(io, FrameType::DATA, 0, sid, {});
            break;
        case closed_frame::data_of_an_octet:
            push_frame(io, FrameType::DATA, 0, sid, {'x'});
            break;
        case closed_frame::headers:
            push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, sid,
                       encode_hpack_headers(default_request_headers("/again")));
            break;
        case closed_frame::window_update_of_zero:
            push_frame(io, FrameType::WINDOW_UPDATE, 0, sid, {0x00, 0x00, 0x00, 0x00});
            break;
        case closed_frame::priority_of_four_octets:
            push_frame(io, FrameType::PRIORITY, 0, sid, {0x00, 0x00, 0x00, 0x00});
            break;
    }
}

/// The handshake, then stream 1 opened and reset by the client: closed for the server, erased.
void
closed_stream_one(ServerProtocol &protocol, Http2FakeIO &io) {
    do_handshake(protocol, io);
    open_upload(io, 1);
    push_frame(io, FrameType::RST_STREAM, 0, 1, {0x00, 0x00, 0x00, 0x08}); // CANCEL
    drive(protocol, io);
}

/// Drive what the client sent, then let its socket take everything the server wrote: a client that READS. The resets it
/// solicits are then held to their own budget alone -- so many between two streams it opens -- and never to the count of
/// the replies queued, which they share with the PONGs and the SETTINGS ACKs since the queued model (Huly QB-1270;
/// PongsSettingsAcksAndSolicitedResetsShareTheQueuedCount): what the witnesses of that budget isolate. Read what the
/// server wrote from `written_and_queued(io)` afterwards.
template <typename Protocol, typename FakeIO>
void
drive_a_client_that_reads(Protocol &protocol, FakeIO &io) {
    drive(protocol, io);
    socket_takes_everything(io);
}

} // namespace qb1270_test

// RFC 9113 section 5.1: a closed stream may still receive frames sent before the peer saw its end, and the server answers
// some with RST_STREAM. Each answer is a frame the client solicits, as a PONG or a SETTINGS ACK is -- the reset flood of
// CVE-2019-9514 -- and it had no bound: 1100 frames on a closed stream, 1100 resets, no GOAWAY. At most
// MAX_QUEUED_CONTROL_REPLIES are sent now between two streams the client opens -- 1000 resets, then
// GOAWAY(ENHANCE_YOUR_CALM) (Huly QB-1270). The client reads each reset: the budget is not the drain's to forgive.
TEST(HTTP2ServerProtocol, FramesOnAClosedStreamPastTheControlBudgetCloseTheConnection) {
    for (const auto kind :
         {qb1270_test::closed_frame::data, qb1270_test::closed_frame::headers, qb1270_test::closed_frame::window_update_of_zero,
          qb1270_test::closed_frame::priority_of_four_octets}) {
        SCOPED_TRACE(static_cast<int>(kind));
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        qb1270_test::closed_stream_one(protocol, io);
        ASSERT_TRUE(protocol.ok());
        socket_takes_everything(io);
        for (int i = 0; i < qb1270_test::control_budget + 100 && io.goaway_count == 0; ++i) {
            qb1270_test::send_on_closed(io, kind, 1);
            qb1270_test::drive_a_client_that_reads(protocol, io);
        }
        EXPECT_EQ(io.goaway_count, 1) << "no bound on the resets a closed stream draws";
        EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
        EXPECT_EQ(qb1270_test::resets_sent(written_and_queued(io)), static_cast<std::size_t>(qb1270_test::control_budget));
    }
}

// The budget bounds a flood, not the frames that cross the end of a stream: they are answered and the connection serves
// on, and a stream the client opens forgives it -- 900 frames on a closed stream, a request served, 900 more: no GOAWAY.
// The client reads what it is sent, as one that sees the end of its stream does.
TEST(HTTP2ServerProtocol, FramesOnAClosedStreamWithinTheBudgetAreAnswered) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    qb1270_test::closed_stream_one(protocol, io);
    socket_takes_everything(io);
    uint32_t sid = 3;
    for (int round = 0; round < 3; ++round, sid += 2) {
        for (int i = 0; i < 900; ++i) {
            qb1270_test::send_on_closed(io, qb1270_test::closed_frame::data, 1);
        }
        qb1270_test::drive_a_client_that_reads(protocol, io);
        open_get_stream_end_stream(protocol, io, sid, "/progress");
        socket_takes_everything(io);
    }
    EXPECT_EQ(io.goaway_count, 0) << "request progress forgives the budget";
    EXPECT_EQ(io.request_count, 3);
    EXPECT_EQ(last_rst_stream_error(written_and_queued(io), 1), ErrorCode::STREAM_CLOSED);
    EXPECT_TRUE(protocol.ok());
}

// RFC 9113 sections 5.1.1 and 8.7: a stream refused with REFUSED_STREAM was opened by its HEADERS and closed at once --
// its id is no longer idle. It stayed idle (the largest client id moved only for an accepted stream), so a DATA, a
// WINDOW_UPDATE or a RST_STREAM the client sent on it before it saw the refusal was read as a frame on an idle stream:
// GOAWAY(PROTOCOL_ERROR), every stream of an honest client lost. It is a frame on a closed stream now (Huly QB-1270), and
// the final GOAWAY still names the last stream accepted, not the refused one.
TEST(HTTP2ServerProtocol, AFrameOnARefusedStreamIsAFrameOnAClosedStream) {
    // Each frame, and the last reset stream 101 has drawn: a frame on a closed stream answered, or nothing.
    const std::vector<std::tuple<std::string, std::function<void(Http2FakeIO &)>, std::optional<ErrorCode>>> in_flight{
        {"DATA",
         [](Http2FakeIO &io) { push_frame(io, FrameType::DATA, qb::protocol::http2::FLAG_END_STREAM, 101, std::vector<uint8_t>(8, 'x')); },
         ErrorCode::STREAM_CLOSED},
        {"HEADERS",
         [](Http2FakeIO &io) {
             push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 101,
                        encode_hpack_headers(default_request_headers("/again")));
         },
         ErrorCode::STREAM_CLOSED},
        {"WINDOW_UPDATE", [](Http2FakeIO &io) { make_window_update_frame(io, 101, 100); }, std::nullopt},
        {"RST_STREAM", [](Http2FakeIO &io) { push_frame(io, FrameType::RST_STREAM, 0, 101, {0x00, 0x00, 0x00, 0x08}); }, std::nullopt},
        {"WINDOW_UPDATE of 0", [](Http2FakeIO &io) { push_frame(io, FrameType::WINDOW_UPDATE, 0, 101, {0x00, 0x00, 0x00, 0x00}); },
         ErrorCode::PROTOCOL_ERROR},
        {"PRIORITY of 4 octets", [](Http2FakeIO &io) { push_frame(io, FrameType::PRIORITY, 0, 101, {0x00, 0x00, 0x00, 0x00}); },
         ErrorCode::FRAME_SIZE_ERROR},
    };
    for (const bool shutdown : {false, true}) {
        for (auto const &[label, frame, answer] : in_flight) {
            SCOPED_TRACE(std::string(shutdown ? "refused during a shutdown, " : "refused at the limit, ") + label);
            Http2FakeIO    io;
            ServerProtocol protocol(io);
            do_handshake(protocol, io);
            if (shutdown) {
                qb1270_test::open_upload(io, 99);
                drive(protocol, io);
                const auto notice_at = io.output.size();
                ASSERT_TRUE(protocol.begin_graceful_shutdown());
                const auto ping = emitted_ping(io.output, notice_at);
                ASSERT_TRUE(ping.has_value());
                push_frame(io, FrameType::PING, qb::protocol::http2::FLAG_ACK, 0, *ping); // the final GOAWAY: 99
                drive(protocol, io);
            } else {
                for (uint32_t sid = 1; sid <= 99; sid += 2) {
                    qb1270_test::open_upload(io, sid); // 50 uploads fill the 50 slots the server advertises
                }
            }
            qb1270_test::open_upload(io, 101);
            drive(protocol, io);
            ASSERT_EQ(last_rst_stream_error(io.output, 101), ErrorCode::REFUSED_STREAM);
            frame(io);
            drive(protocol, io);
            EXPECT_EQ(io.goaway_count, 0) << "a frame on a refused stream was read as one on an idle stream";
            EXPECT_EQ(last_rst_stream_error(io.output, 101), answer.value_or(ErrorCode::REFUSED_STREAM)) << "a frame on a closed stream";
            EXPECT_EQ(io.request_count, 0) << "nothing on a refused stream reaches the application";
            EXPECT_TRUE(protocol.ok());
            if (shutdown) {
                continue;
            }
            const auto notice_at = io.output.size();
            ASSERT_TRUE(protocol.begin_graceful_shutdown());
            const auto ping = emitted_ping(io.output, notice_at);
            ASSERT_TRUE(ping.has_value());
            const auto final_at = io.output.size();
            push_frame(io, FrameType::PING, qb::protocol::http2::FLAG_ACK, 0, *ping);
            drive(protocol, io);
            const auto final_goaway = emitted_goaways(io.output, final_at);
            ASSERT_EQ(final_goaway.size(), 1u);
            EXPECT_EQ(final_goaway[0].last_stream_id, 99u) << "the final GOAWAY names the last stream accepted, not the refused one";
        }
    }
}

// A refusal is a reset the client solicits too: HEADERS past the concurrency limit, each refused with REFUSED_STREAM, drew
// a reset each without a bound -- 1100 refused, no GOAWAY. They share the closed-stream budget now (Huly QB-1270): a
// client that opens streams past the limit without a request ever served is closed with GOAWAY(ENHANCE_YOUR_CALM),
// though it reads every refusal.
TEST(HTTP2ServerProtocol, StreamsRefusedPastTheControlBudgetCloseTheConnection) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    for (uint32_t sid = 1; sid <= 99; sid += 2) {
        qb1270_test::open_upload(io, sid); // the 50 slots, held
    }
    qb1270_test::drive_a_client_that_reads(protocol, io);
    uint32_t sid = 101;
    for (int i = 0; i < qb1270_test::control_budget + 100 && io.goaway_count == 0; ++i, sid += 2) {
        qb1270_test::open_upload(io, sid);
        qb1270_test::drive_a_client_that_reads(protocol, io);
    }
    EXPECT_EQ(io.goaway_count, 1) << "no bound on the refusals";
    EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
    EXPECT_EQ(qb1270_test::resets_sent(written_and_queued(io)), static_cast<std::size_t>(qb1270_test::control_budget));
}

// A handler that throws inside the DATA that completes an upload resets its stream (INTERNAL_ERROR) and kept it resident:
// the DATA handler then rewrote CLOSED as half-closed (remote), and the concurrency census counted it -- one slot held per
// throw until the idle sweep (Huly QB-1270). 50 uploads whose handler throws, then a 51st: it was refused (REFUSED_STREAM);
// the throws free their slots now, and the 51st is served.
TEST(HTTP2ServerProtocol, AHandlerThatThrowsOnTheLastDataFreesItsSlot) {
    qb1244_test::AnsweringIO       io;
    qb1244_test::AnsweringProtocol protocol(io);
    io.throws = [](uint32_t sid) {
        return sid <= 99;
    };
    push_preface(io);
    push_frame(io, FrameType::SETTINGS, 0, 0, {});
    drive(protocol, io);
    for (uint32_t sid = 1; sid <= 99; sid += 2) {
        qb1270_test::open_upload(io, sid);
        push_frame(io, FrameType::DATA, qb::protocol::http2::FLAG_END_STREAM, sid, std::vector<uint8_t>(16, 'x'));
        drive(protocol, io);
    }
    ASSERT_EQ(io.request_count, 50);
    EXPECT_EQ(last_rst_stream_error(io.output, 99), ErrorCode::INTERNAL_ERROR) << "the handler threw";
    make_window_update_frame(io, 99, 0x7FFFFFFF); // past 2^31-1 on a resident stream; ignored on one reclaimed
    drive(protocol, io);
    EXPECT_EQ(last_rst_stream_error(io.output, 99), ErrorCode::INTERNAL_ERROR) << "the stream stayed resident, closed";
    qb1270_test::open_upload(io, 101);
    push_frame(io, FrameType::DATA, qb::protocol::http2::FLAG_END_STREAM, 101, std::vector<uint8_t>(16, 'x'));
    drive(protocol, io);
    EXPECT_FALSE(last_rst_stream_error(io.output, 101).has_value()) << "the throws held the slots";
    EXPECT_EQ(io.request_count, 51);
    EXPECT_TRUE(protocol.ok());
}

// RFC 9113 sections 6.9 and 6.3: a WINDOW_UPDATE of 0 on a stream and a PRIORITY that is not 5 octets are STREAM errors
// (PROTOCOL_ERROR, FRAME_SIZE_ERROR). The frame layer ended the connection for them, without a GOAWAY, every stream lost.
// The stream is reset now and the connection serves on; on an idle stream, which no RST_STREAM may name (section 6.4),
// the error is the connection's, with a GOAWAY (section 5.4.1 lets an endpoint treat a stream error so). (Huly QB-1270.)
TEST(HTTP2ServerProtocol, AWindowUpdateOfZeroAndAShortPriorityAreStreamErrors) {
    const std::vector<std::tuple<std::string, FrameType, std::vector<uint8_t>, ErrorCode>> frames{
        {"WINDOW_UPDATE of 0", FrameType::WINDOW_UPDATE, {0x00, 0x00, 0x00, 0x00}, ErrorCode::PROTOCOL_ERROR},
        {"PRIORITY of 4 octets", FrameType::PRIORITY, {0x00, 0x00, 0x00, 0x00}, ErrorCode::FRAME_SIZE_ERROR},
        {"PRIORITY of 0 octets", FrameType::PRIORITY, {}, ErrorCode::FRAME_SIZE_ERROR},
    };
    for (auto const &[label, type, payload, error] : frames) {
        SCOPED_TRACE(label);
        {
            Http2FakeIO    io;
            ServerProtocol protocol(io);
            do_handshake(protocol, io);
            qb1270_test::open_upload(io, 1);
            push_frame(io, type, 0, 1, payload);
            drive(protocol, io);
            EXPECT_EQ(last_rst_stream_error(io.output, 1), error) << "a stream error resets the stream";
            EXPECT_TRUE(protocol.ok()) << "and the connection serves on";
            open_get_stream_end_stream(protocol, io, 3, "/next");
            EXPECT_EQ(io.request_count, 1);
            EXPECT_EQ(io.goaway_count, 0);
        }
        {
            Http2FakeIO    io;
            ServerProtocol protocol(io);
            do_handshake(protocol, io);
            push_frame(io, type, 0, 7, payload); // idle
            drive(protocol, io);
            EXPECT_FALSE(last_rst_stream_error(io.output, 7).has_value()) << "no RST_STREAM names an idle stream";
            EXPECT_EQ(io.goaway_count, 1) << "a connection error, with its GOAWAY";
            EXPECT_EQ(io.last_goaway_error, error);
            EXPECT_FALSE(protocol.ok());
        }
    }
}

// On stream 0 the same frames are the connection's errors (RFC 9113 sections 6.9 and 6.3; a PRIORITY's size is judged
// first): a GOAWAY, never a RST_STREAM naming stream 0, and the stream in flight is not reset. The hook the frame layer
// calls for a stream error is public, for that layer to reach it: called with stream 0, it ends the connection too
// (Huly QB-1270).
TEST(HTTP2ServerProtocol, AWindowUpdateOfZeroAndAShortPriorityOnStreamZeroAreConnectionErrors) {
    const std::vector<std::tuple<std::string, FrameType, std::vector<uint8_t>, ErrorCode>> frames{
        {"WINDOW_UPDATE of 0", FrameType::WINDOW_UPDATE, {0x00, 0x00, 0x00, 0x00}, ErrorCode::PROTOCOL_ERROR},
        {"PRIORITY of 4 octets", FrameType::PRIORITY, {0x00, 0x00, 0x00, 0x00}, ErrorCode::FRAME_SIZE_ERROR},
        {"PRIORITY of 0 octets", FrameType::PRIORITY, {}, ErrorCode::FRAME_SIZE_ERROR},
    };
    for (auto const &[label, type, payload, error] : frames) {
        SCOPED_TRACE(label);
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        do_handshake(protocol, io);
        qb1270_test::open_upload(io, 1);
        push_frame(io, type, 0, 0, payload);
        drive(protocol, io);
        EXPECT_FALSE(last_rst_stream_error(io.output, 0).has_value()) << "no RST_STREAM names stream 0";
        EXPECT_FALSE(last_rst_stream_error(io.output, 1).has_value()) << "nor the stream in flight";
        EXPECT_EQ(io.goaway_count, 1) << "a connection error, with its GOAWAY";
        EXPECT_EQ(io.last_goaway_error, error);
        EXPECT_FALSE(protocol.ok());
    }
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    protocol.on_stream_frame_error(ErrorCode::PROTOCOL_ERROR, "a stream error on stream 0", 0);
    EXPECT_FALSE(last_rst_stream_error(io.output, 0).has_value()) << "the hook named stream 0 in a RST_STREAM";
    EXPECT_EQ(io.goaway_count, 1);
    EXPECT_EQ(io.last_goaway_error, ErrorCode::PROTOCOL_ERROR);
    EXPECT_FALSE(protocol.ok());
}

// The reset either frame provokes on a request in flight -- dispatched, unanswered -- is counted against the Rapid Reset
// ceiling, as MadeYouReset's are (send_provoked_rst_stream, Huly QB-1244): GOAWAY(ENHANCE_YOUR_CALM) at the 101st pair.
TEST(HTTP2ServerProtocol, AStreamErrorOnARequestInFlightCountsAgainstTheRapidResetCeiling) {
    const std::vector<std::pair<std::string, std::pair<FrameType, std::vector<uint8_t>>>> frames{
        {"WINDOW_UPDATE of 0", {FrameType::WINDOW_UPDATE, {0x00, 0x00, 0x00, 0x00}}},
        {"PRIORITY of 4 octets", {FrameType::PRIORITY, {0x00, 0x00, 0x00, 0x00}}},
        {"PRIORITY of 0 octets", {FrameType::PRIORITY, {}}},
    };
    for (auto const &[label, frame] : frames) {
        SCOPED_TRACE(label);
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        do_handshake(protocol, io);
        int      pairs = 0;
        uint32_t sid   = 1;
        for (; pairs < 400 && io.goaway_count == 0; ++pairs, sid += 2) {
            push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, sid,
                       encode_hpack_headers(default_request_headers("/")));
            push_frame(io, frame.first, 0, sid, frame.second);
            drive(protocol, io);
        }
        EXPECT_EQ(io.goaway_count, 1);
        EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
        EXPECT_EQ(pairs, qb1244_test::max_resets + 1);
    }
}

// The closed-stream budget is forgiven by a stream the client opens -- a request dispatched, or one it cancels promptly, both of
// which the Rapid Reset guard weighs -- never by a frame it can send for nothing: 999 frames on a closed stream, then an
// empty DATA on an upload left open, over and over, drew a reset per frame and never a GOAWAY (Huly QB-1270).
TEST(HTTP2ServerProtocol, AnEmptyDataDoesNotForgiveTheClosedStreamBudget) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    qb1270_test::closed_stream_one(protocol, io);
    qb1270_test::open_upload(io, 3);
    drive(protocol, io);
    for (int round = 0; round < 10 && io.goaway_count == 0; ++round) {
        for (int i = 0; i < qb1270_test::control_budget - 1; ++i) {
            qb1270_test::send_on_closed(io, qb1270_test::closed_frame::data, 1);
        }
        push_frame(io, FrameType::DATA, 0, 3, {}); // an empty DATA on the open upload
        drive(protocol, io);
    }
    EXPECT_EQ(io.goaway_count, 1) << "an empty DATA forgave the budget";
    EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
}

// A RST_STREAM on a refused stream is a reset of a stream the client opened, which the Rapid Reset guard counts (Huly
// QB-1244): 50 uploads held, then refused HEADERS + RST_STREAM pairs -- GOAWAY(ENHANCE_YOUR_CALM) at the 101st pair, the
// Rapid Reset ceiling, well before the 1001st refusal would close it (Huly QB-1270).
TEST(HTTP2ServerProtocol, ResetsOfRefusedStreamsCountAgainstTheRapidResetCeiling) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    for (uint32_t sid = 1; sid <= 99; sid += 2) {
        qb1270_test::open_upload(io, sid);
    }
    drive(protocol, io);
    int      pairs = 0;
    uint32_t sid   = 101;
    for (; pairs < 400 && io.goaway_count == 0; ++pairs, sid += 2) {
        qb1270_test::open_upload(io, sid);
        push_frame(io, FrameType::RST_STREAM, 0, sid, {0x00, 0x00, 0x00, 0x08});
        drive(protocol, io);
    }
    EXPECT_EQ(io.goaway_count, 1);
    EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
    EXPECT_EQ(pairs, qb1244_test::max_resets + 1) << "a reset of a refused stream was not counted";
}

// ===========================================================================
// The resets the server sends before a request is dispatched (Huly QB-1270): the published form of
// CVE-2019-9514 -- an invalid request on each new stream, each drawing a RST_STREAM -- and the PING/SETTINGS budget a
// frame that moves no request forward forgave.
// ===========================================================================
namespace qb1270_test {

/// What makes the server reset a new stream before its request is dispatched: a malformed request, or a stream error
/// on an upload (its body against its length, a WINDOW_UPDATE of 0, trailers that do not end the stream), or a request
/// it refuses for a limit (a declared body past the cap: 413, then RST_STREAM(NO_ERROR)).
enum class before_dispatch {
    missing_path,
    unknown_method,
    body_past_its_length,
    body_short_of_its_length,
    window_update_of_zero,
    trailers_without_end,
    declared_body_past_the_cap
};

void
upload_declaring(Http2FakeIO &io, uint32_t sid, std::string const &length) {
    push_frame(
        io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS, sid,
        encode_hpack_headers(
            {{":method", "POST"}, {":scheme", "https"}, {":authority", "example.test"}, {":path", "/upload"}, {"content-length", length}}));
}

void
provoke_before_dispatch(Http2FakeIO &io, before_dispatch how, uint32_t sid) {
    switch (how) {
        case before_dispatch::missing_path:
            push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, sid,
                       encode_hpack_headers({{":method", "GET"}, {":scheme", "https"}, {":authority", "example.test"}}));
            break;
        case before_dispatch::unknown_method:
            push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, sid,
                       encode_hpack_headers({{":method", "BREW"}, {":scheme", "https"}, {":authority", "example.test"}, {":path", "/"}}));
            break;
        case before_dispatch::body_past_its_length:
            upload_declaring(io, sid, "1");
            push_frame(io, FrameType::DATA, 0, sid, {'a', 'b'});
            break;
        case before_dispatch::body_short_of_its_length:
            upload_declaring(io, sid, "4");
            push_frame(io, FrameType::DATA, qb::protocol::http2::FLAG_END_STREAM, sid, {'a', 'b'});
            break;
        case before_dispatch::window_update_of_zero:
            open_upload(io, sid);
            push_frame(io, FrameType::WINDOW_UPDATE, 0, sid, {0x00, 0x00, 0x00, 0x00});
            break;
        case before_dispatch::trailers_without_end:
            open_upload(io, sid);
            push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS, sid, encode_hpack_headers({{"x-trailer", "1"}}));
            break;
        case before_dispatch::declared_body_past_the_cap:
            upload_declaring(io, sid, std::to_string(qb::http::protocol_limits::MAX_BODY_SIZE + 1));
            break;
    }
}

const std::vector<before_dispatch> all_before_dispatch{
    before_dispatch::missing_path,
    before_dispatch::unknown_method,
    before_dispatch::body_past_its_length,
    before_dispatch::body_short_of_its_length,
    before_dispatch::window_update_of_zero,
    before_dispatch::trailers_without_end,
    before_dispatch::declared_body_past_the_cap
};

/// The handshake, with an application that answers each request inside its dispatch, so a request served holds no
/// concurrency slot: a client served as it goes.
void
answer_in_the_dispatch(qb1244_test::AnsweringIO &io, qb1244_test::AnsweringProtocol &protocol) {
    io.answer = [&protocol](uint32_t sid) {
        qb::http::Response answer;
        answer.status() = qb::http::status::OK;
        EXPECT_TRUE(protocol.send_response(sid, answer));
    };
    push_preface(io);
    push_frame(io, FrameType::SETTINGS, 0, 0, {});
    drive(protocol, io);
}

} // namespace qb1270_test

// A reset the server sends on a new stream before its request is dispatched -- a malformed request, a stream error on an
// upload, a request refused for a limit -- is one the client solicits per new stream id, as a frame on a closed stream
// solicits one: the published form of the reset flood (CVE-2019-9514). It was in no count: 1100 such streams drew 1100
// resets and no GOAWAY. They share the closed-stream budget now -- 1000 between two streams the client opens, then
// GOAWAY(ENHANCE_YOUR_CALM) (Huly QB-1270) -- which a client that reads each reset does not escape.
TEST(HTTP2ServerProtocol, ResetsBeforeDispatchPastTheBudgetCloseTheConnection) {
    const quiet_log quiet; // frames by the ten thousand, two or three DEBUG lines each: see quiet_log
    for (const auto how : qb1270_test::all_before_dispatch) {
        SCOPED_TRACE(static_cast<int>(how));
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        do_handshake(protocol, io);
        socket_takes_everything(io);
        uint32_t sid = 1;
        for (int i = 0; i < qb1270_test::control_budget + 100 && io.goaway_count == 0; ++i, sid += 2) {
            qb1270_test::provoke_before_dispatch(io, how, sid);
            qb1270_test::drive_a_client_that_reads(protocol, io);
        }
        EXPECT_EQ(io.goaway_count, 1) << "no bound on the resets sent before dispatch";
        EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
        EXPECT_EQ(qb1270_test::resets_sent(written_and_queued(io)), static_cast<std::size_t>(qb1270_test::control_budget));
        EXPECT_EQ(io.request_count, 0) << "nothing of it reached the application";
        const auto frames = parse_emitted_frames(written_and_queued(io));
        ASSERT_FALSE(frames.empty());
        EXPECT_EQ(frames.back().type, FrameType::GOAWAY) << "a frame left after the GOAWAY: the reset, a WINDOW_UPDATE";
    }
}

// One budget, not one per kind: 600 frames on a closed stream, then resets before dispatch -- the 1001st reset of either
// kind closes the connection (Huly QB-1270), read or not: the client reads them all here.
TEST(HTTP2ServerProtocol, ResetsBeforeDispatchAndOnClosedStreamsShareOneBudget) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    qb1270_test::closed_stream_one(protocol, io);
    socket_takes_everything(io);
    for (int i = 0; i < 600; ++i) {
        qb1270_test::send_on_closed(io, qb1270_test::closed_frame::data, 1);
    }
    qb1270_test::drive_a_client_that_reads(protocol, io);
    ASSERT_EQ(io.goaway_count, 0);
    uint32_t sid = 3;
    for (int i = 0; i < 500 && io.goaway_count == 0; ++i, sid += 2) {
        qb1270_test::provoke_before_dispatch(io, qb1270_test::before_dispatch::missing_path, sid);
        qb1270_test::drive_a_client_that_reads(protocol, io);
    }
    EXPECT_EQ(io.goaway_count, 1);
    EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
    EXPECT_EQ(qb1270_test::resets_sent(written_and_queued(io)), static_cast<std::size_t>(qb1270_test::control_budget));
}

// The budget bounds a flood, not a client whose requests the server sometimes refuses: each stream it opens -- a request
// dispatched -- forgives it. A reset before dispatch beside every request served, 2000 times, and 900 of them between two
// requests, three times over: every one answered, the connection kept (Huly QB-1270). The client reads its answers and
// its resets as they come.
TEST(HTTP2ServerProtocol, ResetsBeforeDispatchBesideRequestsServedAreAnswered) {
    const quiet_log quiet; // frames by the ten thousand, two or three DEBUG lines each: see quiet_log
    for (const auto how : qb1270_test::all_before_dispatch) {
        SCOPED_TRACE(static_cast<int>(how));
        {
            qb1244_test::AnsweringIO       io;
            qb1244_test::AnsweringProtocol protocol(io);
            qb1270_test::answer_in_the_dispatch(io, protocol);
            uint32_t sid = 1;
            for (int i = 0; i < 2000; ++i, sid += 4) {
                qb1270_test::provoke_before_dispatch(io, how, sid);
                push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, sid + 2,
                           encode_hpack_headers(default_request_headers("/served")));
                qb1270_test::drive_a_client_that_reads(protocol, io);
            }
            EXPECT_EQ(io.goaway_count, 0) << "a refusal beside each request served closed the connection";
            EXPECT_TRUE(protocol.ok());
            EXPECT_EQ(io.request_count, 2000);
            EXPECT_EQ(qb1270_test::resets_sent(written_and_queued(io)), 2000u);
        }
        {
            qb1244_test::AnsweringIO       io;
            qb1244_test::AnsweringProtocol protocol(io);
            qb1270_test::answer_in_the_dispatch(io, protocol);
            uint32_t sid = 1;
            for (int round = 0; round < 3; ++round) {
                for (int i = 0; i < 900; ++i, sid += 2) {
                    qb1270_test::provoke_before_dispatch(io, how, sid);
                }
                qb1270_test::drive_a_client_that_reads(protocol, io);
                push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, sid,
                           encode_hpack_headers(default_request_headers("/progress")));
                qb1270_test::drive_a_client_that_reads(protocol, io);
                sid += 2;
            }
            EXPECT_EQ(io.goaway_count, 0) << "a request served forgives the budget";
            EXPECT_TRUE(protocol.ok());
            EXPECT_EQ(io.request_count, 3);
            EXPECT_EQ(qb1270_test::resets_sent(written_and_queued(io)), 2700u);
        }
    }
}

// The PONGs and SETTINGS ACKs a client solicits (CVE-2019-9512, CVE-2019-9515) are forgiven by nothing it sends. A DATA
// frame accepted onto an open upload forgave them whatever it carried: an empty one -- or one of padding alone -- after
// every 999 PINGs or SETTINGS held the count at zero, 5000 PONGs or ACKs and no GOAWAY. So did a HEADERS the server then
// refused as malformed, and one that opened an upload it never dispatched. The client here reads nothing: the 1001st
// reply queued closes the connection (Huly QB-1270; first cut as "none of them moves a request forward", and since the
// queued model for every frame -- APeerThatNeverReadsIsCutOnceAThousandRepliesAreQueued has the octet and the request).
TEST(HTTP2ServerProtocol, AFrameThatMovesNoRequestForwardDoesNotForgiveThePingAndSettingsBudget) {
    enum class nothing { empty_data, padding_only_data, malformed_headers, upload_headers };
    const std::vector<uint8_t> ping_payload(8, 0x00);
    for (const auto what : {nothing::empty_data, nothing::padding_only_data, nothing::malformed_headers, nothing::upload_headers}) {
        for (const bool settings : {false, true}) {
            SCOPED_TRACE(std::to_string(static_cast<int>(what)) + (settings ? " SETTINGS" : " PING"));
            Http2FakeIO    io;
            ServerProtocol protocol(io);
            do_handshake(protocol, io);
            qb1270_test::open_upload(io, 1);
            drive(protocol, io);
            uint32_t sid = 3;
            for (int round = 0; round < 5 && io.goaway_count == 0; ++round) {
                for (int i = 0; i < qb1270_test::control_budget - 1; ++i) {
                    if (settings) {
                        push_frame(io, FrameType::SETTINGS, 0, 0, {});
                    } else {
                        push_frame(io, FrameType::PING, 0, 0, ping_payload);
                    }
                }
                switch (what) {
                    case nothing::empty_data:
                        push_frame(io, FrameType::DATA, 0, 1, {});
                        break;
                    case nothing::padding_only_data:
                        push_frame(io, FrameType::DATA, qb::protocol::http2::FLAG_PADDED, 1, {0x04, 0x00, 0x00, 0x00, 0x00});
                        break;
                    case nothing::malformed_headers:
                        qb1270_test::provoke_before_dispatch(io, qb1270_test::before_dispatch::missing_path, sid);
                        sid += 2;
                        break;
                    case nothing::upload_headers:
                        qb1270_test::open_upload(io, sid);
                        sid += 2;
                        break;
                }
                drive(protocol, io);
            }
            EXPECT_EQ(io.goaway_count, 1) << "a frame that moves no request forward forgave the budget";
            EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
        }
    }
}

// ===========================================================================
// The PING/SETTINGS guard counts the replies QUEUED in the output (Huly QB-1270, the maintainer's decision of
// 2026-11-11): a PONG or a SETTINGS ACK the client solicited counts from the moment it is written until the socket has
// taken its last byte, and the 1001st one queued closes the connection. Nothing the client sends forgives a reply --
// only the output draining does: a peer that reads is never cut, one that never reads is cut at a thousand.
// ===========================================================================

// The attack: a client that never reads solicits 999 replies, then makes what the guard took for progress between two
// units of it -- an octet of a request body, a request served -- five times over. Each unit forgave the budget: 4995
// PONGs or ACKs queued, no GOAWAY, and so on up to qb-io's write cap. A thousand queued close the connection now,
// whatever the client sends between them, and the 1001st reply is not written.
TEST(HTTP2ServerProtocol, APeerThatNeverReadsIsCutOnceAThousandRepliesAreQueued) {
    enum class between { nothing, an_octet_of_a_body, a_request_served };
    for (const auto what : all_solicited_replies) {
        for (const auto unit : {between::nothing, between::an_octet_of_a_body, between::a_request_served}) {
            SCOPED_TRACE(std::string(what == solicited_reply::pong ? "PING" : "SETTINGS") + ", between the rounds: "
                         + (unit == between::nothing              ? "nothing"
                            : unit == between::an_octet_of_a_body ? "an octet of a body"
                                                                  : "a request served"));
            qb1244_test::AnsweringIO       io;
            qb1244_test::AnsweringProtocol protocol(io);
            qb1270_test::answer_in_the_dispatch(io, protocol);
            qb1270_test::open_upload(io, 1);
            drive(protocol, io);
            socket_takes_everything(io); // the handshake left; from here the client reads nothing
            io.wire.reset();
            uint32_t sid = 3;
            for (int round = 0; round < 5 && io.goaway_count == 0; ++round) {
                solicit_replies(io, what, qb1270_test::control_budget - 1);
                if (unit == between::an_octet_of_a_body) {
                    push_frame(io, FrameType::DATA, 0, 1, {'x'});
                } else if (unit == between::a_request_served) {
                    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, sid,
                               encode_hpack_headers(default_request_headers("/served")));
                    sid += 2;
                }
                drive(protocol, io);
            }
            EXPECT_EQ(io.goaway_count, 1) << "the replies of a peer that never reads queued without a bound";
            EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
            EXPECT_FALSE(protocol.ok());
            EXPECT_EQ(solicited_reply_ends(io.output).size(), static_cast<std::size_t>(qb1270_test::control_budget))
                << "a thousand replies queued is the bound: the 1001st is not written";
            const auto frames = parse_emitted_frames(io.output);
            ASSERT_FALSE(frames.empty());
            EXPECT_EQ(frames.back().type, FrameType::GOAWAY) << "the GOAWAY is the last frame written";
        }
    }
}

// The legitimate case the old budget cut: a connection kept alive by PINGs alone -- a download whose client pings every
// few seconds -- opens no stream and sends no body, so nothing ever forgave its replies: closed at the 1001st. Each PONG
// leaves before the next PING comes: nothing is queued, 5000 are answered and the connection stays open. The same for
// SETTINGS.
TEST(HTTP2ServerProtocol, APeerThatReadsMaySolicitRepliesForEverWithoutOpeningAStream) {
    for (const auto what : all_solicited_replies) {
        SCOPED_TRACE(what == solicited_reply::pong ? "PING" : "SETTINGS");
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        do_handshake(protocol, io);
        socket_takes_everything(io);
        io.wire.reset();
        for (int i = 0; i < 5000 && io.goaway_count == 0; ++i) {
            solicit_replies(io, what);
            drive(protocol, io);
            socket_takes_everything(io); // the peer reads its reply before it asks again
        }
        EXPECT_EQ(io.goaway_count, 0) << "a connection that only pings was closed";
        EXPECT_TRUE(protocol.ok());
        EXPECT_EQ(solicited_reply_ends(io.wire).size(), 5000u) << "a reply is missing";
        EXPECT_EQ(io.wire.size(), 5000u * solicited_reply_size(what)) << "something other than the replies was written";
    }
}

// A busy client that reads is never cut either: 999 PINGs in one read, then nothing, an octet of an upload's body or a
// request served, the output drained before the next round, five times over -- every PING answered, no GOAWAY. What
// the client sends between the rounds plays no part: with nothing between them the 1001st PING closed the connection
// (re-derived from the progress model's witness, where the octet and the request were what forgave; Huly QB-1270).
TEST(HTTP2ServerProtocol, ABusyPeerThatReadsIsNeverCut) {
    enum class between { nothing, an_octet_of_a_body, a_request_served };
    for (const auto unit : {between::nothing, between::an_octet_of_a_body, between::a_request_served}) {
        SCOPED_TRACE(unit == between::nothing ? "nothing" : unit == between::an_octet_of_a_body ? "an octet of a body" : "a request served");
        qb1244_test::AnsweringIO       io;
        qb1244_test::AnsweringProtocol protocol(io);
        qb1270_test::answer_in_the_dispatch(io, protocol);
        qb1270_test::open_upload(io, 1);
        drive(protocol, io);
        socket_takes_everything(io);
        io.wire.reset();
        uint32_t sid = 3;
        for (int round = 0; round < 5; ++round) {
            solicit_replies(io, solicited_reply::pong, qb1270_test::control_budget - 1);
            if (unit == between::an_octet_of_a_body) {
                push_frame(io, FrameType::DATA, 0, 1, {'x'});
            } else if (unit == between::a_request_served) {
                push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, sid,
                           encode_hpack_headers(default_request_headers("/served")));
                sid += 2;
            }
            drive(protocol, io);
            socket_takes_everything(io);
        }
        EXPECT_EQ(io.goaway_count, 0) << "a peer that reads was cut";
        EXPECT_TRUE(protocol.ok());
        EXPECT_EQ(count_frames(io.wire, FrameType::PING), static_cast<std::size_t>(5 * (qb1270_test::control_budget - 1)));
        EXPECT_EQ(io.request_count, unit == between::a_request_served ? 5 : 0);
    }
}

// A slow reader is counted for what it has not read, never for what it has: a thousand replies queued, then one leaves
// and one is solicited, 3000 times -- always a thousand queued, never the 1001st, no GOAWAY, though the client opened no
// stream and sent no body in 4000 PINGs. Then one more with nothing read: the 1001st, and the connection is closed.
TEST(HTTP2ServerProtocol, ASlowReaderIsNotCutWhileFewerThanAThousandRepliesAreQueued) {
    for (const auto what : all_solicited_replies) {
        SCOPED_TRACE(what == solicited_reply::pong ? "PING" : "SETTINGS");
        const std::size_t reply = solicited_reply_size(what);
        Http2FakeIO       io;
        ServerProtocol    protocol(io);
        do_handshake(protocol, io);
        socket_takes_everything(io);
        io.wire.reset();
        solicit_replies(io, what, qb1270_test::control_budget);
        drive(protocol, io);
        ASSERT_EQ(io.goaway_count, 0) << "a thousand replies queued are within the bound";
        ASSERT_EQ(io.output.size(), 1000u * reply);
        for (int i = 0; i < 3000 && io.goaway_count == 0; ++i) {
            socket_takes(io, reply); // one reply leaves: 999 queued
            solicit_replies(io, what);
            drive(protocol, io); // a thousand again
        }
        EXPECT_EQ(io.goaway_count, 0) << "a slow reader was cut with fewer than a thousand replies queued";
        EXPECT_TRUE(protocol.ok());
        EXPECT_EQ(io.output.size(), 1000u * reply);
        EXPECT_EQ(io.wire.size(), 3000u * reply);
        solicit_replies(io, what); // nothing left since: this one would be the 1001st queued
        drive(protocol, io);
        EXPECT_EQ(io.goaway_count, 1) << "the 1001st queued reply did not close the connection";
        EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
        EXPECT_EQ(solicited_reply_ends(written_and_queued(io)).size(), 4000u) << "the 1001st queued reply was written";
    }
}

namespace qb1270_queue_test {

/// The offsets at which the replies queued end, oldest first: what a row of the partial-write table reads.
using ends_t = const std::vector<std::size_t> &;

/// A thousand replies queued behind and around two responses -- a request served, 400 replies, a request served, 600
/// replies -- on a connection whose io has already counted @p already_written bytes; then the socket takes the first
/// bytes of the output, as many as @p take says of the ends of the replies queued. What is asserted: the server queues
/// as many further replies as have wholly left -- their last byte taken -- and closes the connection at the next.
void
expect_replies_forgiven_as_their_last_byte_leaves(solicited_reply what, std::size_t already_written,
                                                  const std::function<std::size_t(ends_t)> &take) {
    qb1244_test::AnsweringIO io;
    io.written = already_written;
    qb1244_test::AnsweringProtocol protocol(io);
    qb1270_test::answer_in_the_dispatch(io, protocol);
    socket_takes_everything(io);
    io.wire.reset();
    const auto serve = [&](uint32_t sid) {
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, sid,
                   encode_hpack_headers(default_request_headers("/served")));
    };
    serve(1);
    solicit_replies(io, what, 400);
    serve(3);
    solicit_replies(io, what, 600);
    drive(protocol, io);
    ASSERT_TRUE(protocol.ok()) << "a thousand replies queued are within the bound";
    ASSERT_EQ(io.request_count, 2);
    const auto ends = solicited_reply_ends(io.output);
    ASSERT_EQ(ends.size(), 1000u);
    ASSERT_GT(ends.front(), solicited_reply_size(what)) << "the first response is queued before the first reply";
    ASSERT_GT(ends[400] - ends[399], solicited_reply_size(what)) << "the second response is queued between two replies";
    ASSERT_EQ(ends.back(), io.output.size());

    const std::size_t taken = take(ends);
    socket_takes(io, taken);
    const int left = static_cast<int>(std::count_if(ends.begin(), ends.end(), [taken](std::size_t end) { return end <= taken; }));
    EXPECT_EQ(replies_admitted_before_the_cut(protocol, io, what, 1100), left)
        << "the socket took " << taken << " bytes of " << ends.back() << ": " << left << " replies have wholly left";
    EXPECT_EQ(io.goaway_count, 1);
    EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
}

} // namespace qb1270_queue_test

// The partial write. The socket takes what it can -- the middle of a frame as readily as its end -- and every frame the
// server writes moves the output, not the replies alone: a reply is forgiven when its LAST byte has left, no sooner
// (the bytes queued before it, or all of it but one octet, forgive nothing) and no later, and one write forgives the
// replies it carried away, not the count. Read at each edge of the first reply, of the second, around the response
// queued between the 400th and the 401st, and at the end of the output; and again on an io whose count of bytes written
// wraps in the middle of the queue, as a 32-bit one does every 4 GiB.
TEST(HTTP2ServerProtocol, AReplySplitAcrossAPartialWriteIsForgivenWhenItsLastByteHasLeft) {
    const quiet_log quiet; // frames by the ten thousand, two or three DEBUG lines each: see quiet_log
    using qb1270_queue_test::ends_t;
    const std::vector<std::pair<const char *, std::function<std::size_t(ends_t)>>> takes = {
        {"nothing", [](ends_t) -> std::size_t { return 0; }},
        {"one octet", [](ends_t) -> std::size_t { return 1; }},
        {"all that is queued before the first reply but one octet", [](ends_t e) { return e[0] - (e[1] - e[0]) - 1; }},
        {"all that is queued before the first reply", [](ends_t e) { return e[0] - (e[1] - e[0]); }},
        {"the first octet of the first reply", [](ends_t e) { return e[0] - (e[1] - e[0]) + 1; }},
        {"the first reply but its last octet", [](ends_t e) { return e[0] - 1; }},
        {"the first reply", [](ends_t e) { return e[0]; }},
        {"the first reply and an octet of the second", [](ends_t e) { return e[0] + 1; }},
        {"the second reply but its last octet", [](ends_t e) { return e[1] - 1; }},
        {"the second reply", [](ends_t e) { return e[1]; }},
        {"the 400th reply", [](ends_t e) { return e[399]; }},
        {"the response queued behind the 400th reply", [](ends_t e) { return e[400] - (e[1] - e[0]); }},
        {"the 401st reply but its last octet", [](ends_t e) { return e[400] - 1; }},
        {"the 401st reply", [](ends_t e) { return e[400]; }},
        {"everything but the last octet", [](ends_t e) { return e[999] - 1; }},
        {"everything", [](ends_t e) { return e[999]; }},
    };
    for (const auto what : all_solicited_replies) {
        for (const std::size_t already_written : {std::size_t{0}, std::size_t{123456}, static_cast<std::size_t>(-1) - 9000u}) {
            for (const auto &[name, take] : takes) {
                SCOPED_TRACE(std::string(what == solicited_reply::pong ? "PING" : "SETTINGS") + ", the io had written "
                             + std::to_string(already_written) + " bytes, the socket takes " + name);
                qb1270_queue_test::expect_replies_forgiven_as_their_last_byte_leaves(what, already_written, take);
            }
        }
    }
}

// An io handler that does not count what its socket took -- the protocol is a template, and a handler written outside
// qb-io need not offer `bytes_written()` -- still shows what it queues (`out()`): its replies are forgiven together,
// when its output is seen empty, and counted until then. A thousand queued and half of them gone, the output not
// empty: the 1001st closes the connection; the output emptied between rounds of 999: never closed.
TEST(HTTP2ServerProtocol, AnIoThatDoesNotCountWhatItsSocketTookIsForgivenWhenItsOutputIsEmpty) {
    using PeerProtocol = qb::protocol::http2::ServerHttp2Protocol<Http2PeerFakeIO>;
    for (const auto what : all_solicited_replies) {
        SCOPED_TRACE(what == solicited_reply::pong ? "PING" : "SETTINGS");
        {
            Http2PeerFakeIO io;
            PeerProtocol    protocol(io);
            do_handshake(protocol, io);
            io.output.reset();
            solicit_replies(io, what, qb1270_test::control_budget);
            drive(protocol, io);
            ASSERT_TRUE(protocol.ok()) << "a thousand replies queued are within the bound";
            io.output.free_front(500 * solicited_reply_size(what)); // half of them left, unseen: the output is not empty
            solicit_replies(io, what);
            drive(protocol, io);
            EXPECT_FALSE(protocol.ok()) << "the 1001st reply of an output never seen empty did not close the connection";
            EXPECT_NE(find_frame_offset(io.output, FrameType::GOAWAY), SIZE_MAX);
        }
        {
            Http2PeerFakeIO io;
            PeerProtocol    protocol(io);
            do_handshake(protocol, io);
            for (int round = 0; round < 5 && protocol.ok(); ++round) {
                io.output.reset(); // the socket took everything
                solicit_replies(io, what, qb1270_test::control_budget - 1);
                drive(protocol, io);
            }
            EXPECT_TRUE(protocol.ok()) << "an output seen empty did not forgive the replies that left it";
            EXPECT_EQ(solicited_reply_ends(io.output).size(), static_cast<std::size_t>(qb1270_test::control_budget - 1));
        }
    }
}

// Any interleaving. Replies solicited a few or a few hundred at a time, a request served now and then, and a socket
// that takes whatever it takes -- nothing, a handful of bytes, half a frame, everything -- two thousand steps of it from
// a fixed seed, the queue kept under the bound: its head moves, it wraps and it grows at every phase of both. The test
// keeps its own account, from the bytes: a reply is queued until the socket has taken its last byte. At the end the
// server must queue exactly as many more replies as that account leaves under the bound, then close the connection.
TEST(HTTP2ServerProtocol, TheCountFollowsAnyInterleavingOfRepliesSolicitedAndBytesTaken) {
    const quiet_log quiet; // frames by the ten thousand, two or three DEBUG lines each: see quiet_log
    for (const auto what : all_solicited_replies) {
        for (const std::uint32_t seed : {1u, 20261111u, 0x9E3779B9u}) {
            SCOPED_TRACE(std::string(what == solicited_reply::pong ? "PING" : "SETTINGS") + ", seed " + std::to_string(seed));
            qb1244_test::AnsweringIO       io;
            qb1244_test::AnsweringProtocol protocol(io);
            qb1270_test::answer_in_the_dispatch(io, protocol);
            socket_takes_everything(io);
            io.wire.reset();
            std::uint32_t state = seed;
            const auto    next  = [&state](std::uint32_t below) {
                state = state * 1664525u + 1013904223u;
                return (state >> 8) % below;
            };
            std::deque<std::size_t> queued;     // where each reply still queued ends, counted from the first byte written
            std::size_t             parsed = 0; // the bytes written whose frames the account has read
            std::size_t             total  = 0; // the replies solicited
            uint32_t                sid    = 1;
            for (int step = 0; step < 2000; ++step) {
                const std::size_t room = static_cast<std::size_t>(qb1270_test::control_budget - 1) - queued.size();
                const std::size_t ask  = std::min<std::size_t>(room, next(4) == 0 ? next(300) : next(6));
                solicit_replies(io, what, static_cast<int>(ask));
                total += ask;
                if (next(16) == 0) {
                    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, sid,
                               encode_hpack_headers(default_request_headers("/served")));
                    sid += 2;
                }
                drive(protocol, io);
                ASSERT_TRUE(protocol.ok()) << "closed at step " << step << " with " << queued.size() + ask << " replies queued";
                for (std::size_t at = parsed - io.wire.size(); at < io.output.size();) { // the frames this step wrote
                    const auto frame = peek_frame_header(io.output, at);
                    at += qb::protocol::http2::FRAME_HEADER_SIZE + frame.get_payload_length();
                    if ((frame.get_type() == FrameType::PING || frame.get_type() == FrameType::SETTINGS)
                        && (frame.flags & qb::protocol::http2::FLAG_ACK) != 0) {
                        queued.push_back(io.wire.size() + at);
                    }
                    parsed = io.wire.size() + at;
                }
                const std::uint32_t how = next(8);
                socket_takes(io, how == 0   ? io.output.size()
                                 : how == 1 ? 0
                                            : std::min<std::size_t>(io.output.size(), next(how < 5 ? 40 : 4000)));
                while (!queued.empty() && queued.front() <= io.wire.size()) {
                    queued.pop_front();
                }
            }
            const auto ends = solicited_reply_ends(written_and_queued(io));
            ASSERT_EQ(ends.size(), total) << "a reply solicited was not written";
            ASSERT_EQ(
                static_cast<std::size_t>(std::count_if(ends.begin(), ends.end(), [&io](std::size_t end) { return end > io.wire.size(); })),
                queued.size())
                << "the test's account of the replies queued disagrees with the bytes";
            EXPECT_EQ(replies_admitted_before_the_cut(protocol, io, what, 1100), qb1270_test::control_budget - static_cast<int>(queued.size()))
                << queued.size() << " replies were queued after " << total << " solicited and " << io.wire.size() << " bytes taken";
            EXPECT_EQ(io.goaway_count, 1);
            EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
        }
    }
}

// A protocol reset starts a new connection: none of the replies the last one left queued is counted on it, whatever
// the io's output holds when the first reply is solicited -- here 32 KiB the io wrote of its own, more than the last
// connection's replies took, so that their positions fall inside the new output. A thousand queued on the last
// connection, a reset, and the new connection queues its own thousand before the 1001st closes it.
TEST(HTTP2ServerProtocol, AProtocolResetForgetsTheRepliesTheLastConnectionLeftQueued) {
    for (const auto what : all_solicited_replies) {
        SCOPED_TRACE(what == solicited_reply::pong ? "PING" : "SETTINGS");
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        do_handshake(protocol, io);
        solicit_replies(io, what, qb1270_test::control_budget - 1); // with the handshake's ACK, a thousand
        drive(protocol, io);
        ASSERT_TRUE(protocol.ok());
        ASSERT_EQ(solicited_reply_ends(io.output).size(), static_cast<std::size_t>(qb1270_test::control_budget));

        protocol.reset();
        io.input.reset();
        io.output.reset();
        std::memset(io.output.allocate_back(32 * 1024), 0, 32 * 1024); // what the io itself wrote first, still queued
        do_handshake(protocol, io);
        EXPECT_EQ(replies_admitted_before_the_cut(protocol, io, what, 1100), qb1270_test::control_budget - 1)
            << "the replies of the connection before were counted on the new one";
        EXPECT_EQ(io.goaway_count, 1);
        EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
    }
}

// The resets a client solicits on streams it never opened -- a frame on a closed stream, a stream refused, a request
// reset or refused before its dispatch -- are replies it draws for nothing, as a PONG or a SETTINGS ACK is: they count
// with them while the output holds them. 333 PONGs, 333 SETTINGS ACKs and 333 resets queued by a client that reads
// nothing, then one more reply of any kind: a thousand queued, within the bound; the next one, of that kind, closes the
// connection and is not written. Each kind was counted apart and forgiven apart -- the PONGs and ACKs between two
// units of progress, the resets between two streams opened -- so a thousand of them queued closed nothing (Huly
// QB-1270, the queued model).
TEST(HTTP2ServerProtocol, PongsSettingsAcksAndSolicitedResetsShareTheQueuedCount) {
    struct kind {
        const char                                    *name;
        std::function<void(Http2FakeIO &, uint32_t &)> solicit; // one more reply of this kind; the next free stream id
    };
    std::vector<kind> kinds = {
        {"a PING", [](Http2FakeIO &io, uint32_t &) { solicit_replies(io, solicited_reply::pong); }},
        {"a SETTINGS", [](Http2FakeIO &io, uint32_t &) { solicit_replies(io, solicited_reply::settings_ack); }},
        {"a frame on a closed stream",
         [](Http2FakeIO &io, uint32_t &) { qb1270_test::send_on_closed(io, qb1270_test::closed_frame::data, 1); }},
    };
    for (const auto how : qb1270_test::all_before_dispatch) {
        kinds.push_back({"a reset before dispatch", [how](Http2FakeIO &io, uint32_t &sid) {
                             qb1270_test::provoke_before_dispatch(io, how, sid);
                             sid += 2;
                         }});
    }
    int nth = 0;
    for (const auto &[name, one_more] : kinds) {
        SCOPED_TRACE(std::string(name) + " (kind " + std::to_string(nth++) + ")");
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        qb1270_test::closed_stream_one(protocol, io);
        socket_takes_everything(io); // the handshake left; from here the client reads nothing
        io.wire.reset();
        for (int i = 0; i < 333; ++i) {
            solicit_replies(io, solicited_reply::pong);
            solicit_replies(io, solicited_reply::settings_ack);
            qb1270_test::send_on_closed(io, qb1270_test::closed_frame::data, 1);
        }
        drive(protocol, io);
        ASSERT_TRUE(protocol.ok());
        ASSERT_EQ(solicited_reply_ends(io.output).size() + qb1270_test::resets_sent(io.output), 999u);
        uint32_t sid = 3;
        one_more(io, sid);
        drive(protocol, io);
        EXPECT_TRUE(protocol.ok()) << "a thousand replies queued are within the bound";
        EXPECT_EQ(solicited_reply_ends(io.output).size() + qb1270_test::resets_sent(io.output), 1000u);
        const std::size_t queued = io.output.size();
        one_more(io, sid);
        drive(protocol, io);
        EXPECT_EQ(io.goaway_count, 1) << "the 1001st reply queued, of another kind than the others, closed nothing";
        EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
        EXPECT_EQ(solicited_reply_ends(io.output).size() + qb1270_test::resets_sent(io.output), 1000u) << "the 1001st reply was written";
        const auto frames = parse_emitted_frames(io.output);
        ASSERT_FALSE(frames.empty());
        EXPECT_EQ(frames.back().type, FrameType::GOAWAY);
        EXPECT_EQ(frames.back().payload_offset - qb::protocol::http2::FRAME_HEADER_SIZE, queued) << "something was written before the GOAWAY";
    }
}

// A reset the client solicits is queued until the socket has taken its LAST byte, as a PONG is. Each kind of reset -- a
// frame on a closed stream, a request reset before its dispatch, a request refused for a limit, whose answer and reset
// are one reply -- is written first in an empty output; the socket then takes it but for its last byte, or whole, and
// the client pings until the connection is closed. While that byte has not left, the reset is one of the thousand: 999
// PONGs are admitted behind it. Once it has left, a thousand are. A position taken before the reset is written -- where
// it starts -- forgave it as soon as the output before it had left (Huly QB-1270).
TEST(HTTP2ServerProtocol, ASolicitedResetIsForgivenWhenItsLastByteHasLeft) {
    struct kind {
        std::string                                  name;
        std::function<void(Http2FakeIO &, uint32_t)> solicit; // one reset of this kind; the next free stream id
    };
    std::vector<kind> kinds;
    int               nth = 0;
    for (const auto frame :
         {qb1270_test::closed_frame::data, qb1270_test::closed_frame::headers, qb1270_test::closed_frame::window_update_of_zero,
          qb1270_test::closed_frame::priority_of_four_octets}) {
        kinds.push_back({"a frame on a closed stream (kind " + std::to_string(nth++) + ")", [frame](Http2FakeIO &io, uint32_t) {
                             qb1270_test::send_on_closed(io, frame, 1);
                         }});
    }
    nth = 0;
    for (const auto how : qb1270_test::all_before_dispatch) {
        kinds.push_back({"a reset before dispatch (kind " + std::to_string(nth++) + ")", [how](Http2FakeIO &io, uint32_t sid) {
                             qb1270_test::provoke_before_dispatch(io, how, sid);
                         }});
    }
    for (const auto &[name, solicit] : kinds) {
        for (const bool last_byte_left : {false, true}) {
            SCOPED_TRACE(name + (last_byte_left ? ", taken whole" : ", taken but for its last byte"));
            Http2FakeIO    io;
            ServerProtocol protocol(io);
            qb1270_test::closed_stream_one(protocol, io);
            socket_takes_everything(io); // the handshake left: the reset is the first thing the output holds
            io.wire.reset();
            solicit(io, 3);
            drive(protocol, io);
            ASSERT_TRUE(protocol.ok());
            std::size_t resets = 0, reset_end = 0;
            for (const auto &f : parse_emitted_frames(io.output)) {
                if (f.type == FrameType::RST_STREAM) {
                    ++resets;
                    reset_end = f.payload_offset + f.payload_length;
                }
            }
            ASSERT_EQ(resets, 1u);
            socket_takes(io, last_byte_left ? reset_end : reset_end - 1);
            EXPECT_EQ(replies_admitted_before_the_cut(protocol, io, solicited_reply::pong, 1100),
                      qb1270_test::control_budget - (last_byte_left ? 0 : 1))
                << (last_byte_left ? "a reset the socket took whole was still counted" : "a reset whose last byte had not left was forgiven");
            EXPECT_EQ(io.goaway_count, 1);
            EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
        }
    }
}

// The resets a client solicits keep their own budget as well, between two streams it opens, whatever the socket took
// (Huly QB-1270): a client that READS every reset is still closed at the 1001st with no stream opened between them
// (FramesOnAClosedStreamPastTheControlBudgetCloseTheConnection and its siblings). What forgives that budget is a stream
// opened, and that is what a client that reads nothing used: a request SERVED after every 999 resets forgave it each
// time -- 4995 resets queued, no GOAWAY, and so on up to the write-buffer cap. The resets are counted while they are
// queued now, and the 1001st closes the connection. What costs the server nothing -- an upload opened and cancelled --
// forgives the budget of a client that reads too, and is itself counted by the Rapid Reset guard: the 101st
// cancellation closes the connection, a hundred rounds at most.
TEST(HTTP2ServerProtocol, TheResetsAClientSolicitsCountWhileQueuedAndBetweenTwoStreamsItOpens) {
    const quiet_log quiet; // frames by the ten thousand, two or three DEBUG lines each: see quiet_log
    {
        SCOPED_TRACE("a client that never reads, a request served after every 999 resets");
        qb1244_test::AnsweringIO       io;
        qb1244_test::AnsweringProtocol protocol(io);
        qb1270_test::answer_in_the_dispatch(io, protocol);
        qb1270_test::open_upload(io, 1);
        push_frame(io, FrameType::RST_STREAM, 0, 1, {0x00, 0x00, 0x00, 0x08}); // CANCEL: stream 1 is closed
        drive(protocol, io);
        socket_takes_everything(io); // the handshake left; from here the client reads nothing
        io.wire.reset();
        uint32_t sid = 3;
        for (int round = 0; round < 5 && io.goaway_count == 0; ++round, sid += 2) {
            for (int i = 0; i < qb1270_test::control_budget - 1; ++i) {
                qb1270_test::send_on_closed(io, qb1270_test::closed_frame::data, 1);
            }
            push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, sid,
                       encode_hpack_headers(default_request_headers("/served")));
            drive(protocol, io);
        }
        EXPECT_EQ(io.goaway_count, 1) << "the resets of a client that never reads queued without a bound";
        EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
        EXPECT_EQ(io.request_count, 1) << "the request of the first round was served, and forgave nothing";
        EXPECT_EQ(qb1270_test::resets_sent(io.output), static_cast<std::size_t>(qb1270_test::control_budget))
            << "a thousand resets queued is the bound: the 1001st is not written";
    }
    {
        SCOPED_TRACE("a client that reads, an upload opened and cancelled after every 999 resets");
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        qb1270_test::closed_stream_one(protocol, io); // the first cancellation
        int      rounds = 0;
        uint32_t sid    = 3;
        for (; rounds < 400 && io.goaway_count == 0; ++rounds, sid += 2) {
            // DATA of an octet: 99 900 empty ones would be a flood the empty-frame bucket cuts at its 10001st (Huly
            // QB-1270, part 6), before the Rapid Reset ceiling this case is about.
            for (int i = 0; i < qb1270_test::control_budget - 1; ++i) {
                qb1270_test::send_on_closed(io, qb1270_test::closed_frame::data_of_an_octet, 1);
            }
            qb1270_test::open_upload(io, sid);
            push_frame(io, FrameType::RST_STREAM, 0, sid, {0x00, 0x00, 0x00, 0x08});
            drive(protocol, io);
            if (io.goaway_count == 0) {
                socket_takes_everything(io);
            }
        }
        EXPECT_EQ(io.goaway_count, 1) << "cancelled uploads forgave the reset budget without a bound";
        EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
        EXPECT_EQ(rounds, qb1244_test::max_resets) << "the Rapid Reset ceiling: the first cancellation and a hundred more";
        EXPECT_EQ(qb1270_test::resets_sent(written_and_queued(io)),
                  static_cast<std::size_t>(qb1244_test::max_resets * (qb1270_test::control_budget - 1)));
    }
}

// ===========================================================================
// The GOAWAY a connection error owes, whatever stream its frame names, and the server's own GOAWAY told by a field
// rather than a text (Huly QB-1270, part 6: the maintainer's « Yes, as recommended » of 2026-11-11).
// ===========================================================================
namespace qb1270_goaway_test {

/// The error code and the debug data of the GOAWAY @p output ends on, if it ends on one.
[[nodiscard]] std::optional<std::pair<uint32_t, std::string>>
last_goaway(const qb::allocator::pipe<char> &output) {
    const auto frames = parse_emitted_frames(output);
    if (frames.empty() || frames.back().type != FrameType::GOAWAY || frames.back().payload_length < 8) {
        return std::nullopt;
    }
    const auto p = emitted_payload(output, frames.back());
    return std::pair{(uint32_t{p[4]} << 24) | (uint32_t{p[5]} << 16) | (uint32_t{p[6]} << 8) | p[7], std::string(p.begin() + 8, p.end())};
}

/// The RST_STREAM frames written from the offset @p from on, as (stream, error code).
[[nodiscard]] std::vector<std::pair<uint32_t, uint32_t>>
resets_from(const qb::allocator::pipe<char> &output, std::size_t from) {
    std::vector<std::pair<uint32_t, uint32_t>> out;
    for (const auto &f : parse_emitted_frames(output)) {
        if (f.type == FrameType::RST_STREAM && f.payload_offset >= from && f.payload_length == 4) {
            const auto p = emitted_payload(output, f);
            out.emplace_back(f.stream_id, (uint32_t{p[0]} << 24) | (uint32_t{p[1]} << 16) | (uint32_t{p[2]} << 8) | p[3]);
        }
    }
    return out;
}

/// The sum of the connection WINDOW_UPDATE increments written from the offset @p from on.
[[nodiscard]] uint64_t
connection_window_given_back(const qb::allocator::pipe<char> &output, std::size_t from) {
    uint64_t total = 0;
    for (const auto &f : parse_emitted_frames(output)) {
        if (f.type == FrameType::WINDOW_UPDATE && f.stream_id == 0 && f.payload_offset >= from && f.payload_length == 4) {
            const auto p = emitted_payload(output, f);
            total += ((uint32_t{p[0]} & 0x7Fu) << 24) | (uint32_t{p[1]} << 16) | (uint32_t{p[2]} << 8) | p[3];
        }
    }
    return total;
}

/// A server whose client has opened stream 1, an upload whose body it still sends.
struct an_upload_in_flight {
    Http2FakeIO    io;
    ServerProtocol protocol{io};
    std::size_t    after_setup = 0;

    an_upload_in_flight() {
        do_handshake(protocol, io);
        open_post_stream_open(protocol, io, 1, "/upload");
        EXPECT_TRUE(protocol.ok());
        after_setup = io.output.size();
    }
};

/// One frame the server's frame layer refuses, and the GOAWAY it owes.
struct refused_frame {
    const char          *name;
    FrameType            type;
    uint8_t              flags;
    uint32_t             sid;
    std::vector<uint8_t> payload;
    ErrorCode            error;
    std::string          debug;
};

/// Each of @p frames on a connection of its own, behind what @p before pushed: the server ends it with a GOAWAY of the
/// error's code whose debug data is the frame layer's reason, the last frame it writes, and resets no stream.
void
each_ends_the_connection_with_its_goaway(const std::vector<refused_frame> &frames, const std::function<void(Http2FakeIO &)> &before = {}) {
    for (const auto &frame : frames) {
        SCOPED_TRACE(frame.name);
        an_upload_in_flight s;
        if (before) {
            before(s.io);
        }
        push_frame(s.io, frame.type, frame.flags, frame.sid, frame.payload);
        drive(s.protocol, s.io);
        EXPECT_FALSE(s.protocol.ok());
        ASSERT_TRUE(s.protocol.get_last_error_code().has_value());
        EXPECT_EQ(*s.protocol.get_last_error_code(), frame.error);
        EXPECT_EQ(s.io.goaway_count, 1) << "the connection ended without a GOAWAY";
        const auto goaway = last_goaway(s.io.output);
        ASSERT_TRUE(goaway.has_value()) << "no GOAWAY ends the output";
        EXPECT_EQ(goaway->first, static_cast<uint32_t>(frame.error));
        EXPECT_EQ(goaway->second, frame.debug);
        EXPECT_TRUE(resets_from(s.io.output, s.after_setup).empty()) << "a connection error reset a stream";
    }
}

} // namespace qb1270_goaway_test

// Three checks the frame layer makes on a frame's header alone, before it dispatches the frame: SETTINGS, PING and
// GOAWAY name the connection, never a stream (RFC 9113 §6.5, §6.7, §6.8), and a frame longer than the
// SETTINGS_MAX_FRAME_SIZE the server advertised is refused before its payload is read (§4.2). Each is a connection
// error, and the server sends the GOAWAY it owes (§5.4.1), its code and the reason as debug data. They called not_ok()
// alone: the connection closed without a GOAWAY.
TEST(HTTP2ServerProtocol, ACheckOnAFramesHeaderAloneEndsTheConnectionWithItsGoaway) {
    using namespace qb1270_goaway_test;
    const auto oversized = static_cast<std::size_t>(qb::protocol::http2::DEFAULT_SETTINGS_MAX_FRAME_SIZE) + 1u;
    const auto too_long  = "Frame size " + std::to_string(oversized) + " exceeds SETTINGS_MAX_FRAME_SIZE "
                           + std::to_string(qb::protocol::http2::DEFAULT_SETTINGS_MAX_FRAME_SIZE);
    each_ends_the_connection_with_its_goaway({
        {"an empty SETTINGS on stream 1", FrameType::SETTINGS, 0, 1, {}, ErrorCode::PROTOCOL_ERROR, "SETTINGS frame on non-zero stream_id"},
        {"a SETTINGS with an entry on stream 3",
         FrameType::SETTINGS,
         0,
         3,
         {0x00, 0x03, 0x00, 0x00, 0x00, 0x0A},
         ErrorCode::PROTOCOL_ERROR,
         "SETTINGS frame on non-zero stream_id"},
        {"a SETTINGS ACK on stream 1",
         FrameType::SETTINGS,
         qb::protocol::http2::FLAG_ACK,
         1,
         {},
         ErrorCode::PROTOCOL_ERROR,
         "SETTINGS frame on non-zero stream_id"},
        {"a PING on stream 1", FrameType::PING, 0, 1, {1, 2, 3, 4, 5, 6, 7, 8}, ErrorCode::PROTOCOL_ERROR, "PING frame on non-zero stream_id"},
        {"a GOAWAY on stream 1",
         FrameType::GOAWAY,
         0,
         1,
         {0, 0, 0, 0, 0, 0, 0, 0},
         ErrorCode::PROTOCOL_ERROR,
         "GOAWAY frame on non-zero stream_id"},
        {"a DATA past SETTINGS_MAX_FRAME_SIZE on the upload", FrameType::DATA, 0, 1, std::vector<uint8_t>(oversized, 0x5A),
         ErrorCode::FRAME_SIZE_ERROR, too_long},
        {"a HEADERS past SETTINGS_MAX_FRAME_SIZE", FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS, 3,
         std::vector<uint8_t>(oversized, 0x5A), ErrorCode::FRAME_SIZE_ERROR, too_long},
        {"a PING past SETTINGS_MAX_FRAME_SIZE on stream 0", FrameType::PING, 0, 0, std::vector<uint8_t>(oversized, 0x5A),
         ErrorCode::FRAME_SIZE_ERROR, too_long},
    });
}

// A connection error the frame layer finds in a frame on a stream other than 0 -- a padding past its payload (RFC 9113
// §6.1, §6.2), a RST_STREAM or a WINDOW_UPDATE of the wrong size (§6.4, §6.9), a HEADERS too short for its priority
// fields (§4.2), a frame where a CONTINUATION is due (§6.10) -- ends the connection with its GOAWAY, as one on stream 0
// does. The server answered it with a RST_STREAM of the frame's stream and closed the connection without a GOAWAY --
// an idle stream's included, which no RST_STREAM may name (§6.4). A frame of no octet whose PADDED or PRIORITY flag calls
// for some is one too (§4.2): it was dispatched as an empty frame, the connection kept. The stream errors the frame
// layer finds (a WINDOW_UPDATE of 0, a PRIORITY that is not 5 octets) still reset their stream alone
// (on_stream_frame_error).
TEST(HTTP2ServerProtocol, AConnectionErrorTheFrameLayerFindsOnAStreamEndsTheConnectionWithItsGoaway) {
    using namespace qb1270_goaway_test;
    each_ends_the_connection_with_its_goaway({
        {"a DATA whose padding passes its payload",
         FrameType::DATA,
         qb::protocol::http2::FLAG_PADDED,
         1,
         {5, 'x'},
         ErrorCode::PROTOCOL_ERROR,
         "Pad Length in DATA frame exceeds payload size."},
        {"a RST_STREAM of 3 octets",
         FrameType::RST_STREAM,
         0,
         1,
         {0, 0, 8},
         ErrorCode::FRAME_SIZE_ERROR,
         "RST_STREAM frame payload incorrect size."},
        {"an empty RST_STREAM",
         FrameType::RST_STREAM,
         0,
         1,
         {},
         ErrorCode::FRAME_SIZE_ERROR,
         "Frame type 3 received with mandatory zero payload."},
        {"a WINDOW_UPDATE of 5 octets",
         FrameType::WINDOW_UPDATE,
         0,
         1,
         {0, 0, 0, 1, 0},
         ErrorCode::FRAME_SIZE_ERROR,
         "WINDOW_UPDATE frame payload incorrect size."},
        {"a HEADERS whose padding passes its payload",
         FrameType::HEADERS,
         qb::protocol::http2::FLAG_PADDED | qb::protocol::http2::FLAG_END_HEADERS,
         3,
         {9, 0x82},
         ErrorCode::PROTOCOL_ERROR,
         "Pad Length in HEADERS frame exceeds payload size."},
        {"a HEADERS too short for its priority fields",
         FrameType::HEADERS,
         qb::protocol::http2::FLAG_PRIORITY | qb::protocol::http2::FLAG_END_HEADERS,
         3,
         {0, 0, 0},
         ErrorCode::FRAME_SIZE_ERROR,
         "HEADERS with PRIORITY flag frame payload too short."},
        {"a RST_STREAM of 3 octets on an idle stream",
         FrameType::RST_STREAM,
         0,
         9,
         {0, 0, 8},
         ErrorCode::FRAME_SIZE_ERROR,
         "RST_STREAM frame payload incorrect size."},
        // A frame of no octet whose flags call for some (§4.2): it was dispatched as an empty frame, the connection kept.
        {"a PADDED DATA of no octet",
         FrameType::DATA,
         qb::protocol::http2::FLAG_PADDED,
         1,
         {},
         ErrorCode::FRAME_SIZE_ERROR,
         "Padded DATA frame too short for Pad Length."},
        {"a PADDED HEADERS of no octet",
         FrameType::HEADERS,
         qb::protocol::http2::FLAG_PADDED | qb::protocol::http2::FLAG_END_HEADERS,
         3,
         {},
         ErrorCode::FRAME_SIZE_ERROR,
         "Padded HEADERS frame too short for Pad Length."},
        {"a PRIORITY HEADERS of no octet",
         FrameType::HEADERS,
         qb::protocol::http2::FLAG_PRIORITY | qb::protocol::http2::FLAG_END_HEADERS,
         3,
         {},
         ErrorCode::FRAME_SIZE_ERROR,
         "HEADERS with PRIORITY flag frame payload too short."},
    });
    each_ends_the_connection_with_its_goaway(
        {{"a DATA where the CONTINUATION of stream 3 is due",
          FrameType::DATA,
          qb::protocol::http2::FLAG_END_STREAM,
          3,
          {'x'},
          ErrorCode::PROTOCOL_ERROR,
          "Expected CONTINUATION frame for stream 3"}},
        [](Http2FakeIO &io) { push_frame(io, FrameType::HEADERS, 0, 3, encode_hpack_headers(default_request_headers("/open"))); });
}

// The server dispatches its own GOAWAY to its io handler as it dispatches the client's: `sent` tells the two apart and
// `debug_data` is the frame's debug data as written. The server's read « GOAWAY sent by server: <reason> », the only
// way to tell it from the client's, and the session logged it as received from the client.
TEST(HTTP2ServerProtocol, TheServerDispatchesItsOwnGoawayAsSentWithItsDebugDataAsWritten) {
    using namespace qb1270_goaway_test;
    {
        SCOPED_TRACE("the server's own GOAWAY: a HEADERS on stream 0");
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        do_handshake(protocol, io);
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS, 0, encode_hpack_headers(default_request_headers("/")));
        drive(protocol, io);
        ASSERT_EQ(io.goaway_count, 1);
        EXPECT_EQ(io.last_goaway_sent, std::optional<bool>{true}) << "the server's own GOAWAY is not told as sent";
        EXPECT_EQ(io.last_goaway_debug, "HEADERS frame on stream 0");
        const auto goaway = last_goaway(io.output);
        ASSERT_TRUE(goaway.has_value());
        EXPECT_EQ(goaway->second, io.last_goaway_debug) << "the event's debug data is not the frame's";
    }
    {
        SCOPED_TRACE("the client's GOAWAY, whatever its debug data says");
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        do_handshake(protocol, io);
        const std::string    debug = "GOAWAY sent by server: a client's own words";
        std::vector<uint8_t> payload{0, 0, 0, 0, 0, 0, 0, static_cast<uint8_t>(ErrorCode::PROTOCOL_ERROR)};
        payload.insert(payload.end(), debug.begin(), debug.end());
        push_frame(io, FrameType::GOAWAY, 0, 0, payload);
        drive(protocol, io);
        ASSERT_EQ(io.goaway_count, 1);
        EXPECT_EQ(io.last_goaway_sent, std::optional<bool>{false}) << "the client's GOAWAY is told as the server's";
        EXPECT_EQ(io.last_goaway_debug, debug);
    }
}

// What follows the client's END_STREAM on a stream (RFC 9113 §5.1): in half-closed (remote) -- a request dispatched and
// not yet answered -- a DATA or a HEADERS is a stream error of type STREAM_CLOSED, the DATA still counted in the
// connection window (§6.9); a WINDOW_UPDATE, a PRIORITY and a RST_STREAM are allowed. On a stream the answer closed, a
// DATA or a HEADERS draws a RST_STREAM(STREAM_CLOSED) and the others are ignored. The server did so already (Huly
// QB-1058, QB-1244, QB-1270): this pins it beside the client's, which answered a DATA after a completed response with
// PROTOCOL_ERROR.
TEST(HTTP2ServerProtocol, AFrameAfterTheClientsEndStreamIsAStreamClosedError) {
    using namespace qb1270_goaway_test;
    enum class after { a_request_not_yet_answered, an_answered_request };
    for (const auto where : {after::a_request_not_yet_answered, after::an_answered_request}) {
        SCOPED_TRACE(where == after::a_request_not_yet_answered ? "half-closed (remote)" : "closed by the answer");
        const auto setup = [where](Http2FakeIO &io, ServerProtocol &protocol) {
            do_handshake(protocol, io);
            for (uint32_t sid : {1u, 3u, 5u}) {
                open_get_stream_end_stream(protocol, io, sid, "/ended");
                if (where == after::an_answered_request) {
                    qb::http::Response response;
                    response.status() = qb::http::status::NO_CONTENT;
                    EXPECT_TRUE(protocol.send_response(sid, response));
                }
            }
            ASSERT_EQ(io.request_count, 3);
        };
        {
            SCOPED_TRACE("a DATA on each of three streams");
            Http2FakeIO    io;
            ServerProtocol protocol(io);
            setup(io, protocol);
            ASSERT_FALSE(::testing::Test::HasFatalFailure());
            const std::size_t from = io.output.size();
            for (uint32_t sid : {1u, 3u, 5u}) {
                push_frame(io, FrameType::DATA, 0, sid, std::vector<uint8_t>(16384, 'd'));
            }
            drive(protocol, io);
            EXPECT_TRUE(protocol.ok());
            const auto resets = resets_from(io.output, from);
            ASSERT_EQ(resets.size(), 3u);
            for (const auto &[sid, code] : resets) {
                EXPECT_EQ(code, static_cast<uint32_t>(ErrorCode::STREAM_CLOSED)) << "stream " << sid;
            }
            EXPECT_EQ(connection_window_given_back(io.output, from), 3u * 16384u) << "the octets refused were lost to the connection window";
        }
        {
            SCOPED_TRACE("a HEADERS");
            Http2FakeIO    io;
            ServerProtocol protocol(io);
            setup(io, protocol);
            ASSERT_FALSE(::testing::Test::HasFatalFailure());
            const std::size_t from = io.output.size();
            push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1,
                       encode_hpack_headers({{"x-late", "1"}}));
            drive(protocol, io);
            EXPECT_TRUE(protocol.ok());
            const auto resets = resets_from(io.output, from);
            ASSERT_EQ(resets.size(), 1u);
            EXPECT_EQ(resets.front(), (std::pair<uint32_t, uint32_t>{1u, static_cast<uint32_t>(ErrorCode::STREAM_CLOSED)}));
        }
        for (const auto &[name, type, payload] : std::vector<std::tuple<const char *, FrameType, std::vector<uint8_t>>>{
                 {"a WINDOW_UPDATE", FrameType::WINDOW_UPDATE, {0, 0, 0x10, 0}},
                 {"a PRIORITY", FrameType::PRIORITY, {0, 0, 0, 0, 16}},
                 {"a RST_STREAM", FrameType::RST_STREAM, {0, 0, 0, static_cast<uint8_t>(ErrorCode::CANCEL)}},
             }) {
            SCOPED_TRACE(name);
            Http2FakeIO    io;
            ServerProtocol protocol(io);
            setup(io, protocol);
            ASSERT_FALSE(::testing::Test::HasFatalFailure());
            const std::size_t from = io.output.size();
            push_frame(io, type, 0, 1, payload);
            drive(protocol, io);
            EXPECT_TRUE(protocol.ok()) << "a frame §5.1 allows ended the connection";
            EXPECT_EQ(io.goaway_count, 0);
            EXPECT_TRUE(resets_from(io.output, from).empty()) << "a frame §5.1 allows was answered with a reset";
        }
    }
}

// ===========================================================================
// The frames that make no progress and draw no reply: the empty-frame flood, CVE-2019-9518, and its kin (Huly QB-1270,
// part 6, item 7: the maintainer's mandate of 2026-11-11). An empty DATA without END_STREAM, a DATA of padding alone, a
// PRIORITY, a frame of an unknown type, a SETTINGS or PING ACK that answers nothing the server sent: each cost the server
// a dispatch, drew no reply and was counted nowhere, so a client could send them for ever. Each takes a token from a
// bucket of NO_PROGRESS_FRAME_BURST (10000) that regains NO_PROGRESS_FRAME_RATE (330) a second -- nghttp2's glitch
// limiter's values since 1.69.0; with none left the connection ends with GOAWAY(ENHANCE_YOUR_CALM). On the server an empty HEADERS or
// CONTINUATION mostly meets the existing counts first (a malformed request's reset, MAX_CONTINUATION_FRAMES per block).
// ===========================================================================
namespace qb1270_empty_frame_test {

using qb1270_goaway_test::an_upload_in_flight;
using qb1270_goaway_test::last_goaway;
// The bound the docs name, qb::http2::protocol_limits::NO_PROGRESS_FRAME_BURST and NO_PROGRESS_FRAME_RATE: written as numbers, so
// that the witnesses compile -- and fail -- against the code before them.
constexpr std::size_t burst = 10000;
constexpr std::size_t rate  = 330;

/// The frames of a flood, sent one by one until the server ends the connection or @p cap of them: how many were sent
/// when it did (0: it never did).
template <typename Send>
[[nodiscard]] std::size_t
flood_until_cut(Http2FakeIO &io, ServerProtocol &protocol, Send &&send, std::size_t cap) {
    const int goaways = io.goaway_count;
    for (std::size_t sent = 1; sent <= cap; ++sent) {
        send();
        drive(protocol, io);
        if (io.goaway_count != goaways) {
            return sent;
        }
    }
    return 0;
}

/// What a flood must meet: cut at exactly the frame past the tokens the bucket held, @p at -- the clock the bucket
/// reads is the fake io's, stopped unless a test steps it (h2::keeps_no_progress_clock), so it regains nothing
/// meanwhile -- with GOAWAY(ENHANCE_YOUR_CALM) and the guard's reason, the last frame the server writes. The bound was
/// a range that a bucket refilling the whole burst each second also met (Huly QB-1270).
void
expect_cut(const Http2FakeIO &io, std::size_t cut, std::size_t at = burst + 1) {
    ASSERT_NE(cut, 0u) << "a flood of empty frames was never cut";
    EXPECT_EQ(cut, at) << "cut before or after the frame past the bucket";
    EXPECT_EQ(io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
    const auto goaway = last_goaway(io.output);
    ASSERT_TRUE(goaway.has_value());
    EXPECT_EQ(goaway->first, static_cast<uint32_t>(ErrorCode::ENHANCE_YOUR_CALM));
    EXPECT_EQ(goaway->second, "Excessive frames making no progress (flood)");
}

} // namespace qb1270_empty_frame_test

// An upload in flight, then frames that make no progress, one after the other: empty DATA frames without END_STREAM, DATA
// frames of padding alone (no octet of the body either), PRIORITY frames, frames of an unknown type with or without a
// payload, SETTINGS ACKs, PING ACKs (the server sent no PING). The server took them for ever. It ends the connection at
// the frame past the bucket's burst -- one frame later for the SETTINGS ACKs, whose first acknowledges the server's own
// SETTINGS.
TEST(HTTP2ServerProtocol, AFloodOfFramesMakingNoProgressEndsTheConnectionWithEnhanceYourCalm) {
    const quiet_log quiet; // frames by the ten thousand, two or three DEBUG lines each: see quiet_log
    using namespace qb1270_empty_frame_test;
    struct kind {
        const char          *name;
        FrameType            type;
        uint8_t              flags;
        uint32_t             sid;
        std::vector<uint8_t> payload;
        std::size_t          cut_at; // the frame the server cuts: past the burst
    };
    for (const auto &each : std::vector<kind>{
             {"empty DATA frames", FrameType::DATA, 0, 1, {}, burst + 1},
             {"DATA frames of padding alone", FrameType::DATA, qb::protocol::http2::FLAG_PADDED, 1, {2, 0, 0}, burst + 1},
             {"PRIORITY frames", FrameType::PRIORITY, 0, 1, {0, 0, 0, 0, 16}, burst + 1},
             {"empty frames of an unknown type", static_cast<FrameType>(0x20), 0, 0, {}, burst + 1},
             {"frames of an unknown type with a payload", static_cast<FrameType>(0x20), 0, 1, {1, 2, 3}, burst + 1},
             {"SETTINGS ACKs", FrameType::SETTINGS, qb::protocol::http2::FLAG_ACK, 0, {}, burst + 2},
             {"PING ACKs", FrameType::PING, qb::protocol::http2::FLAG_ACK, 0, {1, 2, 3, 4, 5, 6, 7, 8}, burst + 1},
         }) {
        SCOPED_TRACE(each.name);
        an_upload_in_flight s;
        expect_cut(s.io,
                   flood_until_cut(
                       s.io, s.protocol, [&] { push_frame(s.io, each.type, each.flags, each.sid, each.payload); }, 3 * burst),
                   each.cut_at);
    }
}

// A legitimate client is never cut. A streamed upload that sends a few empty DATA frames between its chunks is served
// whole. And an empty DATA that ends its stream ends something: 12000 requests, each ended by an empty DATA with
// END_STREAM -- more than the bucket holds -- take no token.
TEST(HTTP2ServerProtocol, EmptyDataFramesOfALegitimateClientAreNeverCut) {
    const quiet_log quiet; // frames by the ten thousand, two or three DEBUG lines each: see quiet_log
    using namespace qb1270_empty_frame_test;
    {
        SCOPED_TRACE("a streamed upload with empty DATA frames between its chunks");
        an_upload_in_flight s;
        for (int chunk = 0; chunk < 200; ++chunk) {
            push_frame(s.io, FrameType::DATA, 0, 1, {'a', 'b', 'c'});
            for (int empty = 0; empty < 3; ++empty) {
                push_frame(s.io, FrameType::DATA, 0, 1, {});
            }
        }
        push_frame(s.io, FrameType::DATA, qb::protocol::http2::FLAG_END_STREAM, 1, {});
        drive(s.protocol, s.io);
        EXPECT_TRUE(s.protocol.ok());
        EXPECT_EQ(s.io.goaway_count, 0);
        ASSERT_EQ(s.io.request_count, 1);
        EXPECT_EQ(s.io.last_request->body().raw().size(), 600u);
    }
    {
        SCOPED_TRACE("requests each ended by an empty DATA with END_STREAM");
        Http2FakeIO    io;
        ServerProtocol protocol(io);
        do_handshake(protocol, io);
        const auto block = encode_hpack_headers(default_request_headers("/ended-by-an-empty-data"));
        uint32_t   sid   = 1;
        for (std::size_t i = 0; i < burst + 2000 && protocol.ok(); ++i, sid += 2) {
            push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS, sid, block);
            push_frame(io, FrameType::DATA, qb::protocol::http2::FLAG_END_STREAM, sid, {});
            drive(protocol, io);
            qb::http::Response response;
            response.status() = qb::http::status::NO_CONTENT;
            ASSERT_TRUE(protocol.send_response(sid, response)) << "request " << i;
            io.output.reset();
        }
        EXPECT_TRUE(protocol.ok());
        EXPECT_EQ(io.goaway_count, 0) << "an empty DATA that ends its stream took a token";
        EXPECT_EQ(static_cast<std::size_t>(io.request_count), burst + 2000);
    }
}

// The bucket regains NO_PROGRESS_FRAME_RATE tokens a second of the clock it reads, never more than the burst, and a
// second when that clock reads earlier than it did, as nghttp2_ratelim_update() does: a client that has spent the burst
// may send that many again a second later and is cut at the next frame. The clock is the fake io's, stepped by the test:
// the cut falls on one frame, where the test slept 1.1 s and accepted any cut up to the burst again -- a bucket that
// refilled the whole burst each second passed it (Huly QB-1270).
TEST(HTTP2ServerProtocol, TheBucketOfFramesMakingNoProgressRegainsItsRateEachSecondAndNoMore) {
    const quiet_log quiet; // frames by the ten thousand, two or three DEBUG lines each: see quiet_log
    using namespace qb1270_empty_frame_test;
    struct step {
        const char  *name;
        std::size_t  spent;   // the frames sent before the clock moves, none cut
        std::int64_t seconds; // how far the clock moves
        std::size_t  regained;
    };
    for (const auto &each : std::vector<step>{
             {"one second", burst, 1, rate},
             {"two seconds", burst, 2, 2 * rate},
             {"a clock that reads earlier: one second", burst, -5, rate},
             {"a long pause: the burst, no more", rate, 1000, rate},
             // A jump of 2^64 / 330 + 1 seconds: the rate times the seconds wraps a 64-bit count to fewer than 330
             // tokens; the bucket regains the burst whole (nghttp2_ratelim_update() saturates likewise).
             {"a jump whose product with the rate wraps: the burst", rate,
              static_cast<std::int64_t>(std::numeric_limits<std::uint64_t>::max() / rate + 1), rate},
         }) {
        SCOPED_TRACE(each.name);
        an_upload_in_flight s;
        s.io.clock_seconds = 100; // the first frame fills the bucket at this second, nothing regained before it
        for (std::size_t i = 0; i < each.spent; ++i) {
            push_frame(s.io, FrameType::DATA, 0, 1, {});
        }
        drive(s.protocol, s.io);
        ASSERT_EQ(s.io.goaway_count, 0) << "a frame within the burst was refused";
        s.io.clock_seconds += each.seconds;
        expect_cut(s.io,
                   flood_until_cut(
                       s.io, s.protocol, [&] { push_frame(s.io, FrameType::DATA, 0, 1, {}); }, 3 * burst),
                   burst - each.spent + each.regained + 1);
    }
}

// ===========================================================================
// A GOAWAY repeated, and nothing written after the GOAWAY that ends a connection (Huly QB-1270, part 6b). RFC 9113 §6.8 lets a client send more
// than one GOAWAY "if circumstances change" and forbids it to raise the last-stream-id; §5.4.1 has an endpoint close the connection after the
// GOAWAY of a connection error.
// ===========================================================================
namespace qb1270_part6b_test {

using qb1270_empty_frame_test::burst;
using qb1270_goaway_test::an_upload_in_flight;
using qb1270_goaway_test::last_goaway;

/// A GOAWAY frame's payload: @p last_stream_id, then @p code.
[[nodiscard]] std::vector<uint8_t>
goaway_payload(uint32_t last_stream_id, ErrorCode code) {
    const auto c = static_cast<uint32_t>(code);
    return {
        static_cast<uint8_t>(last_stream_id >> 24),
        static_cast<uint8_t>(last_stream_id >> 16),
        static_cast<uint8_t>(last_stream_id >> 8),
        static_cast<uint8_t>(last_stream_id),
        static_cast<uint8_t>(c >> 24),
        static_cast<uint8_t>(c >> 16),
        static_cast<uint8_t>(c >> 8),
        static_cast<uint8_t>(c)
    };
}

/// An io whose observer of a GOAWAY event -- the one the server sends itself, or the client's -- acts on the protocol
/// (@ref act), as an application's handler of the event may: it runs while the connection ends.
struct ActingOnGoawayIO : Http2FakeIO {
    std::function<void(const qb::protocol::http2::Http2GoAwayEvent &)> act;
    using Http2FakeIO::on;
    void
    on(const qb::protocol::http2::Http2GoAwayEvent &event) {
        Http2FakeIO::on(event);
        if (act) {
            act(event);
        }
    }
};
using ActingProtocol = qb::protocol::http2::ServerHttp2Protocol<ActingOnGoawayIO>;

/// A complete GET on @p sid, its request dispatched, its response not sent.
template <typename Protocol, typename IO>
void
request_awaiting_its_response(Protocol &protocol, IO &io, uint32_t sid) {
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, sid,
               encode_hpack_headers(default_request_headers("/awaiting")));
    drive(protocol, io);
}

/// A HEADERS on stream 2, an even stream a client never opens: the server ends the connection (GOAWAY(PROTOCOL_ERROR)),
/// a protocol error of its own -- not the frame layer's, which ends it before it writes the GOAWAY.
template <typename Protocol, typename IO>
void
headers_on_an_even_stream(Protocol &protocol, IO &io) {
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 2,
               encode_hpack_headers(default_request_headers("/even")));
    drive(protocol, io);
}

[[nodiscard]] qb::http::Response
late_response() {
    qb::http::Response response;
    response.status() = qb::http::status::OK;
    response.body()   = "too late";
    return response;
}

/// Nothing after the GOAWAY that ends the connection in @p output, and that GOAWAY there.
void
expect_nothing_after_the_closing_goaway(const qb::allocator::pipe<char> &output) {
    const auto [closed, after] = frames_after_the_closing_goaway(output);
    ASSERT_TRUE(closed) << "the server did not end the connection with a GOAWAY";
    EXPECT_TRUE(after.empty()) << after.size() << " frame(s) written after the GOAWAY, the first of type "
                               << (after.empty() ? 0 : static_cast<int>(after.front().type));
}

} // namespace qb1270_part6b_test

// The same GOAWAY(NO_ERROR) again and again while an upload is in flight: each was dispatched -- logged at WARN by the
// protocol and again by the stock session -- moved nothing, drew no reply and took no token, so a client could send it
// for ever. The first is dispatched; each after it takes a token of the bucket of the frames that make no progress, and
// one that changes nothing is not dispatched again: the connection ends at the repeat past the burst, with
// GOAWAY(ENHANCE_YOUR_CALM).
TEST(HTTP2ServerProtocol, ARepeatedGoawayIsDispatchedOnceAndCutWhenItNeverEnds) {
    using namespace qb1270_part6b_test;
    an_upload_in_flight s;
    const auto          goaway = goaway_payload(0, ErrorCode::NO_ERROR);
    std::size_t         cut    = 0;
    for (std::size_t i = 1; i <= 3 * burst && cut == 0; ++i) {
        push_frame(s.io, FrameType::GOAWAY, 0, 0, goaway);
        drive(s.protocol, s.io);
        if (!s.protocol.ok()) {
            cut = i;
        }
    }
    EXPECT_EQ(cut, burst + 2) << "the first GOAWAY, the burst of repeats, then the repeat past it";
    EXPECT_EQ(s.io.goaway_count, 2) << "the client's GOAWAY dispatched once, then the server's own";
    EXPECT_EQ(s.io.last_goaway_sent, std::optional<bool>{true});
    EXPECT_EQ(s.io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
    const auto own = last_goaway(s.io.output);
    ASSERT_TRUE(own.has_value());
    EXPECT_EQ(own->first, static_cast<uint32_t>(ErrorCode::ENHANCE_YOUR_CALM));
    EXPECT_EQ(own->second, "Excessive frames making no progress (flood)");
}

// A client MUST NOT raise the last-stream-id of its GOAWAY (RFC 9113 §6.8): one that does is a connection error of type
// PROTOCOL_ERROR, as nghttp2 makes it. It was taken as a new GOAWAY.
TEST(HTTP2ServerProtocol, AGoawayThatRaisesItsLastStreamIdIsAConnectionError) {
    using namespace qb1270_part6b_test;
    an_upload_in_flight s;
    push_frame(s.io, FrameType::GOAWAY, 0, 0, goaway_payload(0, ErrorCode::NO_ERROR));
    drive(s.protocol, s.io);
    ASSERT_TRUE(s.protocol.ok());
    push_frame(s.io, FrameType::GOAWAY, 0, 0, goaway_payload(2, ErrorCode::NO_ERROR));
    drive(s.protocol, s.io);
    EXPECT_FALSE(s.protocol.ok());
    EXPECT_EQ(s.io.goaway_count, 2) << "the client's first GOAWAY, then the server's own";
    EXPECT_EQ(s.io.last_goaway_sent, std::optional<bool>{true});
    const auto own = last_goaway(s.io.output);
    ASSERT_TRUE(own.has_value());
    EXPECT_EQ(own->first, static_cast<uint32_t>(ErrorCode::PROTOCOL_ERROR));
    EXPECT_EQ(own->second, "GOAWAY last-stream-id increased");
}

// What a conforming client sends is never cut and each is dispatched: a graceful notice (2^31-1), the last-stream-id it
// settles on, then an error that ends the connection -- each changes something.
TEST(HTTP2ServerProtocol, AGoawayThatLowersItsLastStreamIdOrEndsTheConnectionIsDispatched) {
    using namespace qb1270_part6b_test;
    an_upload_in_flight s;
    push_frame(s.io, FrameType::GOAWAY, 0, 0, goaway_payload(0x7FFFFFFFu, ErrorCode::NO_ERROR));
    push_frame(s.io, FrameType::GOAWAY, 0, 0, goaway_payload(0, ErrorCode::NO_ERROR));
    drive(s.protocol, s.io);
    EXPECT_TRUE(s.protocol.ok());
    EXPECT_EQ(s.io.goaway_count, 2);
    push_frame(s.io, FrameType::GOAWAY, 0, 0, goaway_payload(0, ErrorCode::INTERNAL_ERROR));
    drive(s.protocol, s.io);
    EXPECT_FALSE(s.protocol.ok());
    EXPECT_EQ(s.io.goaway_count, 3);
    EXPECT_EQ(s.io.last_goaway_sent, std::optional<bool>{false}) << "the client's error, not a guard of the server";
    EXPECT_EQ(s.io.last_goaway_error, ErrorCode::INTERNAL_ERROR);
}

// A client that lowers its last-stream-id each time changes something with each GOAWAY -- each is dispatched -- and is
// still cut, every GOAWAY after the first taking a token: only the copies that changed nothing were. And the bound it may
// not raise is the last one it sent: a GOAWAY above the one dispatched last, if below the first, is a connection error.
TEST(HTTP2ServerProtocol, AGoawayLoweredEachTimeIsCutAndOneRaisedAboveTheLastIsRefused) {
    using namespace qb1270_part6b_test;
    {
        SCOPED_TRACE("lowered by one each time");
        an_upload_in_flight s;
        std::size_t         cut = 0;
        for (std::size_t i = 1; i <= 3 * burst && cut == 0; ++i) {
            push_frame(s.io, FrameType::GOAWAY, 0, 0, goaway_payload(0x7FFFFFFFu - static_cast<uint32_t>(i), ErrorCode::NO_ERROR));
            drive(s.protocol, s.io);
            if (!s.protocol.ok()) {
                cut = i;
            }
        }
        EXPECT_EQ(cut, burst + 2) << "the first GOAWAY, the burst of lowered ones, then the one past it";
        EXPECT_EQ(static_cast<std::size_t>(s.io.goaway_count), burst + 2) << "each lowered GOAWAY dispatched, then the server's own";
        const auto own = last_goaway(s.io.output);
        ASSERT_TRUE(own.has_value());
        EXPECT_EQ(own->first, static_cast<uint32_t>(ErrorCode::ENHANCE_YOUR_CALM));
    }
    {
        SCOPED_TRACE("raised above the last one dispatched");
        an_upload_in_flight s;
        push_frame(s.io, FrameType::GOAWAY, 0, 0, goaway_payload(0x7FFFFFFFu, ErrorCode::NO_ERROR));
        push_frame(s.io, FrameType::GOAWAY, 0, 0, goaway_payload(0, ErrorCode::NO_ERROR));
        drive(s.protocol, s.io);
        ASSERT_TRUE(s.protocol.ok());
        ASSERT_EQ(s.io.goaway_count, 2);
        push_frame(s.io, FrameType::GOAWAY, 0, 0, goaway_payload(2, ErrorCode::NO_ERROR));
        drive(s.protocol, s.io);
        EXPECT_FALSE(s.protocol.ok());
        const auto own = last_goaway(s.io.output);
        ASSERT_TRUE(own.has_value());
        EXPECT_EQ(own->first, static_cast<uint32_t>(ErrorCode::PROTOCOL_ERROR));
        EXPECT_EQ(own->second, "GOAWAY last-stream-id increased");
    }
}

// Nothing follows the GOAWAY that ends a connection (RFC 9113 §5.4.1). Requests read before it, their responses not
// sent: the server ends the connection, then the application answers one, resets another, begins a streamed response
// on a third, starts a graceful shutdown. Each is refused and writes nothing.
TEST(HTTP2ServerProtocol, NothingFollowsTheGoawayThatEndsTheConnection) {
    using namespace qb1270_part6b_test;
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    request_awaiting_its_response(protocol, io, 1);
    request_awaiting_its_response(protocol, io, 3);
    request_awaiting_its_response(protocol, io, 5);
    ASSERT_EQ(io.request_count, 3);
    headers_on_an_even_stream(protocol, io);
    ASSERT_FALSE(protocol.ok());
    EXPECT_FALSE(protocol.send_response(1, late_response()));
    const int stream_errors = io.stream_error_count;
    protocol.send_rst_stream(3, ErrorCode::CANCEL, "the application cancels");
    EXPECT_EQ(io.stream_error_count, stream_errors) << "a reset never written was reported to the application as sent";
    EXPECT_FALSE(protocol.begin_streamed_response(5, late_response(), false));
    EXPECT_FALSE(protocol.begin_graceful_shutdown());
    expect_nothing_after_the_closing_goaway(io.output);
}

// The same while the connection ends: the observer of the GOAWAY event answers a request -- of the server's own GOAWAY,
// and of a client's GOAWAY of an error. Each ran while the protocol still said ok(), and its response was written.
TEST(HTTP2ServerProtocol, NothingFollowsTheGoawayThatEndsTheConnectionFromItsObserver) {
    using namespace qb1270_part6b_test;
    {
        SCOPED_TRACE("the server's own GOAWAY");
        ActingOnGoawayIO io;
        ActingProtocol   protocol(io);
        do_handshake(protocol, io);
        request_awaiting_its_response(protocol, io, 1);
        ASSERT_EQ(io.request_count, 1);
        bool answered = false;
        io.act        = [&](const qb::protocol::http2::Http2GoAwayEvent &event) {
            if (event.sent) {
                answered = protocol.send_response(1, late_response());
            }
        };
        headers_on_an_even_stream(protocol, io);
        ASSERT_FALSE(protocol.ok());
        EXPECT_FALSE(answered) << "the observer's response was taken";
        expect_nothing_after_the_closing_goaway(io.output);
    }
    {
        SCOPED_TRACE("the client's GOAWAY of an error");
        ActingOnGoawayIO io;
        ActingProtocol   protocol(io);
        do_handshake(protocol, io);
        request_awaiting_its_response(protocol, io, 1);
        ASSERT_EQ(io.request_count, 1);
        bool answered = false;
        io.act        = [&](const qb::protocol::http2::Http2GoAwayEvent &event) {
            if (!event.sent) {
                answered = protocol.send_response(1, late_response());
            }
        };
        const std::size_t before = io.output.size();
        push_frame(io, FrameType::GOAWAY, 0, 0, goaway_payload(0, ErrorCode::INTERNAL_ERROR));
        drive(protocol, io);
        ASSERT_FALSE(protocol.ok());
        EXPECT_FALSE(answered) << "the observer's response was taken";
        EXPECT_EQ(io.output.size(), before) << "written after the client's GOAWAY ended the connection";
    }
}

// ---------------------------------------------------------------------------
// The idle sweep and the turns (Huly QB-1248).
//
// The sweep is handed its time: these cases step it by seconds from a reading
// of the steady clock taken once the connection is up -- no sleep, and the
// bounds are the session's own (30 s, 10 s, the session's 60 s). A stream is
// bounded by whose turn it is: the client's while its request is not complete,
// the peer's while it has not taken what the response has for it, the
// handler's otherwise. On an io that counts its output, as the session does,
// a response progresses when the SOCKET takes its frames.
// ---------------------------------------------------------------------------

namespace qb1248_sweep_test {
using namespace std::chrono_literals;

/// An io that counts its output as the HTTP/2 session does (h2::counts_drained_output): what it was ever handed, and
/// what its socket took of it -- socket_takes() is the socket. `protocol()` is what a session's is, the protocol the io
/// runs: the reset's observer lowers it when `observer_clears`, as a hook that clears the protocols would, then does
/// what `observer` says, as an application's hook may act on the protocol that notifies it.
struct CountingIO : Http2FakeIO {
    unsigned                                               refuse_write    = 0;
    std::uint64_t                                          appended        = 0;
    const void                                            *running         = nullptr;
    bool                                                   observer_clears = false;
    std::function<void(const h2::Http2StreamErrorEvent &)> observer;

    template <typename Frame>
    CountingIO &
    operator<<(const Frame &frame) {
        if (refuse_write && --refuse_write == 0)
            throw std::bad_alloc{};
        const auto before = output.size();
        output.put(frame);
        appended += output.size() - before;
        return *this;
    }
    [[nodiscard]] std::uint64_t
    appended_total() const noexcept {
        return appended;
    }
    [[nodiscard]] std::uint64_t
    drained_total() noexcept {
        return appended - output.size();
    }
    [[nodiscard]] const void *
    protocol() const noexcept {
        return running;
    }
    int refused_blocks_open = 0; ///< the times the protocol told a refused header block was left open
    void
    http2_refused_block_open() noexcept {
        ++refused_blocks_open;
    }
    using Http2FakeIO::on;
    void
    on(const h2::Http2StreamErrorEvent &event) {
        Http2FakeIO::on(event);
        if (observer_clears) {
            running = nullptr;
        }
        if (observer) {
            observer(event);
        }
    }
};
static_assert(h2::counts_drained_output<CountingIO>, "the sweep reads this io's drain");
static_assert(!h2::counts_drained_output<Http2FakeIO>, "the plain fake keeps the older reading: a frame written is progress");

using CountingProtocol = qb::protocol::http2::ServerHttp2Protocol<CountingIO>;

constexpr auto kIdle = 30s, kIncomplete = 10s, kUnanswered = 60s;

/// A connection up on a counting io, the handshake's frames taken by the socket, and the time the sweeps count from.
struct Connection {
    CountingIO                            io;
    CountingProtocol                      protocol{io};
    std::chrono::steady_clock::time_point t0;

    explicit Connection(uint32_t initial_window = 65535) {
        io.running = &protocol; // before the first frame: an io that runs another protocol has retired this one
        push_preface(io);
        push_frame(io, FrameType::SETTINGS, 0, 0,
                   encode_settings_payload({{Http2SettingIdentifier::SETTINGS_INITIAL_WINDOW_SIZE, initial_window}}));
        drive(protocol, io);
        socket_takes_everything(io);
        t0 = std::chrono::steady_clock::now();
    }
    /// The sweep, @p at after the connection came up: the number of streams it reset.
    uint32_t
    sweep(std::chrono::seconds at) {
        return protocol.cleanup_idle_streams(t0 + at, kIdle, kIncomplete, kUnanswered);
    }
    /// The same sweep with its three bounds in minutes, for a stream that makes no progress: its clock is not the sweeps'
    /// but the instant it was created at, which a loaded host puts some time after t0.
    uint32_t
    sweep(std::chrono::minutes at) {
        return protocol.cleanup_idle_streams(t0 + at, 30min, 10min, 60min);
    }
    void
    get(uint32_t id, const std::string &path) { // a request dispatched at once
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, id,
                   encode_hpack_headers(default_request_headers(path)));
        drive(protocol, io);
    }
    void
    post(uint32_t id, const std::string &path) { // a request whose body has not ended
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS, id,
                   encode_hpack_headers({{":method", "POST"}, {":scheme", "https"}, {":authority", "example.test"}, {":path", path}}));
        drive(protocol, io);
    }
    void
    data(uint32_t id, const std::string &octets, bool end_stream = false) {
        push_frame(io, FrameType::DATA, end_stream ? qb::protocol::http2::FLAG_END_STREAM : uint8_t{0}, id,
                   std::vector<uint8_t>(octets.begin(), octets.end()));
        drive(protocol, io);
    }
    void
    window_update(uint32_t id, uint32_t increment) {
        make_window_update_frame(io, id, increment);
        drive(protocol, io);
    }
    [[nodiscard]] bool
    respond(uint32_t id, std::size_t body_octets) {
        qb::http::Response response;
        response.status() = qb::http::status::OK;
        response.body()   = std::string(body_octets, 'r');
        return protocol.send_response(id, response);
    }
};

TEST(HTTP2ServerProtocol, AnIdleResetRefusedMemoryCanFinishAtTheNextSweep) {
    Connection c;
    c.get(1, "/one");
    c.get(3, "/two");
    ASSERT_EQ(c.sweep(0s), 0u);
    c.io.refuse_write = 2;
    EXPECT_EQ(c.sweep(61s), 1u);
    EXPECT_EQ(c.io.stream_error_count, 1);
    EXPECT_TRUE(c.protocol.ok());
    EXPECT_EQ(c.sweep(62s), 1u);
    EXPECT_EQ(c.io.stream_error_count, 2);
    EXPECT_FALSE(c.protocol.has_streams());
}

// One connection, three streams, each at a different turn: every one is reset at its own bound, and at no other.
TEST(HTTP2ServerProtocol, TheIdleSweepBoundsAStreamByWhoseTurnItIs) {
    Connection c(10);        // a response leaves 10 octets, then waits for its window
    c.post(1, "/upload");    // the client's turn: its request is not complete
    c.get(3, "/unanswered"); // its handler's: dispatched, nothing sent
    c.get(5, "/blocked");    // the peer's: a response its window holds back
    ASSERT_TRUE(c.respond(5, 100));
    ASSERT_EQ(c.io.request_count, 2);
    socket_takes_everything(c.io); // the socket is not what holds stream 5: its window is
    ASSERT_EQ(c.sweep(0min), 0u);  // the sweep that sees the dispatches, and what the socket took

    EXPECT_EQ(c.sweep(9min), 0u);
    EXPECT_EQ(c.sweep(11min), 1u) << "a request not complete has 10 min";
    EXPECT_TRUE(c.protocol.is_stream_closed(1));
    EXPECT_FALSE(c.protocol.is_stream_closed(3));
    EXPECT_FALSE(c.protocol.is_stream_closed(5));

    EXPECT_EQ(c.sweep(29min), 0u);
    EXPECT_EQ(c.sweep(31min), 1u) << "a response its peer does not take has 30 min";
    EXPECT_TRUE(c.protocol.is_stream_closed(5));
    EXPECT_FALSE(c.protocol.is_stream_closed(3)) << "a handler that has not answered is not a peer that does not take";

    EXPECT_EQ(c.sweep(59min), 0u);
    EXPECT_EQ(c.sweep(61min), 1u) << "a request its handler has not answered has the session's timeout";
    EXPECT_TRUE(c.protocol.is_stream_closed(3));
    EXPECT_EQ(c.io.stream_error_count, 3);
    EXPECT_EQ(c.io.last_stream_error, ErrorCode::CANCEL);
    EXPECT_TRUE(c.protocol.ok());
    EXPECT_FALSE(c.protocol.has_streams());
}

TEST(HTTP2ServerProtocol, NonpositiveUnansweredLimitsLeaveTheHandlerRunning) {
    for (const auto limit : {0s, -1s}) {
        Connection c;
        c.get(1, "/long-poll");
        EXPECT_EQ(c.protocol.cleanup_idle_streams(c.t0, kIdle, kIncomplete, limit), 0u);
        EXPECT_EQ(c.protocol.cleanup_idle_streams(c.t0 + 24h, kIdle, kIncomplete, limit), 0u);
        EXPECT_FALSE(c.protocol.is_stream_closed(1));
    }
}

TEST(HTTP2ServerProtocol, TwoArgumentSweepStillAppliesANegativeIdleLimitToHandlers) {
    Connection c;
    c.get(1, "/long-poll");
    EXPECT_EQ(c.protocol.cleanup_idle_streams(-1s, kIncomplete), 1u);
    EXPECT_TRUE(c.protocol.is_stream_closed(1));
}

// A session without a timeout hands the sweep no bound for a handler: the request waits for it.
TEST(HTTP2ServerProtocol, WithoutASessionTimeoutAHandlerHasNoBound) {
    Connection c;
    c.get(1, "/long-poll");
    ASSERT_EQ(c.protocol.cleanup_idle_streams(c.t0, kIdle, kIncomplete, qb::duration::max()), 0u);
    EXPECT_EQ(c.protocol.cleanup_idle_streams(c.t0 + 24h, kIdle, kIncomplete, qb::duration::max()), 0u);
    EXPECT_FALSE(c.protocol.is_stream_closed(1));
}

// The download that flows slowly: the response's frames are queued, the peer sends no WINDOW_UPDATE for a minute --
// it has not read half its window -- and the socket takes a little between two sweeps. Counted on what the protocol
// queued, as it was, the stream was reset 30 s after its last DATA frame was written.
TEST(HTTP2ServerProtocol, AResponseTheSocketTakesSlowlyIsNotIdle) {
    Connection c(32768);
    c.get(1, "/download");
    ASSERT_TRUE(c.respond(1, 100 * 1024)); // HEADERS and 32 KiB of DATA queued, the rest behind the stream's window
    ASSERT_GT(c.io.output.size(), 32768u);
    ASSERT_EQ(c.sweep(0s), 0u);
    for (int at = 5; at <= 60; at += 5) {
        socket_takes(c.io, 1000); // 200 octets a second
        EXPECT_EQ(c.sweep(std::chrono::seconds(at)), 0u) << "at " << at << " s";
    }
    ASSERT_FALSE(c.protocol.is_stream_closed(1));

    // The socket has taken everything and the peer still grants nothing: now it is the peer that does not take.
    socket_takes_everything(c.io);
    EXPECT_EQ(c.sweep(65s), 0u); // the sweep that sees the last of it leave
    EXPECT_EQ(c.sweep(94s), 0u);
    EXPECT_EQ(c.sweep(96s), 1u);
    EXPECT_TRUE(c.protocol.is_stream_closed(1));
}

// What the socket takes of one stream's frames is no progress of another's: a request its handler has not answered
// is reset at its bound beside a download that flows.
TEST(HTTP2ServerProtocol, WhatTheSocketTakesOfAnotherStreamIsNotThisStreamsProgress) {
    Connection c(32768);
    c.get(1, "/unanswered");
    c.get(3, "/download");
    ASSERT_TRUE(c.respond(3, 100 * 1024));
    ASSERT_EQ(c.sweep(0s), 0u);
    for (int at = 5; at <= 60; at += 5) {
        socket_takes(c.io, 1000);
        EXPECT_EQ(c.sweep(std::chrono::seconds(at)), 0u) << "at " << at << " s";
    }
    socket_takes(c.io, 1000);
    EXPECT_EQ(c.sweep(61s), 1u);
    EXPECT_TRUE(c.protocol.is_stream_closed(1));
    EXPECT_FALSE(c.protocol.is_stream_closed(3));
}

// A request not yet complete is the peer's to finish: the idle bound holds for it too, when it is the shorter one.
TEST(HTTP2ServerProtocol, ARequestNotCompleteIsBoundedByTheIdleBoundToo) {
    Connection c;
    c.post(1, "/upload");
    EXPECT_EQ(c.protocol.cleanup_idle_streams(c.t0 + 4min, /*max_idle=*/5min, /*max_incomplete=*/10min, 60min), 0u);
    EXPECT_EQ(c.protocol.cleanup_idle_streams(c.t0 + 6min, /*max_idle=*/5min, /*max_incomplete=*/10min, 60min), 1u);
}

// The converse: frames queued behind a socket that takes nothing are no progress, whatever the peer's WINDOW_UPDATE
// frames let out. Counted on what the protocol queued, each of them restarted the stream's clock.
TEST(HTTP2ServerProtocol, DataQueuedBehindASocketThatTakesNothingIsNoProgress) {
    Connection c(10);
    c.get(1, "/download");
    ASSERT_TRUE(c.respond(1, 100));
    socket_takes_everything(c.io);
    ASSERT_EQ(c.sweep(0s), 0u);

    c.window_update(1, 10); // 10 more octets are queued; the socket takes none of them
    ASSERT_GT(c.io.output.size(), 0u);
    EXPECT_EQ(c.sweep(20s), 0u);
    c.window_update(1, 10);
    EXPECT_EQ(c.sweep(29s), 0u);
    EXPECT_EQ(c.sweep(31s), 1u) << "nothing left the socket for 31 s";
    EXPECT_TRUE(c.protocol.is_stream_closed(1));
}

// A response whose head alone is queued, and not taken: the peer's turn (30 s), not the handler's (60 s).
TEST(HTTP2ServerProtocol, AResponseHeadTheSocketHasNotTakenIsThePeersTurn) {
    Connection c;
    c.get(1, "/events");
    qb::http::Response head;
    head.status() = qb::http::status::OK;
    ASSERT_TRUE(c.protocol.begin_streamed_response(1, head, false));
    ASSERT_GT(c.io.output.size(), 0u); // its HEADERS, which the socket does not take
    ASSERT_EQ(c.sweep(0s), 0u);
    EXPECT_EQ(c.sweep(29s), 0u);
    EXPECT_EQ(c.sweep(31s), 1u);
}

// Once taken, the same head leaves the stream to its handler: 60 s from the sweep that saw it leave.
TEST(HTTP2ServerProtocol, AResponseHeadTheSocketTookLeavesTheTurnToTheHandler) {
    Connection c;
    c.get(1, "/events");
    qb::http::Response head;
    head.status() = qb::http::status::OK;
    ASSERT_TRUE(c.protocol.begin_streamed_response(1, head, false));
    socket_takes_everything(c.io);
    ASSERT_EQ(c.sweep(0s), 0u);
    EXPECT_EQ(c.sweep(31s), 0u);
    EXPECT_EQ(c.sweep(59s), 0u);
    EXPECT_EQ(c.sweep(61s), 1u);
}

// The hand-over: a handler's turn ends, and its peer's clock starts, when
// the application hands the stream something at a moment the peer owed it nothing. A streamed response quiet for 40 s
// -- within its handler's 60 s -- writes a piece that a neighbour's download keeps waiting for the connection's
// window: judged on the handler's clock, the piece was reset a second later as one its peer had not taken for 30 s.
TEST(HTTP2ServerProtocol, APieceWrittenAfterAQuietHandlersTurnStartsItsPeersClock) {
    Connection c; // the streams' windows and the connection's: 65535
    c.get(1, "/download");
    c.get(3, "/events");
    qb::http::Response head;
    head.status() = qb::http::status::OK;
    ASSERT_TRUE(c.protocol.begin_streamed_response(3, head, false));
    ASSERT_TRUE(c.respond(1, 1024 * 1024)); // the download takes the connection's whole window
    socket_takes_everything(c.io);
    ASSERT_EQ(c.sweep(0s), 0u);
    for (int at = 5; at <= 40; at += 5) {
        c.window_update(0, 16384); // the peer reads the download, and credits it
        c.window_update(1, 16384);
        socket_takes_everything(c.io);
        ASSERT_EQ(c.sweep(std::chrono::seconds(at)), 0u) << "at " << at << " s";
    }
    ASSERT_FALSE(c.protocol.is_stream_closed(3));
    ASSERT_TRUE(c.protocol.write_streamed_body(3, "data: tick\n\n")); // 40 s: the download took the last credit
    ASSERT_EQ(sum_data_bytes(c.io.output, 3), 0u) << "the piece waits for the connection's window";
    EXPECT_EQ(c.sweep(41s), 0u) << "reset a second after its piece was written";
    EXPECT_FALSE(c.protocol.is_stream_closed(3));
    c.window_update(0, 16384); // the next credit: the turns serve the piece that waits
    EXPECT_GT(sum_data_bytes(c.io.output, 3), 0u) << "the piece never left";
}

// The same with a buffered response its handler writes at 40 s: the sweep that runs before the socket's next write
// pass read it as a response its peer had not taken for 30 s.
TEST(HTTP2ServerProtocol, AResponseWrittenWithinItsHandlersBoundHasItsPeersWholeBound) {
    Connection c;
    c.get(1, "/slow");
    ASSERT_EQ(c.sweep(0s), 0u);
    for (int at = 5; at <= 35; at += 5) {
        ASSERT_EQ(c.sweep(std::chrono::seconds(at)), 0u) << "at " << at << " s";
    }
    ASSERT_TRUE(c.respond(1, 100 * 1024)); // HEADERS and 64 KiB queued, the rest behind the windows
    ASSERT_GT(c.io.output.size(), 0u);
    EXPECT_EQ(c.sweep(40s), 0u) << "a response written a moment ago was reset as one its peer had not taken for 30 s";
    EXPECT_FALSE(c.protocol.is_stream_closed(1));
    // The peer takes none of it: its own bound, counted from the sweep that saw the hand-over.
    EXPECT_EQ(c.sweep(69s), 0u);
    EXPECT_EQ(c.sweep(71s), 1u);
}

// The hand-over at a streamed response's head, and at its end: each written 40 s into a handler's turn, to a socket
// that takes nothing before the next sweep.
TEST(HTTP2ServerProtocol, AStreamedHeadAndAStreamedEndWrittenLateHaveTheirPeersWholeBound) {
    Connection c;
    c.get(1, "/late-head");
    c.get(3, "/late-end");
    qb::http::Response head;
    head.status() = qb::http::status::OK;
    ASSERT_TRUE(c.protocol.begin_streamed_response(3, head, false));
    socket_takes_everything(c.io); // stream 3's head has left: its handler's turn again
    ASSERT_EQ(c.sweep(0s), 0u);
    ASSERT_EQ(c.sweep(35s), 0u);
    ASSERT_TRUE(c.protocol.begin_streamed_response(1, head, false)); // 40 s: a head ...
    ASSERT_TRUE(c.protocol.end_streamed_response(3, nullptr));       // ... and an end, neither taken by the socket
    ASSERT_GT(c.io.output.size(), 0u);
    EXPECT_EQ(c.sweep(40s), 0u) << "judged on its handler's clock";
    EXPECT_FALSE(c.protocol.is_stream_closed(1));
    EXPECT_EQ(c.sweep(69s), 0u);
    EXPECT_EQ(c.sweep(71s), 1u) << "the head its peer has not taken for 30 s"; // stream 3 ended: its END_STREAM closed it
    EXPECT_TRUE(c.protocol.is_stream_closed(1));
}

// The hand-over at a streamed response's END, where it shows: an END_STREAM that waits for the socket's room -- a
// neighbour's pieces fill the output -- 40 s into its handler's turn. (An END_STREAM that leaves at once closes its
// stream, and the sweep has nothing to judge.)
TEST(HTTP2ServerProtocol, AStreamedEndThatWaitsForTheSocketsRoomHasItsPeersWholeBound) {
    Connection c(8 * 1024 * 1024);
    c.window_update(0, 8 * 1024 * 1024); // neither the streams' windows nor the connection's hold anything
    qb::http::Response head;
    head.status() = qb::http::status::OK;
    c.get(1, "/events");
    ASSERT_TRUE(c.protocol.begin_streamed_response(1, head, false));
    socket_takes_everything(c.io); // its head has left: its handler's turn
    c.io.write_cap = 100000;
    c.get(3, "/neighbour");
    ASSERT_TRUE(c.protocol.begin_streamed_response(3, head, false));
    ASSERT_TRUE(c.protocol.write_streamed_body(3, std::string(200 * 1024, 'n'))); // fills the socket's room, never taken
    ASSERT_TRUE(c.protocol.streams_wait_for_socket());
    ASSERT_EQ(c.sweep(0s), 0u);
    EXPECT_EQ(c.sweep(31s), 1u); // the neighbour, whose peer takes nothing: its frames stay in the output
    ASSERT_TRUE(c.protocol.is_stream_closed(3));
    ASSERT_FALSE(c.protocol.is_stream_closed(1));

    const auto before = c.io.output.size();
    ASSERT_TRUE(c.protocol.end_streamed_response(1, nullptr)); // 40 s: its END_STREAM finds no room
    ASSERT_EQ(c.io.output.size(), before) << "the END_STREAM left: the case proves nothing";
    EXPECT_EQ(c.sweep(41s), 0u) << "an end handed over a second ago, judged on its handler's 41 s";
    EXPECT_FALSE(c.protocol.is_stream_closed(1));
    EXPECT_EQ(c.sweep(70s), 0u);
    EXPECT_EQ(c.sweep(72s), 1u);
}

// What is handed over while the peer already owes moves nothing: a handler that keeps writing to a peer that takes
// nothing does not keep its stream.
TEST(HTTP2ServerProtocol, WhatAHandlerWritesToAPeerThatAlreadyOwesMovesNothing) {
    Connection c(10);
    c.get(1, "/events");
    qb::http::Response head;
    head.status() = qb::http::status::OK;
    ASSERT_TRUE(c.protocol.begin_streamed_response(1, head, false));
    ASSERT_TRUE(c.protocol.write_streamed_body(1, std::string(100, 'e'))); // 10 octets leave, 90 wait for the window
    ASSERT_EQ(c.sweep(0s), 0u);
    for (int at = 10; at <= 20; at += 10) {
        ASSERT_TRUE(c.protocol.write_streamed_body(1, "more")); // behind what already waits
        EXPECT_EQ(c.sweep(std::chrono::seconds(at)), 0u);
    }
    ASSERT_TRUE(c.protocol.write_streamed_body(1, "more"));
    EXPECT_EQ(c.sweep(31s), 1u);
}

// A pushed response that waits for room under the client's SETTINGS_MAX_CONCURRENT_STREAMS waits on what the
// connection shares -- the pushed responses in front of it, which its peer takes with the connection's DATA:
// reset 30 s after it was answered, it went while the push that held its room was
// still leaving. Once nothing of the connection's DATA leaves it has the peer's bound, 30 s, as the push in front has.
TEST(HTTP2ServerProtocol, APushedResponseThatWaitsForTheClientsRoomProgressesWithTheConnection) {
    Connection c(0); // no stream window
    push_frame(c.io, FrameType::SETTINGS, 0, 0,
               encode_settings_payload(
                   {{Http2SettingIdentifier::SETTINGS_ENABLE_PUSH, 1u}, {Http2SettingIdentifier::SETTINGS_MAX_CONCURRENT_STREAMS, 1u}}));
    drive(c.protocol, c.io);
    c.get(1, "/parent");
    for (const uint32_t id : {2u, 4u}) {
        ASSERT_FALSE(c.protocol.send_push_promise(1, id, make_promised_request("https://example.test/" + std::to_string(id))).has_value());
    }
    ASSERT_TRUE(c.respond(1, 0));                                                     // the parent is answered: its stream ends
    ASSERT_TRUE(c.protocol.send_response(4, pushed_response(std::string(100, 'p')))); // the one pushed stream the client allows
    ASSERT_TRUE(c.protocol.send_response(2, pushed_response("def")));                 // waits for room
    socket_takes_everything(c.io);
    ASSERT_EQ(c.sweep(0s), 0u);
    for (int at = 10; at <= 60; at += 10) {
        c.window_update(4, 1); // stream 4 goes on: an octet, which the socket takes
        socket_takes_everything(c.io);
        ASSERT_EQ(c.sweep(std::chrono::seconds(at)), 0u) << "at " << at << " s";
    }
    ASSERT_FALSE(c.protocol.is_stream_closed(2));
    // Nothing more leaves: the push that holds the room, and the one that waits for it (which the reset of the first
    // lets out, and credits with nothing).
    EXPECT_EQ(c.sweep(89s), 0u);
    EXPECT_EQ(c.sweep(91s), 2u);
    EXPECT_TRUE(c.protocol.is_stream_closed(2));
    EXPECT_TRUE(c.protocol.is_stream_closed(4));
}

// While a pushed stream holds that room: with none open -- the client lowered
// its limit to 0 after the promise, a legal value (RFC 9113 section 6.5.2) -- nothing the connection sends lets the
// response out, and it waits on its peer. Credited with any stream's DATA, a download beside it kept it, and the body
// it holds, for the life of the connection.
TEST(HTTP2ServerProtocol, APushedResponseNoPushedStreamHoldsTheRoomOfWaitsOnItsPeer) {
    Connection c(8 * 1024 * 1024);
    push_frame(c.io, FrameType::SETTINGS, 0, 0,
               encode_settings_payload(
                   {{Http2SettingIdentifier::SETTINGS_ENABLE_PUSH, 1u}, {Http2SettingIdentifier::SETTINGS_MAX_CONCURRENT_STREAMS, 1u}}));
    drive(c.protocol, c.io);
    c.get(1, "/download");
    ASSERT_FALSE(c.protocol.send_push_promise(1, 2, make_promised_request("https://example.test/2")).has_value());
    push_frame(c.io, FrameType::SETTINGS, 0, 0, encode_settings_payload({{Http2SettingIdentifier::SETTINGS_MAX_CONCURRENT_STREAMS, 0u}}));
    drive(c.protocol, c.io);
    ASSERT_TRUE(c.protocol.send_response(2, pushed_response(std::string(64 * 1024, 'p')))); // waits for room no stream holds
    ASSERT_EQ(sum_data_bytes(c.io.output, 2), 0u);
    ASSERT_TRUE(c.respond(1, 1024 * 1024)); // the download takes the connection's window
    socket_takes_everything(c.io);
    ASSERT_EQ(c.sweep(0s), 0u);
    for (int at = 20; at <= 100; at += 20) {
        const auto before = sum_data_bytes(c.io.output, 1);
        c.window_update(0, 16384); // the client reads the download: the connection's DATA flows
        ASSERT_GT(sum_data_bytes(c.io.output, 1), before) << "no DATA of the download left: the case proves nothing";
        socket_takes_everything(c.io);
        EXPECT_EQ(c.sweep(std::chrono::seconds(at)), at == 40 ? 1u : 0u) << "at " << at << " s";
    }
    EXPECT_TRUE(c.protocol.is_stream_closed(2)) << "kept by another stream's DATA";
    EXPECT_FALSE(c.protocol.is_stream_closed(1));
}

// Nor while a pushed stream is open that frees no place by ending: the
// client allowed one pushed stream, push 2 opened, then it lowered its limit to 0. Push 4, answered after that, waits
// for a place the end of push 2 will not give it -- 0 streams are not under a limit of 0 --, that is on a SETTINGS of
// its peer alone. Credited with the connection's DATA "while a pushed stream is open", it was kept for as long as the
// client read push 2 a frame at a time.
TEST(HTTP2ServerProtocol, UnderALimitOfZeroAPushedResponseWaitsOnItsPeerWhateverPushedStreamIsOpen) {
    Connection c(8 * 1024 * 1024); // the streams' own windows are not what holds them; the connection's is 65535
    push_frame(c.io, FrameType::SETTINGS, 0, 0,
               encode_settings_payload(
                   {{Http2SettingIdentifier::SETTINGS_ENABLE_PUSH, 1u}, {Http2SettingIdentifier::SETTINGS_MAX_CONCURRENT_STREAMS, 1u}}));
    drive(c.protocol, c.io);
    c.get(1, "/page");
    for (const uint32_t id : {2u, 4u}) {
        ASSERT_FALSE(c.protocol.send_push_promise(1, id, make_promised_request("https://example.test/" + std::to_string(id))).has_value());
    }
    ASSERT_TRUE(c.respond(1, 0));                                                             // the parent is answered: its stream ends
    ASSERT_TRUE(c.protocol.send_response(2, pushed_response(std::string(1024 * 1024, 'p')))); // opens: the client's one place
    push_frame(c.io, FrameType::SETTINGS, 0, 0, encode_settings_payload({{Http2SettingIdentifier::SETTINGS_MAX_CONCURRENT_STREAMS, 0u}}));
    drive(c.protocol, c.io);
    ASSERT_TRUE(c.protocol.send_response(4, pushed_response(std::string(64 * 1024, 'q')))); // waits: one stream is not under 0
    ASSERT_EQ(sum_data_bytes(c.io.output, 4), 0u);
    socket_takes_everything(c.io);
    ASSERT_EQ(c.sweep(0s), 0u);
    for (int at = 20; at <= 100; at += 20) {
        c.window_update(0, 16384); // the client reads push 2: the connection's DATA flows
        ASSERT_GT(sum_data_bytes(c.io.output, 2), 0u) << "no DATA of push 2 left: the case proves nothing";
        socket_takes_everything(c.io);
        EXPECT_EQ(c.sweep(std::chrono::seconds(at)), at == 40 ? 1u : 0u) << "at " << at << " s";
    }
    EXPECT_TRUE(c.protocol.is_stream_closed(4)) << "kept by the DATA of a pushed stream that holds no place for it";
    EXPECT_FALSE(c.protocol.is_stream_closed(2));
}

// Above a limit of 0 the pushed streams open are not counted to say so: the
// client cancels the pushed stream that held its one place, and the observer of that reset runs a sweep -- an
// application may ask for one before the next tick -- before the drain lets the waiting response out. Counting, the
// sweep found a limit of 1 and no pushed stream open, took the response for one nothing could let out, and reset it:
// 35 s after its last progress, with the connection's DATA taken since.
TEST(HTTP2ServerProtocol, ASweepRunWhileAPlaceIsBeingFreedKeepsTheResponseThatWaitsForIt) {
    Connection c(8 * 1024 * 1024); // the streams' own windows are not what holds them; the connection's is 65535
    push_frame(c.io, FrameType::SETTINGS, 0, 0,
               encode_settings_payload(
                   {{Http2SettingIdentifier::SETTINGS_ENABLE_PUSH, 1u}, {Http2SettingIdentifier::SETTINGS_MAX_CONCURRENT_STREAMS, 1u}}));
    drive(c.protocol, c.io);
    c.get(1, "/page");
    for (const uint32_t id : {2u, 4u}) {
        ASSERT_FALSE(c.protocol.send_push_promise(1, id, make_promised_request("https://example.test/" + std::to_string(id))).has_value());
    }
    ASSERT_TRUE(c.respond(1, 0));                                                             // the parent is answered: its stream ends
    ASSERT_TRUE(c.protocol.send_response(2, pushed_response(std::string(1024 * 1024, 'p')))); // opens: the client's one place
    ASSERT_TRUE(c.protocol.send_response(4, pushed_response(std::string(64 * 1024, 'q'))));   // waits for it
    ASSERT_EQ(sum_data_bytes(c.io.output, 4), 0u);
    socket_takes_everything(c.io);
    ASSERT_EQ(c.sweep(0s), 0u);
    c.window_update(0, 16384);
    ASSERT_GT(sum_data_bytes(c.io.output, 2), 0u);
    socket_takes_everything(c.io);
    ASSERT_EQ(c.sweep(20s), 0u); // push 4 progressed with push 2's DATA
    c.window_update(0, 16384);   // 40 s: push 2's DATA flows again
    ASSERT_GT(sum_data_bytes(c.io.output, 2), 0u) << "no DATA of push 2 left: the case proves nothing";
    socket_takes_everything(c.io);
    bool          ran    = false;
    std::uint32_t nested = 0;
    c.io.observer        = [&](const h2::Http2StreamErrorEvent &event) {
        if (event.stream_id == 2 && !ran) {
            ran    = true;
            nested = c.sweep(55s); // the application's sweep, from the hook of push 2's cancelled context
        }
    };
    push_frame(c.io, FrameType::RST_STREAM, 0, 2, std::vector<uint8_t>{0, 0, 0, 0x8}); // the client cancels push 2
    drive(c.protocol, c.io);
    ASSERT_TRUE(ran) << "no observer ran for push 2's reset: the case proves nothing";
    EXPECT_EQ(nested, 0u);
    EXPECT_FALSE(c.protocol.is_stream_closed(4)) << "reset by a sweep that read the place push 2 had just freed";
    EXPECT_EQ(count_frames(c.io.output, FrameType::HEADERS), 1u) << "the response that waited did not leave";
}

// The response that waited is no hand-over when it leaves: it was handed over when it was answered. The sweep resets
// the pushed stream that held the client's one slot, the room lets the waiting response out -- and that response,
// whose peer has taken nothing for 31 s either, had 30 s more, or not, by the order in which the table was walked.
// Both orders: both streams go.
TEST(HTTP2ServerProtocol, APushedResponseTheSweepsOwnResetLetsOutIsNotHandedOverAgain) {
    for (const bool open_is_2 : {true, false}) {
        SCOPED_TRACE(open_is_2 ? "the open pushed stream is 2, the waiting one 4" : "the open pushed stream is 4, the waiting one 2");
        Connection c(0); // no stream window: the pushed bodies wait
        push_frame(c.io, FrameType::SETTINGS, 0, 0,
                   encode_settings_payload(
                       {{Http2SettingIdentifier::SETTINGS_ENABLE_PUSH, 1u}, {Http2SettingIdentifier::SETTINGS_MAX_CONCURRENT_STREAMS, 1u}}));
        drive(c.protocol, c.io);
        c.get(1, "/parent");
        for (const uint32_t id : {2u, 4u}) {
            ASSERT_FALSE(c.protocol.send_push_promise(1, id, make_promised_request("https://example.test/" + std::to_string(id))).has_value());
        }
        const uint32_t open = open_is_2 ? 2u : 4u, waiting = open_is_2 ? 4u : 2u;
        ASSERT_TRUE(c.protocol.send_response(open, pushed_response("abc")));    // opens: its body waits for a window
        ASSERT_TRUE(c.protocol.send_response(waiting, pushed_response("def"))); // waits for the client's room
        socket_takes_everything(c.io);
        ASSERT_EQ(c.sweep(0s), 0u);
        ASSERT_EQ(c.sweep(20s), 0u);
        EXPECT_EQ(c.sweep(31s), 2u);
        EXPECT_TRUE(c.protocol.is_stream_closed(open));
        EXPECT_TRUE(c.protocol.is_stream_closed(waiting)) << "let out by the reset of " << open << ", and given 30 s more";
        EXPECT_FALSE(c.protocol.is_stream_closed(1)) << "its parent's handler has not answered: 60 s";
    }
}

// Nor is it credited with a drain that came before its frame: the same,
// with the answer to a PING taken by the socket between the two sweeps -- octets of no pushed stream. The response the
// reset lets out is written during the sweep, after that drain; read as "the socket took something since the last
// sweep, and this stream has a frame past that point", it was stamped, in one order of the table.
TEST(HTTP2ServerProtocol, APushedResponseLetOutDuringTheSweepIsNotCreditedWithAnEarlierDrain) {
    for (const bool open_is_2 : {true, false}) {
        SCOPED_TRACE(open_is_2 ? "the open pushed stream is 2, the waiting one 4" : "the open pushed stream is 4, the waiting one 2");
        Connection c(0);
        push_frame(c.io, FrameType::SETTINGS, 0, 0,
                   encode_settings_payload(
                       {{Http2SettingIdentifier::SETTINGS_ENABLE_PUSH, 1u}, {Http2SettingIdentifier::SETTINGS_MAX_CONCURRENT_STREAMS, 1u}}));
        drive(c.protocol, c.io);
        c.get(1, "/parent");
        for (const uint32_t id : {2u, 4u}) {
            ASSERT_FALSE(c.protocol.send_push_promise(1, id, make_promised_request("https://example.test/" + std::to_string(id))).has_value());
        }
        const uint32_t open = open_is_2 ? 2u : 4u, waiting = open_is_2 ? 4u : 2u;
        ASSERT_TRUE(c.protocol.send_response(open, pushed_response("abc")));
        ASSERT_TRUE(c.protocol.send_response(waiting, pushed_response("def")));
        socket_takes_everything(c.io);
        ASSERT_EQ(c.sweep(0s), 0u);
        ASSERT_EQ(c.sweep(20s), 0u);
        push_frame(c.io, FrameType::PING, 0, 0, std::vector<uint8_t>(8, 0x5a)); // 25 s: the client pings ...
        drive(c.protocol, c.io);
        ASSERT_GT(c.io.output.size(), 0u) << "no PING ACK: the case proves nothing";
        socket_takes_everything(c.io); // ... and takes the answer
        EXPECT_EQ(c.sweep(31s), 2u);
        EXPECT_TRUE(c.protocol.is_stream_closed(open));
        EXPECT_TRUE(c.protocol.is_stream_closed(waiting))
            << "let out by the reset of " << open << ", then stamped by a drain that came before its frame";
        EXPECT_FALSE(c.protocol.is_stream_closed(1));
    }
}

// The rule, outside the pushed streams: a frame written after the socket's last drain is credited with nothing. The
// client takes the answer to its PING, then grants a response 10 octets it does not take.
TEST(HTTP2ServerProtocol, AFrameWrittenAfterTheSocketsLastDrainIsCreditedWithNothing) {
    Connection c(10);
    c.get(1, "/download");
    ASSERT_TRUE(c.respond(1, 100)); // its head and 10 octets
    socket_takes_everything(c.io);
    ASSERT_EQ(c.sweep(0s), 0u);
    push_frame(c.io, FrameType::PING, 0, 0, std::vector<uint8_t>(8, 0x5a)); // 20 s
    drive(c.protocol, c.io);
    socket_takes_everything(c.io); // the answer to the PING: octets of no stream
    c.window_update(1, 10);        // then 10 more octets of the response, queued behind a socket that takes nothing more
    ASSERT_GT(c.io.output.size(), 0u);
    EXPECT_EQ(c.sweep(25s), 0u);
    EXPECT_EQ(c.sweep(31s), 1u) << "credited with a drain that came before its frame";
    EXPECT_TRUE(c.protocol.is_stream_closed(1));
}

// Nor does a stream lose what the socket took of it when it writes again: the response's frames leave at 20 s, between
// two sweeps, then its peer grants 10 octets more, which the socket does not take. The stream's frames queue anew from
// where the drain stands, and the sweep -- it reads the frames queued now -- no longer saw the drain that took the
// earlier ones: the stream was reset 11 s after the socket had taken its octets.
TEST(HTTP2ServerProtocol, WhatTheSocketTookOfAStreamBeforeItWroteAgainIsItsProgress) {
    Connection c(10);
    c.get(1, "/download");
    ASSERT_TRUE(c.respond(1, 100)); // its head and 10 octets, which the socket has not taken ...
    ASSERT_GT(c.io.output.size(), 0u);
    ASSERT_EQ(c.sweep(0s), 0u);    // ... at the sweep that sees the hand-over
    socket_takes_everything(c.io); // 20 s: the socket takes them
    c.window_update(1, 10);        // and 10 more octets are queued, behind a socket that takes nothing more
    ASSERT_GT(c.io.output.size(), 0u);
    EXPECT_EQ(c.sweep(25s), 0u); // the sweep that sees what left at 20 s
    EXPECT_EQ(c.sweep(31s), 0u) << "reset 11 s after the socket took its frames";
    ASSERT_FALSE(c.protocol.is_stream_closed(1));
    EXPECT_EQ(c.sweep(54s), 0u);
    EXPECT_EQ(c.sweep(56s), 1u) << "nothing left the socket since the sweep at 25 s";
    EXPECT_TRUE(c.protocol.is_stream_closed(1));
}

// A response that waits for the connection's window -- its own is open -- waits on what its neighbours share, and for
// its turn: it progresses with the connection's DATA, any stream's (waits_on_the_connection()). Five
// downloads behind a connection window the peer reopens a frame at a time, every 20 s: each stream is served every
// 100 s, and judged on its own frames alone it was reset 30 s after its last turn, as a response its peer did not take
// -- on a connection whose peer takes everything it is sent.
TEST(HTTP2ServerProtocol, ResponsesThatWaitForTheConnectionsWindowProgressWithItsData) {
    Connection c(8 * 1024 * 1024); // the streams' windows hold nothing back: the connection's, 65535, does
    for (const uint32_t id : {1u, 3u, 5u, 7u, 9u}) {
        c.get(id, "/download");
        ASSERT_TRUE(c.respond(id, 1024 * 1024));
    }
    socket_takes_everything(c.io);
    ASSERT_EQ(c.sweep(0s), 0u);
    for (int at = 20; at <= 300; at += 20) {
        c.window_update(0, 16384); // the peer read a frame's worth, and says so: one stream's turn
        socket_takes_everything(c.io);
        ASSERT_EQ(c.sweep(std::chrono::seconds(at)), 0u) << "at " << at << " s";
    }
    // The connection's DATA stops: every response waits on a peer that takes nothing more.
    EXPECT_EQ(c.sweep(329s), 0u);
    EXPECT_EQ(c.sweep(331s), 5u);
}

// The same on an io that does not count its output, where a frame written is the progress, as it was: the
// connection's DATA is a DATA frame written for any stream.
TEST(HTTP2ServerProtocol, OnAnIoThatDoesNotCountResponsesThatWaitForTheConnectionsWindowProgressWithTheDataWritten) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    push_frame(io, FrameType::SETTINGS, 0, 0,
               encode_settings_payload({{Http2SettingIdentifier::SETTINGS_INITIAL_WINDOW_SIZE, 8u * 1024 * 1024}}));
    drive(protocol, io);
    const auto t0    = std::chrono::steady_clock::now();
    const auto sweep = [&](std::chrono::seconds at) {
        return protocol.cleanup_idle_streams(t0 + at, kIdle, kIncomplete, kUnanswered);
    };
    qb::http::Response response;
    response.status() = qb::http::status::OK;
    response.body()   = std::string(1024 * 1024, 'r');
    for (const uint32_t id : {1u, 3u, 5u}) {
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, id,
                   encode_hpack_headers(default_request_headers("/download")));
        drive(protocol, io);
        ASSERT_TRUE(protocol.send_response(id, response));
    }
    ASSERT_EQ(sweep(0s), 0u);
    for (int at = 20; at <= 120; at += 20) {
        make_window_update_frame(io, 0, 16384);
        drive(protocol, io);
        ASSERT_EQ(sweep(std::chrono::seconds(at)), 0u) << "at " << at << " s";
    }
    EXPECT_EQ(sweep(149s), 0u);
    EXPECT_EQ(sweep(151s), 3u);
}

// One its own window holds waits on its peer, whatever the connection moves: the peer grants the connection and
// stream 1, and nothing to stream 3.
TEST(HTTP2ServerProtocol, AResponseItsOwnWindowHoldsDoesNotProgressWithTheConnection) {
    Connection c(10); // a response leaves 10 octets, then waits for its own window
    c.get(1, "/download");
    c.get(3, "/held");
    ASSERT_TRUE(c.respond(1, 1024 * 1024));
    ASSERT_TRUE(c.respond(3, 100));
    c.window_update(1, 8 * 1024 * 1024); // stream 1's own window opens: it sends what the connection's allows, and waits for it
    socket_takes_everything(c.io);
    ASSERT_EQ(c.sweep(0s), 0u);
    for (int at = 10; at <= 30; at += 10) {
        c.window_update(0, 16384); // the connection's DATA flows: stream 1's
        socket_takes_everything(c.io);
        EXPECT_EQ(c.sweep(std::chrono::seconds(at)), 0u) << "at " << at << " s";
    }
    c.window_update(0, 16384);
    socket_takes_everything(c.io);
    EXPECT_EQ(c.sweep(31s), 1u) << "a response its own window holds was kept by its neighbour's DATA";
    EXPECT_TRUE(c.protocol.is_stream_closed(3));
    EXPECT_FALSE(c.protocol.is_stream_closed(1));
}

// The connection's DATA, not its octets: a peer that grants no window keeps nothing by having its PINGs answered.
TEST(HTTP2ServerProtocol, WhatTheSocketTakesOfNoDataIsNotTheConnectionsFlow) {
    Connection c(8 * 1024 * 1024);
    c.get(1, "/download");
    c.get(3, "/download");
    ASSERT_TRUE(c.respond(1, 1024 * 1024)); // takes the connection's window, and waits for more
    ASSERT_TRUE(c.respond(3, 1024 * 1024)); // its head leaves, its body waits for the connection's window
    socket_takes_everything(c.io);
    ASSERT_EQ(c.sweep(0s), 0u);
    for (int at = 10; at <= 30; at += 10) {
        push_frame(c.io, FrameType::PING, 0, 0, std::vector<uint8_t>(8, 0x5a));
        drive(c.protocol, c.io);
        ASSERT_GT(c.io.output.size(), 0u) << "no PING ACK: the case proves nothing";
        socket_takes_everything(c.io); // the answer to the PING: octets of no response
        EXPECT_EQ(c.sweep(std::chrono::seconds(at)), 0u) << "at " << at << " s";
    }
    EXPECT_EQ(c.sweep(31s), 2u) << "kept by the answers to its PINGs";
}

// Nor another response's HEADERS: they need no window, and a peer that grants none shows nothing by taking them.
TEST(HTTP2ServerProtocol, AnotherResponsesHeadersAreNotTheConnectionsData) {
    Connection c(8 * 1024 * 1024);
    c.get(1, "/download");
    ASSERT_TRUE(c.respond(1, 1024 * 1024)); // takes the connection's window, and waits for more
    socket_takes_everything(c.io);
    ASSERT_EQ(c.sweep(0s), 0u);
    uint32_t id = 3;
    for (int at = 10; at <= 30; at += 10, id += 2) {
        c.get(id, "/small");
        ASSERT_TRUE(c.respond(id, 1024)); // its head leaves, and the socket takes it; its body waits as stream 1's does
        socket_takes_everything(c.io);
        EXPECT_EQ(c.sweep(std::chrono::seconds(at)), 0u) << "at " << at << " s";
    }
    EXPECT_EQ(c.sweep(31s), 1u) << "kept by the heads of its neighbours' responses";
    EXPECT_TRUE(c.protocol.is_stream_closed(1));
}

// A streamed response's end needs no window: the END_STREAM that waits for the socket's room waits on the connection,
// whatever its own window -- spent to the octet, here, by its last piece.
TEST(HTTP2ServerProtocol, AStreamedEndThatWaitsForTheSocketsRoomProgressesWithTheConnectionWhateverItsWindow) {
    Connection c(1000);
    c.window_update(0, 8 * 1024 * 1024); // the connection's window holds nothing back
    qb::http::Response head;
    head.status() = qb::http::status::OK;
    c.get(1, "/events");
    ASSERT_TRUE(c.protocol.begin_streamed_response(1, head, false));
    ASSERT_TRUE(c.protocol.write_streamed_body(1, std::string(1000, 'e'))); // its window, to the octet
    ASSERT_EQ(sum_data_bytes(c.io.output, 1), 1000u);
    socket_takes_everything(c.io);
    c.io.write_cap = 100000;
    c.get(3, "/neighbour");
    ASSERT_TRUE(c.protocol.begin_streamed_response(3, head, false));
    c.window_update(3, 8 * 1024 * 1024);
    ASSERT_TRUE(c.protocol.write_streamed_body(3, std::string(200 * 1024, 'n'))); // fills the socket's room
    ASSERT_TRUE(c.protocol.streams_wait_for_socket());
    const auto before = c.io.output.size();
    ASSERT_TRUE(c.protocol.end_streamed_response(1, nullptr)); // its END_STREAM finds no room
    ASSERT_EQ(c.io.output.size(), before) << "the END_STREAM left: the case proves nothing";
    ASSERT_EQ(c.sweep(0s), 0u);
    for (int at = 20; at <= 60; at += 20) {
        socket_takes(c.io, 1000); // the neighbour's DATA leaves, slowly; the end's turn has not come
        EXPECT_EQ(c.sweep(std::chrono::seconds(at)), 0u) << "at " << at << " s";
    }
    EXPECT_FALSE(c.protocol.is_stream_closed(1)) << "an end that needs no window, judged as DATA its own window held";
    EXPECT_EQ(c.sweep(89s), 0u);
    EXPECT_EQ(c.sweep(91s), 2u); // nothing left the socket for 31 s: both
}

// A protocol reset forgets the header block it was discarding: the sweep's reset left one to be read and dropped, and
// the first block of the connection that followed the reset was dropped as the rest of it -- its request never routed.
TEST(HTTP2ServerProtocol, AProtocolResetForgetsTheHeaderBlockItWasDiscarding) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    {
        SharedClientEncoder client;
        const auto          block = client.block(request_with("POST", "/slow", {{"x-kept", "k1"}}));
        ASSERT_GT(block.size(), 8u);
        push_frame(io, FrameType::HEADERS, 0, 1, std::vector<uint8_t>(block.begin(), block.begin() + 3));
        drive(protocol, io);
        ASSERT_EQ(protocol.cleanup_idle_streams(/*max_idle=*/1h, /*max_incomplete=*/-1h), 1u); // the rest of its block: to be dropped
    }
    protocol.reset();
    io.input.reset();
    io.output.reset();
    do_handshake(protocol, io);
    SharedClientEncoder client; // a new connection: a new compression context
    const auto          block = client.block(request_with("GET", "/ok", {{"x-kept", "k2"}}));
    ASSERT_GT(block.size(), 8u);
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_STREAM, 1, std::vector<uint8_t>(block.begin(), block.begin() + 3));
    push_frame(io, FrameType::CONTINUATION, qb::protocol::http2::FLAG_END_HEADERS, 1, std::vector<uint8_t>(block.begin() + 3, block.end()));
    drive(protocol, io);
    ASSERT_TRUE(protocol.ok());
    EXPECT_EQ(io.request_count, 1) << "the new connection's first block was dropped as the rest of the old one";
}

// A protocol reset returns what the sweep and the turns keep to its initial conditions, one value. Kept, the last
// connection's DATA -- where its last frame ended in an output that counted further than the new one has -- read as
// DATA the socket was still taking, for as long as the new connection wrote none: a pushed response that waits for the
// client's room, which progresses with the connection's DATA, was kept by the answers to its peer's PINGs.
TEST(HTTP2ServerProtocol, AProtocolResetForgetsTheLastConnectionsData) {
    Connection c(8 * 1024 * 1024);
    c.window_update(0, 8 * 1024 * 1024);
    c.get(1, "/download");
    ASSERT_TRUE(c.respond(1, 1024 * 1024)); // a megabyte of DATA, which the socket takes: the first connection's
    socket_takes_everything(c.io);

    c.protocol.reset();
    c.io.input.reset();
    c.io.output.reset();
    c.io.appended = 0; // a new connection's io counts from nothing
    push_preface(c.io);
    push_frame(c.io, FrameType::SETTINGS, 0, 0,
               encode_settings_payload(
                   {{Http2SettingIdentifier::SETTINGS_INITIAL_WINDOW_SIZE, 0u},
                    {Http2SettingIdentifier::SETTINGS_ENABLE_PUSH, 1u},
                    {Http2SettingIdentifier::SETTINGS_MAX_CONCURRENT_STREAMS, 1u}}));
    drive(c.protocol, c.io);
    c.get(1, "/parent");
    for (const uint32_t id : {2u, 4u}) {
        ASSERT_FALSE(c.protocol.send_push_promise(1, id, make_promised_request("https://example.test/" + std::to_string(id))).has_value());
    }
    ASSERT_TRUE(c.respond(1, 0));                                     // the parent is answered: its stream ends
    ASSERT_TRUE(c.protocol.send_response(4, pushed_response("abc"))); // opens: its body waits for a window, no DATA is written
    ASSERT_TRUE(c.protocol.send_response(2, pushed_response("def"))); // waits for the client's room
    ASSERT_EQ(sum_data_bytes(c.io.output, 4), 0u) << "the new connection wrote DATA: the case proves nothing";
    socket_takes_everything(c.io);
    ASSERT_EQ(c.sweep(100s), 0u);
    for (int at = 110; at <= 130; at += 10) {
        push_frame(c.io, FrameType::PING, 0, 0, std::vector<uint8_t>(8, 0x5a));
        drive(c.protocol, c.io);
        ASSERT_GT(c.io.output.size(), 0u) << "no PING ACK: the case proves nothing";
        socket_takes_everything(c.io); // the answer to the PING: octets of no response
        EXPECT_EQ(c.sweep(std::chrono::seconds(at)), 0u) << "at " << at << " s";
    }
    EXPECT_EQ(c.sweep(131s), 2u) << "kept by DATA the last connection sent";
    EXPECT_TRUE(c.protocol.is_stream_closed(2));
}

/// The frames written after the RST_STREAM of @p id in @p output, as "type(stream) "; a marker when there is none.
inline std::string
frames_after_reset_of(const qb::allocator::pipe<char> &output, uint32_t id) {
    std::string after;
    bool        seen = false;
    for (const auto &frame : parse_emitted_frames(output)) {
        if (!seen) {
            seen = frame.type == FrameType::RST_STREAM && frame.stream_id == id;
            continue;
        }
        after += std::to_string(static_cast<int>(frame.type)) + "(" + std::to_string(frame.stream_id) + ") ";
    }
    return seen ? after : std::string("NO RESET OF ") + std::to_string(id);
}

// A protocol seen retired is neither active nor ok any more: whatever the caller of its reset does next is refused
// (its witnesses). send_rst_stream() returned at once, and its callers wrote on -- here a
// reset the CLIENT provokes past the Rapid Reset ceiling: GOAWAY(ENHANCE_YOUR_CALM) through the retired protocol, told
// to the io, which the session answers by ending a connection that is no longer this protocol's.
TEST(HTTP2ServerProtocol, AProvokedResetPastTheCeilingSendsNoGoawayThroughTheProtocolItsObserverRetired) {
    Connection c;
    uint32_t   id = 1;
    for (int i = 0; i < 100; ++i, id += 2) {
        c.get(id, "/r"); // dispatched: its handler's work, unanswered
        c.data(id, "x"); // DATA after END_STREAM: a reset the client provokes
        ASSERT_TRUE(c.protocol.is_stream_closed(id)) << "not reset at " << i;
        ASSERT_TRUE(c.protocol.ok()) << "ended before the ceiling at " << i;
    }
    socket_takes_everything(c.io);
    const int goaways = c.io.goaway_count;
    c.get(id, "/r");
    c.io.observer_clears = true;
    c.data(id, "x"); // the 101st: past the ceiling
    ASSERT_EQ(c.io.running, nullptr) << "the observer did not retire the protocol: the case proves nothing";
    EXPECT_EQ(frames_after_reset_of(c.io.output, id), "") << "written through the protocol its reset's observer retired";
    EXPECT_EQ(c.io.goaway_count, goaways) << "the retired protocol told the io it ended the connection";
}

// Below the ceiling, the DATA handler went on after its provoked reset: the connection's receive window, which the
// DATA consumed, falls under half, and a connection WINDOW_UPDATE was written through the retired protocol.
TEST(HTTP2ServerProtocol, AProvokedResetsFrameHandlerSendsNoWindowUpdateThroughTheProtocolItsObserverRetired) {
    Connection c;
    c.post(1, "/upload");
    c.data(1, std::string(16384, 'u'));
    c.data(1, std::string(1, 'u')); // 16385 octets of the connection's receive window: 49150 left
    c.get(3, "/r");
    socket_takes_everything(c.io);
    c.io.observer_clears = true;
    c.data(3, std::string(16384, 'x')); // after END_STREAM: provoked; the window falls to 32766, under half
    ASSERT_EQ(c.io.running, nullptr) << "the observer did not retire the protocol: the case proves nothing";
    EXPECT_EQ(frames_after_reset_of(c.io.output, 3), "") << "written through the protocol its reset's observer retired";
}

// And in the SETTINGS handler: a SETTINGS_INITIAL_WINDOW_SIZE that overflows a stream's window resets it
// (FLOW_CONTROL_ERROR), whose observer retires the protocol, then GOAWAY(FLOW_CONTROL_ERROR) was sent through it.
TEST(HTTP2ServerProtocol, AWindowOverflowSendsNoGoawayThroughTheProtocolItsObserverRetired) {
    Connection c; // stream windows 65535
    c.get(1, "/r");
    c.window_update(1, 0x7FFFFFFFu - 65535u); // the stream's window at 2^31-1
    ASSERT_FALSE(c.protocol.is_stream_closed(1));
    socket_takes_everything(c.io);
    const int goaways    = c.io.goaway_count;
    c.io.observer_clears = true;
    push_frame(c.io, FrameType::SETTINGS, 0, 0, encode_settings_payload({{Http2SettingIdentifier::SETTINGS_INITIAL_WINDOW_SIZE, 65536u}}));
    drive(c.protocol, c.io);
    ASSERT_EQ(c.io.running, nullptr) << "the observer did not retire the protocol: the case proves nothing";
    EXPECT_EQ(frames_after_reset_of(c.io.output, 1), "") << "written through the protocol its reset's observer retired";
    EXPECT_EQ(c.io.goaway_count, goaways) << "the retired protocol told the io it ended the connection";
}

// A response sent while the waiting streams take their turns takes its own:
// a pushed response that waited for the client's room is let out in another stream's turn -- the pushed stream that
// held the room sent its last DATA frame --, and send_response() sent it as far as the windows went: three frames in
// a row, the round's credit taken inside a turn that was not its own. It takes its place where it begins to wait --
// in stream 2's turn, before stream 3 is served --, so stream 3's next turn comes after its first: placed when the
// next round found it, it went behind a stream served after it had begun to wait, "2 3 3 4 3 4".
//
TEST(HTTP2ServerProtocol, APushedResponseATurnLetsOutTakesItsTurn) {
    Connection c; // stream windows 65535; the connection's send window is 65535
    push_frame(c.io, FrameType::SETTINGS, 0, 0,
               encode_settings_payload(
                   {{Http2SettingIdentifier::SETTINGS_ENABLE_PUSH, 1u}, {Http2SettingIdentifier::SETTINGS_MAX_CONCURRENT_STREAMS, 1u}}));
    drive(c.protocol, c.io);
    c.get(1, "/parent");
    c.get(3, "/other");
    for (const uint32_t id : {2u, 4u}) {
        ASSERT_FALSE(c.protocol.send_push_promise(1, id, make_promised_request("https://example.test/" + std::to_string(id))).has_value());
    }
    ASSERT_TRUE(c.respond(1, 65535));                                                       // takes the connection's whole send window
    ASSERT_TRUE(c.protocol.send_response(2, pushed_response(std::string(16384, 'p'))));     // opens; its one frame waits
    ASSERT_TRUE(c.protocol.send_response(4, pushed_response(std::string(3 * 16384, 'q')))); // waits for the client's room
    ASSERT_TRUE(c.respond(3, 3 * 16384));                                                   // waits for the connection's window
    socket_takes_everything(c.io);
    c.window_update(0, 6 * 16384); // credit for six frames
    std::string order;
    for (const auto &frame : parse_emitted_frames(c.io.output)) {
        if (frame.type == FrameType::DATA) {
            order += std::to_string(frame.stream_id) + " ";
        }
    }
    EXPECT_EQ(order, "2 3 4 3 4 3 ") << "one DATA frame a turn, the response let out served before the stream served after it began to wait";
}

// Pushed responses the client's limit releases together share the connection's window in turns, as every stream that
// waits does: sent one after the other as far as the windows went, the first
// took the whole of the connection's window and the others none.
TEST(HTTP2ServerProtocol, PushedResponsesTheClientsLimitReleasesTogetherTakeTurns) {
    Connection c(8 * 1024 * 1024); // the streams' own windows are not what holds them; the connection's is 65535
    push_frame(c.io, FrameType::SETTINGS, 0, 0,
               encode_settings_payload(
                   {{Http2SettingIdentifier::SETTINGS_ENABLE_PUSH, 1u}, {Http2SettingIdentifier::SETTINGS_MAX_CONCURRENT_STREAMS, 1u}}));
    drive(c.protocol, c.io);
    c.get(1, "/page");
    for (const uint32_t id : {2u, 4u, 6u}) {
        ASSERT_FALSE(c.protocol.send_push_promise(1, id, make_promised_request("https://example.test/" + std::to_string(id))).has_value());
    }
    push_frame(c.io, FrameType::SETTINGS, 0, 0, encode_settings_payload({{Http2SettingIdentifier::SETTINGS_MAX_CONCURRENT_STREAMS, 0u}}));
    drive(c.protocol, c.io);
    for (const uint32_t id : {2u, 4u, 6u}) {
        ASSERT_TRUE(c.protocol.send_response(id, pushed_response(std::string(1024 * 1024, 'p')))); // each waits for room
    }
    socket_takes_everything(c.io);
    push_frame(c.io, FrameType::SETTINGS, 0, 0, encode_settings_payload({{Http2SettingIdentifier::SETTINGS_MAX_CONCURRENT_STREAMS, 3u}}));
    drive(c.protocol, c.io);
    std::string order;
    for (const auto &frame : parse_emitted_frames(c.io.output)) {
        if (frame.type == FrameType::DATA) {
            order += std::to_string(frame.stream_id) + " ";
        }
    }
    EXPECT_EQ(order, "2 4 6 2 ") << "in the order they were answered, one DATA frame a turn";
    EXPECT_EQ(sum_data_bytes(c.io.output, 2), 16384u + 16383u); // what the fourth frame found of the 65535
    EXPECT_EQ(sum_data_bytes(c.io.output, 4), 16384u);
    EXPECT_EQ(sum_data_bytes(c.io.output, 6), 16384u);
}

// The same for the pushed responses one sweep lets out: two pushed streams
// their peer takes nothing of are reset by the same sweep, each reset frees a place, and the two responses that waited
// for one leave during the walk. Sent there as far as the windows went, the first took what the connection's window
// held -- two frames -- and the second none.
TEST(HTTP2ServerProtocol, PushedResponsesOneSweepLetsOutTakeTurns) {
    Connection c; // the streams' own windows: 65535
    push_frame(c.io, FrameType::SETTINGS, 0, 0,
               encode_settings_payload(
                   {{Http2SettingIdentifier::SETTINGS_ENABLE_PUSH, 1u}, {Http2SettingIdentifier::SETTINGS_MAX_CONCURRENT_STREAMS, 2u}}));
    drive(c.protocol, c.io);
    c.window_update(0, 65535 + 32768); // the connection's window: pushes 2 and 4 take 65535 each, 32768 stay
    c.get(1, "/page");
    for (const uint32_t id : {2u, 4u, 6u, 8u}) {
        ASSERT_FALSE(c.protocol.send_push_promise(1, id, make_promised_request("https://example.test/" + std::to_string(id))).has_value());
    }
    for (const uint32_t id : {2u, 4u}) {
        ASSERT_TRUE(c.protocol.send_response(id, pushed_response(std::string(1024 * 1024, 'p')))); // open; their own windows hold them
        ASSERT_EQ(sum_data_bytes(c.io.output, id), 65535u);
    }
    socket_takes_everything(c.io);
    ASSERT_EQ(c.sweep(0s), 0u);
    for (const uint32_t id : {6u, 8u}) {
        ASSERT_TRUE(c.protocol.send_response(id, pushed_response(std::string(1024 * 1024, 'q')))); // wait for a place
        ASSERT_EQ(sum_data_bytes(c.io.output, id), 0u);
    }
    ASSERT_EQ(c.sweep(15s), 0u);
    ASSERT_EQ(c.sweep(31s), 2u) << "pushes 2 and 4 were not both reset: the case proves nothing";
    ASSERT_FALSE(c.protocol.is_stream_closed(6));
    ASSERT_FALSE(c.protocol.is_stream_closed(8));
    EXPECT_EQ(sum_data_bytes(c.io.output, 6), 16384u) << "a turn is one frame of 16 KiB";
    EXPECT_EQ(sum_data_bytes(c.io.output, 8), 16384u) << "the first let out took the connection's window";
}

/// Two responses that wait for the connection's window behind a streamed one whose trailer section the client's bound
/// refuses once its turn comes: stream 1 (ten octets and a trailer section), stream 3 (a streamed response, 200 KiB
/// held) and stream 5 (a buffered megabyte). Every stream's own window is closed until @p reopen arrives.
struct AResetInsideATurn {
    Connection c{0};

    AResetInsideATurn() {
        qb::http::Response head;
        head.status() = qb::http::status::OK;
        c.get(1, "/trailed");
        EXPECT_TRUE(c.protocol.begin_streamed_response(1, head, false));
        EXPECT_TRUE(c.protocol.write_streamed_body(1, "0123456789"));
        qb::http::Response last = head;
        last.trailers().set_header("x-sum", std::string(64, 's'));
        EXPECT_TRUE(c.protocol.end_streamed_response(1, &last)); // its piece and its trailer section wait for a window
        c.get(3, "/events");
        EXPECT_TRUE(c.protocol.begin_streamed_response(3, head, false));
        EXPECT_TRUE(c.protocol.write_streamed_body(3, std::string(200 * 1024, 'e')));
        c.get(5, "/download");
        EXPECT_TRUE(c.respond(5, 1024 * 1024));
        socket_takes_everything(c.io);
    }
    /// One SETTINGS: a header list bound stream 1's trailer section no longer fits, then the windows that let the
    /// streams send -- the turns, in which stream 1 is reset.
    void
    reopen() {
        push_frame(c.io, FrameType::SETTINGS, 0, 0,
                   encode_settings_payload(
                       {{Http2SettingIdentifier::SETTINGS_MAX_HEADER_LIST_SIZE, 16u},
                        {Http2SettingIdentifier::SETTINGS_INITIAL_WINDOW_SIZE, 8u * 1024 * 1024}}));
        drive(c.protocol, c.io);
    }
};

// A streamed piece written while the waiting streams take their turns waits for its own, as a buffered response's
// DATA does: an observer of the reset inside stream 1's turn writes a piece to stream 3, and the flush that followed
// the piece sent what stream 3 held as far as the windows went -- the whole of the round's credit, inside a turn that
// was not its own, and stream 5 none.
TEST(HTTP2ServerProtocol, AStreamedPieceWrittenFromInsideATurnWaitsForItsOwn) {
    AResetInsideATurn  w;
    qb::http::Response head;
    head.status() = qb::http::status::OK;
    w.c.get(7, "/quiet");
    ASSERT_TRUE(w.c.protocol.begin_streamed_response(7, head, false)); // a streamed response that holds nothing
    socket_takes_everything(w.c.io);
    int resets      = 0;
    w.c.io.observer = [&](const h2::Http2StreamErrorEvent &event) {
        if (event.stream_id == 1) {
            ++resets;
            EXPECT_TRUE(w.c.protocol.write_streamed_body(3, "one more piece"));
            EXPECT_TRUE(w.c.protocol.end_streamed_response(7, nullptr)); // an end that carries no DATA waits for nothing
        }
    };
    w.reopen();
    ASSERT_EQ(resets, 1) << "stream 1 was not reset inside its turn: the case proves nothing";
    std::string order;
    for (const auto &frame : parse_emitted_frames(w.c.io.output)) {
        if (frame.type == FrameType::DATA) {
            order += std::to_string(frame.stream_id) + " ";
        }
    }
    // The connection's 65535 octets: ten are stream 1's, the rest is shared a frame a turn -- 3, 5, 3, then what is
    // left. Stream 7's empty END_STREAM leaves where it was written, inside stream 1's turn.
    EXPECT_EQ(order, "1 7 3 5 3 5 ");
    EXPECT_EQ(sum_data_bytes(w.c.io.output, 1), 10u);
    EXPECT_EQ(sum_data_bytes(w.c.io.output, 3), 2u * 16384u);
    EXPECT_EQ(sum_data_bytes(w.c.io.output, 5), 16384u + 16373u);
    EXPECT_EQ(sum_data_bytes(w.c.io.output, 7), 0u);
    EXPECT_TRUE(w.c.protocol.is_stream_closed(7));
}

// And the round that held such a piece is followed by another, whatever its turns sent: here the turn that reset its
// stream wrote no frame of a response -- its trailer section alone waited, for the socket's room --, the other stream
// of the round is held by its own window, and the piece the observer wrote is for a stream that waited for nothing.
// Left for a later credit, it waited for a connection window that was open.
TEST(HTTP2ServerProtocol, DataHandedInDuringARoundThatSentNothingIsServedByTheNext) {
    Connection         c(0); // every stream's own window is closed
    qb::http::Response head;
    head.status() = qb::http::status::OK;
    for (const uint32_t id : {1u, 3u}) {
        c.get(id, "/events");
        ASSERT_TRUE(c.protocol.begin_streamed_response(id, head, false));
    }
    c.get(5, "/download");
    ASSERT_TRUE(c.respond(5, 100)); // held by its own window: it waits, and can send nothing
    c.window_update(3, 1000);       // stream 3 may send, and has nothing to
    socket_takes_everything(c.io);
    c.io.write_cap          = 8; // no room for a trailer section
    qb::http::Response last = head;
    last.trailers().set_header("x-sum", std::string(64, 's'));
    ASSERT_TRUE(c.protocol.end_streamed_response(1, &last));
    ASSERT_TRUE(c.protocol.streams_wait_for_socket()) << "stream 1's trailer section left: the case proves nothing";
    c.io.write_cap = static_cast<std::size_t>(-1);
    push_frame(c.io, FrameType::SETTINGS, 0, 0, encode_settings_payload({{Http2SettingIdentifier::SETTINGS_MAX_HEADER_LIST_SIZE, 16u}}));
    drive(c.protocol, c.io);
    ASSERT_FALSE(c.protocol.is_stream_closed(1));
    socket_takes_everything(c.io);
    int resets    = 0;
    c.io.observer = [&](const h2::Http2StreamErrorEvent &event) {
        if (event.stream_id == 1) {
            ++resets;
            EXPECT_TRUE(c.protocol.write_streamed_body(3, "hello"));
        }
    };
    c.protocol.resume_streamed_responses(); // the socket made room: stream 1's turn, in which its trailer section is refused
    ASSERT_EQ(resets, 1) << "stream 1 was not reset inside its turn: the case proves nothing";
    std::size_t data_frames = 0;
    for (const auto &frame : parse_emitted_frames(c.io.output)) {
        data_frames += frame.type == FrameType::DATA ? 1u : 0u;
    }
    EXPECT_EQ(data_frames, 1u) << "the round sent a DATA frame of its own: the case proves nothing of the round that follows";
    EXPECT_EQ(sum_data_bytes(c.io.output, 3), 5u) << "the piece waits for a credit the connection already has";
}

// A stream that has a place keeps it when DATA is handed to it during a round:
// served in this round, then handed a piece later in it by an observer, it is the least recently served of
// the streams that wait and goes first in the next -- given a new place at the hand-in, it went behind the streams
// served in between. Streams 1 (streamed, 200 KiB), 3 and 7 (a buffered megabyte each) and 5 (ten octets and a trailer
// section the client's bound refuses in its turn); the observer of stream 5's reset writes a piece to stream 1.
TEST(HTTP2ServerProtocol, AStreamThatHasAPlaceKeepsItWhenHandedDataDuringARound) {
    Connection         c(0); // every stream's own window is closed until the SETTINGS below
    qb::http::Response head;
    head.status() = qb::http::status::OK;
    c.get(1, "/events");
    ASSERT_TRUE(c.protocol.begin_streamed_response(1, head, false));
    ASSERT_TRUE(c.protocol.write_streamed_body(1, std::string(200 * 1024, 'e')));
    c.get(3, "/download");
    ASSERT_TRUE(c.respond(3, 1024 * 1024));
    c.get(5, "/trailed");
    ASSERT_TRUE(c.protocol.begin_streamed_response(5, head, false));
    ASSERT_TRUE(c.protocol.write_streamed_body(5, "0123456789"));
    qb::http::Response last = head;
    last.trailers().set_header("x-sum", std::string(64, 's'));
    ASSERT_TRUE(c.protocol.end_streamed_response(5, &last));
    c.get(7, "/download");
    ASSERT_TRUE(c.respond(7, 1024 * 1024));
    socket_takes_everything(c.io);
    int resets    = 0;
    c.io.observer = [&](const h2::Http2StreamErrorEvent &event) {
        if (event.stream_id == 5) {
            ++resets;
            EXPECT_TRUE(c.protocol.write_streamed_body(1, "x"));
        }
    };
    push_frame(c.io, FrameType::SETTINGS, 0, 0,
               encode_settings_payload(
                   {{Http2SettingIdentifier::SETTINGS_MAX_HEADER_LIST_SIZE, 16u},
                    {Http2SettingIdentifier::SETTINGS_INITIAL_WINDOW_SIZE, 8u * 1024 * 1024}}));
    drive(c.protocol, c.io);
    ASSERT_EQ(resets, 1) << "stream 5 was not reset inside its turn: the case proves nothing";
    std::string order;
    for (const auto &frame : parse_emitted_frames(c.io.output)) {
        if (frame.type == FrameType::DATA) {
            order += std::to_string(frame.stream_id) + " ";
        }
    }
    EXPECT_EQ(order, "1 3 5 7 1 ") << "one round, then what the connection's window has left: for the least recently served";
}

// The connection's DATA taken whole, then followed by more before the sweep, is the connection's flow (no
// case held this part of the rule before). Between two sweeps a credit lets a DATA frame
// out and the socket takes it; a second credit lets another out, which the socket has not taken by the sweep.
TEST(HTTP2ServerProtocol, DataTakenWholeThenFollowedByMoreBeforeTheSweepIsTheConnectionsFlow) {
    Connection c(8 * 1024 * 1024);
    for (const uint32_t id : {1u, 3u, 5u, 7u, 9u}) {
        c.get(id, "/download");
        ASSERT_TRUE(c.respond(id, 1024 * 1024));
    }
    socket_takes_everything(c.io);
    ASSERT_EQ(c.sweep(0s), 0u);
    for (int at = 20; at <= 200; at += 20) {
        c.window_update(0, 16384);
        socket_takes_everything(c.io); // the first frame is taken whole
        c.window_update(0, 16384);     // the second waits in the output at the sweep
        ASSERT_EQ(c.sweep(std::chrono::seconds(at)), 0u) << "at " << at << " s";
        socket_takes_everything(c.io);
    }
}

// A turn is 16 KiB of DATA at most, whatever frame size the peer allows: with
// frames of 1 MiB allowed, the first turn took the whole of an increment three streams waited for.
TEST(HTTP2ServerProtocol, ATurnIsSixteenKibibytesWhateverFrameSizeThePeerAllows) {
    Connection c(8 * 1024 * 1024);
    push_frame(c.io, FrameType::SETTINGS, 0, 0, encode_settings_payload({{Http2SettingIdentifier::SETTINGS_MAX_FRAME_SIZE, 1u << 20}}));
    drive(c.protocol, c.io);
    for (const uint32_t id : {1u, 3u, 5u}) {
        c.get(id, "/download");
        ASSERT_TRUE(c.respond(id, 1024 * 1024));
    }
    socket_takes_everything(c.io);
    c.window_update(0, 3 * 16384);
    for (const uint32_t id : {1u, 3u, 5u}) {
        EXPECT_EQ(sum_data_bytes(c.io.output, id), 16384u) << "stream " << id;
    }
}

// The same for streamed responses, whose turn is sized where their pieces are framed.
TEST(HTTP2ServerProtocol, AStreamedTurnIsSixteenKibibytesWhateverFrameSizeThePeerAllows) {
    Connection c(8 * 1024 * 1024);
    push_frame(c.io, FrameType::SETTINGS, 0, 0, encode_settings_payload({{Http2SettingIdentifier::SETTINGS_MAX_FRAME_SIZE, 1u << 20}}));
    drive(c.protocol, c.io);
    qb::http::Response head;
    head.status() = qb::http::status::OK;
    c.get(1, "/download");
    ASSERT_TRUE(c.respond(1, 65535)); // takes the connection's window
    for (const uint32_t id : {3u, 5u}) {
        c.get(id, "/events");
        ASSERT_TRUE(c.protocol.begin_streamed_response(id, head, false));
        ASSERT_TRUE(c.protocol.write_streamed_body(id, std::string(200 * 1024, 's'))); // waits for the connection's window
    }
    socket_takes_everything(c.io);
    c.window_update(0, 2 * 16384);
    for (const uint32_t id : {3u, 5u}) {
        EXPECT_EQ(sum_data_bytes(c.io.output, id), 16384u) << "stream " << id;
    }
}

// A download is not passed over by the streams that come after it: a stream
// the turns find waiting for the first time takes its place behind those already waiting. Served "from the one after
// the last served" by id, the download got nothing for as long as a newer stream was pending at each credit -- and
// the connection's DATA, its neighbours', kept it from the sweep.
TEST(HTTP2ServerProtocol, ADownloadIsNotPassedOverByTheStreamsThatComeAfterIt) {
    Connection c(8 * 1024 * 1024);
    c.get(1, "/download");
    ASSERT_TRUE(c.respond(1, 1024 * 1024)); // takes the connection's window
    socket_takes_everything(c.io);
    c.window_update(0, 16384); // alone, it is served
    socket_takes_everything(c.io);
    std::size_t own = 0, first_request = 0;
    uint32_t    id = 3;
    for (int credit = 0; credit < 24; ++credit, id += 2) {
        c.get(id, "/small");
        ASSERT_TRUE(c.respond(id, 16384)); // its head leaves; its body waits for the connection's window, as the download's does
        c.window_update(0, 16384);         // a frame's credit
        own += sum_data_bytes(c.io.output, 1);
        first_request += sum_data_bytes(c.io.output, 3);
        socket_takes_everything(c.io);
    }
    EXPECT_GE(own, 5u * 16384) << "the download was passed over by the streams that came after it";
    // Nor is a stream that comes after it passed over by the download: it takes its place behind those that wait, and
    // is served when they have been.
    EXPECT_EQ(first_request, 16384u) << "the first request that came after the download never got its turn";
}

// An empty piece hands its peer nothing: it starts no clock.
TEST(HTTP2ServerProtocol, AnEmptyPieceHandsNothingOver) {
    Connection c;
    c.get(1, "/events");
    qb::http::Response head;
    head.status() = qb::http::status::OK;
    ASSERT_TRUE(c.protocol.begin_streamed_response(1, head, false));
    socket_takes_everything(c.io);
    ASSERT_EQ(c.sweep(0s), 0u);
    ASSERT_TRUE(c.protocol.write_streamed_body(1, ""));
    ASSERT_EQ(c.sweep(50s), 0u);
    ASSERT_TRUE(c.protocol.write_streamed_body(1, ""));
    ASSERT_EQ(c.io.output.size(), 0u) << "an empty piece wrote something";
    EXPECT_EQ(c.sweep(100s), 1u) << "nothing was handed to its peer for 100 s, past its handler's 60 s";
}

// A stream WINDOW_UPDATE is no progress of its own: it lets no octet out of a stream that has none waiting, and a
// peer does not keep a request its handler has not answered by acknowledging the server's window.
TEST(HTTP2ServerProtocol, AStreamWindowUpdateIsNoProgressOfItsOwn) {
    Connection c;
    c.get(1, "/unanswered");
    ASSERT_EQ(c.sweep(0s), 0u);
    for (int at = 10; at <= 50; at += 10) {
        c.window_update(1, 100);
        ASSERT_TRUE(c.protocol.ok());
        EXPECT_EQ(c.sweep(std::chrono::seconds(at)), 0u);
    }
    c.window_update(1, 100);
    EXPECT_EQ(c.sweep(61s), 1u);
    EXPECT_TRUE(c.protocol.is_stream_closed(1));
}

// A dispatch starts its handler's clock: an upload whose last DATA with octets is old when its END_STREAM arrives
// leaves its handler the whole bound, counted from the sweep that sees the dispatch.
TEST(HTTP2ServerProtocol, ADispatchStartsItsHandlersClock) {
    Connection c;
    c.post(1, "/upload");
    ASSERT_EQ(c.sweep(0s), 0u);
    c.data(1, "x");
    ASSERT_EQ(c.sweep(5s), 0u); // the upload's last progress
    c.data(1, "", /*end_stream=*/true);
    ASSERT_EQ(c.io.request_count, 1);
    ASSERT_EQ(c.sweep(14s), 0u); // the sweep that sees the dispatch
    EXPECT_EQ(c.sweep(70s), 0u) << "65 s after the upload's last DATA, 56 s after the dispatch";
    EXPECT_EQ(c.sweep(75s), 1u);
}

// The reset's observer cancels a context, and a hook of it may clear the io's protocols: the sweep stops there. It
// went on resetting the other streams through a protocol the io no longer ran.
TEST(HTTP2ServerProtocol, TheIdleSweepStopsOnceItsResetsObserverRetiredTheProtocol) {
    Connection c;
    c.post(1, "/a");
    c.post(3, "/b");
    c.post(5, "/c");
    const auto before    = c.io.output.size();
    c.io.observer_clears = true;
    EXPECT_EQ(c.sweep(11min), 1u);
    EXPECT_EQ(c.io.stream_error_count, 1);
    std::size_t resets = 0;
    for (const auto &frame : parse_emitted_frames(c.io.output)) {
        resets += frame.type == FrameType::RST_STREAM ? 1u : 0u;
    }
    EXPECT_EQ(resets, 1u) << "a frame written after the protocol was retired";
    EXPECT_GT(c.io.output.size(), before);
}

// On an io with no `protocol()` the sweep has nothing to ask: every stream past its bound is reset, as before.
TEST(HTTP2ServerProtocol, TheIdleSweepResetsEveryStreamPastItsBoundOnAnIoThatNamesNoProtocol) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    do_handshake(protocol, io);
    open_post_stream_open(protocol, io, 1, "/a");
    open_post_stream_open(protocol, io, 3, "/b");
    EXPECT_EQ(protocol.cleanup_idle_streams(std::chrono::steady_clock::now() + 11s, kIdle, kIncomplete, kUnanswered), 2u);
    EXPECT_EQ(io.stream_error_count, 2);
}

// A stream the sweep resets while its header block is still arriving: the block's CONTINUATION frames are read for
// the HPACK table and dropped, and the connection serves on. They met an unknown stream -- a connection error,
// PROTOCOL_ERROR, of the server's own making. Only the older sweep is used: red on the code as it was.
TEST(HTTP2ServerProtocol, AStreamResetInTheMiddleOfItsHeaderBlockLeavesTheBlockToBeReadAndDropped) {
    for (const int continuations : {1, 2}) {
        SCOPED_TRACE(continuations);
        Http2FakeIO         io;
        ServerProtocol      protocol(io);
        SharedClientEncoder client;
        do_handshake(protocol, io);

        const auto block = client.block(request_with("POST", "/slow", {{"x-kept", "k1"}}));
        ASSERT_GT(block.size(), 8u);
        const std::vector<uint8_t> head(block.begin(), block.begin() + 3);
        push_frame(io, FrameType::HEADERS, 0, 1, head);
        drive(protocol, io);
        ASSERT_TRUE(protocol.ok());

        ASSERT_EQ(protocol.cleanup_idle_streams(/*max_idle=*/1h, /*max_incomplete=*/-1h), 1u); // its request is not complete
        EXPECT_EQ(last_rst_stream_error(io.output, 1), ErrorCode::CANCEL);

        if (continuations == 2) {
            push_frame(io, FrameType::CONTINUATION, 0, 1, std::vector<uint8_t>(block.begin() + 3, block.begin() + 6));
            push_frame(io, FrameType::CONTINUATION, qb::protocol::http2::FLAG_END_HEADERS, 1,
                       std::vector<uint8_t>(block.begin() + 6, block.end()));
        } else {
            push_frame(io, FrameType::CONTINUATION, qb::protocol::http2::FLAG_END_HEADERS, 1,
                       std::vector<uint8_t>(block.begin() + 3, block.end()));
        }
        drive(protocol, io);
        ASSERT_TRUE(protocol.ok()) << "the rest of the block ended the connection";
        EXPECT_EQ(io.goaway_count, 0);
        EXPECT_EQ(io.request_count, 0) << "a reset stream's request was routed";

        // The table kept the dropped block's entry: the next request names it by its index.
        push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 3,
                   client.block(request_with("GET", "/ok", {{"x-kept", "k1"}})));
        drive(protocol, io);
        ASSERT_TRUE(protocol.ok());
        ASSERT_EQ(io.request_count, 1);
        EXPECT_EQ(std::string(io.last_request->uri().path()), "/ok");
        EXPECT_EQ(io.last_request->header("x-kept"), "k1");
    }
}

// The same in the middle of a TRAILER block.
TEST(HTTP2ServerProtocol, AStreamResetInTheMiddleOfItsTrailerBlockLeavesTheBlockToBeReadAndDropped) {
    Http2FakeIO         io;
    ServerProtocol      protocol(io);
    SharedClientEncoder client;
    do_handshake(protocol, io);
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS, 1, client.block(request_with("POST", "/up")));
    push_frame(io, FrameType::DATA, 0, 1, std::vector<uint8_t>{'x'});
    drive(protocol, io);
    ASSERT_TRUE(protocol.ok());
    const auto trailers = client.block({{"x-trail", "t1"}, {"x-sum", "abc"}});
    ASSERT_GT(trailers.size(), 6u);
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_STREAM, 1, std::vector<uint8_t>(trailers.begin(), trailers.begin() + 3));
    drive(protocol, io);
    ASSERT_TRUE(protocol.ok());
    ASSERT_EQ(protocol.cleanup_idle_streams(/*max_idle=*/1h, /*max_incomplete=*/-1h), 1u);
    push_frame(io, FrameType::CONTINUATION, qb::protocol::http2::FLAG_END_HEADERS, 1,
               std::vector<uint8_t>(trailers.begin() + 3, trailers.end()));
    drive(protocol, io);
    ASSERT_TRUE(protocol.ok()) << "the rest of the trailer block ended the connection";
    EXPECT_EQ(io.goaway_count, 0);
    EXPECT_EQ(io.request_count, 0);
    push_frame(io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 3,
               client.block(request_with("GET", "/ok", {{"x-trail", "t1"}, {"x-sum", "abc"}})));
    drive(protocol, io);
    ASSERT_TRUE(protocol.ok());
    ASSERT_EQ(io.request_count, 1);
    EXPECT_EQ(io.last_request->header("x-trail"), "t1");
    EXPECT_EQ(io.last_request->header("x-sum"), "abc");
}

// A refused header block left open is its client's to end, and has that client's bound from the sweep that first sees
// it: here the stream it arrived on was reset by the sweep, at its own bound, and the rest of the block is still
// awaited. No stream is left to bound it by, and the session's timeout bounded neither the block nor what it holds
// while the server's own writes -- an event stream the client had opened first -- kept restarting it. The block's
// CONTINUATION frames move nothing; at the bound the connection ends, GOAWAY(ENHANCE_YOUR_CALM).
TEST(HTTP2ServerProtocol, ARefusedHeaderBlockLeftOpenEndsTheConnectionAtItsBound) {
    Connection          c;
    SharedClientEncoder client;
    const auto          block = client.block(request_with("POST", "/slow", {{"x-kept", "k1"}}));
    ASSERT_GT(block.size(), 8u);
    push_frame(c.io, FrameType::HEADERS, 0, 1, std::vector<uint8_t>(block.begin(), block.begin() + 3)); // no END_HEADERS
    drive(c.protocol, c.io);
    ASSERT_EQ(c.sweep(0min), 0u);
    ASSERT_EQ(c.sweep(11min), 1u); // its request is not complete: the stream is reset, the rest of its block awaited
    ASSERT_TRUE(c.protocol.ok());
    EXPECT_TRUE(c.protocol.has_streams()) << "no stream is left and a refused block is open: the sweep goes on";
    push_frame(c.io, FrameType::CONTINUATION, 0, 1, std::vector<uint8_t>(block.begin() + 3, block.begin() + 4)); // an octet of it
    drive(c.protocol, c.io);
    EXPECT_EQ(c.sweep(21min), 0u); // 10 min after the sweep that first saw the block refused
    ASSERT_TRUE(c.protocol.ok()) << "ended before the block's bound";
    EXPECT_EQ(c.io.goaway_count, 0);
    EXPECT_EQ(c.sweep(22min), 0u);
    EXPECT_FALSE(c.protocol.ok()) << "a refused block left open for 11 min";
    EXPECT_EQ(c.io.goaway_count, 1);
    EXPECT_EQ(c.io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
}

// The same for a block refused at its HEADERS, which never had a stream. Each refused block has a clock of its own --
// one that ended in time leaves nothing of it to the next --, and its bound is an incomplete request's: the smaller of
// the two the sweep is handed.
TEST(HTTP2ServerProtocol, EachRefusedHeaderBlockHasItsOwnBound) {
    Connection          c;
    SharedClientEncoder client;
    push_frame(c.io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1,
               client.block(request_with("GET", "/first")));
    drive(c.protocol, c.io);
    ASSERT_TRUE(c.respond(1, 0)); // answered: its stream is closed, and a later HEADERS on it refused (STREAM_CLOSED)
    ASSERT_FALSE(c.protocol.has_streams());

    const auto late = client.block({{"x-late", "v"}});
    ASSERT_GT(late.size(), 2u);
    push_frame(c.io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_STREAM, 1, std::vector<uint8_t>(late.begin(), late.begin() + 1));
    drive(c.protocol, c.io);
    ASSERT_TRUE(c.protocol.ok());
    EXPECT_TRUE(c.protocol.has_streams()) << "a refused block is open: the sweep goes on";
    ASSERT_EQ(c.sweep(0s), 0u); // the block's clock starts
    push_frame(c.io, FrameType::CONTINUATION, qb::protocol::http2::FLAG_END_HEADERS, 1, std::vector<uint8_t>(late.begin() + 1, late.end()));
    drive(c.protocol, c.io); // 5 s: the block ends in time
    ASSERT_TRUE(c.protocol.ok());
    EXPECT_FALSE(c.protocol.has_streams());
    EXPECT_EQ(c.sweep(50s), 0u);
    ASSERT_TRUE(c.protocol.ok());

    const auto later = client.block({{"x-later", "w"}});
    ASSERT_GT(later.size(), 2u);
    push_frame(c.io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_STREAM, 1, std::vector<uint8_t>(later.begin(), later.begin() + 1));
    drive(c.protocol, c.io); // 100 s: another refused block, left open
    ASSERT_TRUE(c.protocol.ok());
    const auto sweep = [&c](std::chrono::seconds at) {
        return c.protocol.cleanup_idle_streams(c.t0 + at, 5s, kIncomplete, kUnanswered);
    };
    EXPECT_EQ(sweep(100s), 0u);
    ASSERT_TRUE(c.protocol.ok()) << "judged on the clock of the block that ended";
    EXPECT_EQ(sweep(105s), 0u);
    ASSERT_TRUE(c.protocol.ok()) << "ended before the smaller of its two bounds";
    EXPECT_EQ(sweep(106s), 0u);
    EXPECT_FALSE(c.protocol.ok()) << "a refused block left open past the smaller of its two bounds";
    EXPECT_EQ(c.io.last_goaway_error, ErrorCode::ENHANCE_YOUR_CALM);
}

// A connection that has ended is not swept: no frame leaves it, so a stream
// past its bound was erased from the table without its RST_STREAM and without its observer, and counted as reset --
// under a session that outlives its protocol for a delivery, a handler that answered later found no stream. Nor has
// such a connection anything for the sweep to go on for.
TEST(HTTP2ServerProtocol, AConnectionThatHasEndedIsNotSwept) {
    Connection          c;
    SharedClientEncoder client;
    push_frame(c.io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1,
               client.block(request_with("GET", "/held"))); // dispatched: its handler never answers
    drive(c.protocol, c.io);
    push_frame(c.io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 3,
               client.block(request_with("GET", "/first")));
    drive(c.protocol, c.io);
    ASSERT_TRUE(c.respond(3, 0)); // answered: a later HEADERS on it is refused
    const auto late = client.block({{"x-late", "v"}});
    ASSERT_GT(late.size(), 2u);
    push_frame(c.io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_STREAM, 3, std::vector<uint8_t>(late.begin(), late.begin() + 1));
    drive(c.protocol, c.io);
    ASSERT_TRUE(c.protocol.ok());
    socket_takes_everything(c.io);
    ASSERT_EQ(c.sweep(0s), 0u);  // the dispatch of stream 1 and the refused block, seen
    ASSERT_EQ(c.sweep(11s), 0u); // the block's bound: the connection ends
    ASSERT_FALSE(c.protocol.ok());
    ASSERT_EQ(c.io.goaway_count, 1);
    EXPECT_FALSE(c.protocol.has_streams()) << "the sweep goes on for a connection that has ended";
    const int told = c.io.stream_error_count;
    EXPECT_EQ(c.sweep(70s), 0u) << "stream 1, past its handler's bound, counted as reset: no RST_STREAM leaves an ended connection";
    EXPECT_EQ(c.io.stream_error_count, told);
    EXPECT_FALSE(c.protocol.is_stream_closed(1)) << "erased from the table without its observer";
}

// The ended connection the sweep meets in a session: the drain's last delivery (the session's http2_abort_drain():
// the final GOAWAY, then qb-io's close_after_deliver(), which is the protocol's not_ok() with no GOAWAY of its own).
// The protocol is not ok while its connection is still "active" and a dispatched stream is open -- the state the
// case above does not build: an error GOAWAY lowers both. A sweep there
// resets nothing and keeps the stream; the handler that answers late is refused, and its stream does not read closed:
// the session, which runs POST_RESPONSE_SEND for a completed context whose stream reads closed, leaves it.
TEST(HTTP2ServerProtocol, TheDrainsLastDeliveryIsNotSwept) {
    Connection c;
    c.get(1, "/held"); // dispatched: its handler answers late
    socket_takes_everything(c.io);
    ASSERT_EQ(c.sweep(0s), 0u);              // the dispatch, seen
    c.protocol.complete_graceful_shutdown(); // the drain's deadline: the final GOAWAY
    ASSERT_TRUE(c.protocol.ok()) << "stream 1 is open, the shutdown waits for it: the case needs that state";
    static_cast<qb::io::async::IProtocol &>(c.protocol).not_ok(); // close_after_deliver()
    ASSERT_FALSE(c.protocol.ok());
    const std::size_t rst_before = count_frames(c.io.output, FrameType::RST_STREAM);
    const int         told       = c.io.stream_error_count;
    EXPECT_EQ(c.sweep(61s), 0u) << "stream 1, past its handler's bound, counted as reset: no RST_STREAM leaves an ended connection";
    EXPECT_EQ(count_frames(c.io.output, FrameType::RST_STREAM), rst_before);
    EXPECT_EQ(c.io.stream_error_count, told);
    EXPECT_FALSE(c.protocol.has_streams()) << "the sweep goes on for a connection that has ended";
    EXPECT_FALSE(c.protocol.is_stream_closed(1)) << "erased from the table without its observer";
    EXPECT_FALSE(c.respond(1, 10)) << "a response the ended connection cannot carry is reported sent";
    EXPECT_FALSE(c.protocol.is_stream_closed(1)) << "its stream reads closed: POST_RESPONSE_SEND would run for a response that never left";
}

// A graceful shutdown still in progress is swept: the client's NO_ERROR
// GOAWAY received while a request it sent is unanswered leaves the protocol ok and its streams to bound. The stream
// past its handler's bound is reset, with its RST_STREAM and its observer; that reset is the shutdown's last stream,
// and from there the connection has ended.
TEST(HTTP2ServerProtocol, AGracefulShutdownInProgressIsStillSwept) {
    Connection c;
    c.get(1, "/held"); // dispatched, never answered
    push_frame(c.io, FrameType::GOAWAY, 0, 0, make_goaway_payload(0, ErrorCode::NO_ERROR));
    drive(c.protocol, c.io);
    socket_takes_everything(c.io);
    ASSERT_TRUE(c.protocol.ok());
    EXPECT_TRUE(c.protocol.has_streams()) << "a graceful shutdown in progress is not swept";
    ASSERT_EQ(c.sweep(0s), 0u); // the dispatch, seen
    const std::size_t rst_before = count_frames(c.io.output, FrameType::RST_STREAM);
    const int         told       = c.io.stream_error_count;
    EXPECT_EQ(c.sweep(61s), 1u); // past kUnanswered
    EXPECT_EQ(count_frames(c.io.output, FrameType::RST_STREAM) - rst_before, 1u);
    EXPECT_EQ(c.io.stream_error_count - told, 1);
    EXPECT_FALSE(c.protocol.ok()) << "the shutdown ends with its last stream";
    EXPECT_FALSE(c.protocol.has_streams());
}

// The io is told of a refused block left open (`http2_refused_block_open()`), so that a session whose sweep lapsed --
// its last stream ended, its tick armed no other -- sweeps for it: on a
// session with no timeout the block was held for ever. Not of a refused block its HEADERS end, which nothing has to
// bound; nor of a block whose stream the sweep resets, whose tick is due while that stream is there.
TEST(HTTP2ServerProtocol, TheIoIsToldOfARefusedHeaderBlockLeftOpen) {
    Connection          c;
    SharedClientEncoder client;
    push_frame(c.io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1,
               client.block(request_with("GET", "/first")));
    drive(c.protocol, c.io);
    ASSERT_TRUE(c.respond(1, 0)); // answered: its stream is closed, and a later HEADERS on it refused
    push_frame(c.io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_HEADERS | qb::protocol::http2::FLAG_END_STREAM, 1,
               client.block({{"x-whole", "v"}}));
    drive(c.protocol, c.io);
    ASSERT_TRUE(c.protocol.ok());
    EXPECT_EQ(c.io.refused_blocks_open, 0) << "a refused block its HEADERS ended";
    const auto late = client.block({{"x-late", "v"}});
    ASSERT_GT(late.size(), 2u);
    push_frame(c.io, FrameType::HEADERS, qb::protocol::http2::FLAG_END_STREAM, 1, std::vector<uint8_t>(late.begin(), late.begin() + 1));
    drive(c.protocol, c.io);
    ASSERT_TRUE(c.protocol.ok());
    EXPECT_EQ(c.io.refused_blocks_open, 1);
    push_frame(c.io, FrameType::CONTINUATION, 0, 1, std::vector<uint8_t>(late.begin() + 1, late.begin() + 2));
    drive(c.protocol, c.io);
    EXPECT_EQ(c.io.refused_blocks_open, 1) << "told again at a CONTINUATION";

    // A block whose stream the sweep resets while it arrives: the stream's own tick is due, the io is not told.
    Connection          d;
    SharedClientEncoder other;
    const auto          block = other.block(request_with("POST", "/slow"));
    ASSERT_GT(block.size(), 4u);
    push_frame(d.io, FrameType::HEADERS, 0, 1, std::vector<uint8_t>(block.begin(), block.begin() + 3));
    drive(d.protocol, d.io);
    ASSERT_EQ(d.sweep(11s), 1u);
    ASSERT_TRUE(d.protocol.has_streams()) << "the reset left no refused block open: the case proves nothing";
    EXPECT_EQ(d.io.refused_blocks_open, 0);
}

/// Three requests answered with a body far past what the connection's window lets out: every one waits.
struct ThreeWaiting {
    Http2FakeIO               io;
    ServerProtocol            protocol{io};
    static constexpr uint32_t frame = 16384; // the peer's SETTINGS_MAX_FRAME_SIZE, the default

    explicit ThreeWaiting(uint32_t initial_stream_window) {
        handshake_with_initial_window(protocol, io, initial_stream_window);
        for (const uint32_t id : {1u, 3u, 5u}) {
            open_get_stream_end_stream(protocol, io, id, "/big");
        }
        for (const uint32_t id : {1u, 3u, 5u}) {
            qb::http::Response response;
            response.status() = qb::http::status::OK;
            response.body()   = std::string(1024 * 1024, 'b');
            EXPECT_TRUE(protocol.send_response(id, response));
        }
    }
    [[nodiscard]] uint32_t
    sent(uint32_t id) const {
        return sum_data_bytes(io.output, id);
    }
};

// Credit the connection receives is every waiting stream's: one DATA frame a stream, in turns. In the table's order
// the first stream took all of it, every time. Red on the code as it was.
TEST(HTTP2ServerProtocol, CreditTheConnectionReceivesIsSharedInTurnsByTheStreamsThatWait) {
    ThreeWaiting w(8 * 1024 * 1024); // the streams' own windows are not what holds them
    // The first response took the connection's 65535 octets; the two others wait behind it with their head sent.
    ASSERT_EQ(w.sent(1) + w.sent(3) + w.sent(5), 65535u);
    const uint32_t before[3] = {w.sent(1), w.sent(3), w.sent(5)};

    make_window_update_frame(w.io, 0, 3 * ThreeWaiting::frame);
    drive(w.protocol, w.io);
    ASSERT_TRUE(w.protocol.ok());
    EXPECT_EQ(w.sent(1) - before[0], ThreeWaiting::frame);
    EXPECT_EQ(w.sent(3) - before[1], ThreeWaiting::frame);
    EXPECT_EQ(w.sent(5) - before[2], ThreeWaiting::frame);

    // Credit for one frame at a time: a different stream each time, the round going on where it stopped.
    for (int round = 0; round != 2; ++round) {
        for (int credit = 0; credit != 3; ++credit) {
            make_window_update_frame(w.io, 0, ThreeWaiting::frame);
            drive(w.protocol, w.io);
        }
        const uint32_t expected = static_cast<uint32_t>(round + 2) * ThreeWaiting::frame;
        EXPECT_EQ(w.sent(1) - before[0], expected) << "round " << round;
        EXPECT_EQ(w.sent(3) - before[1], expected) << "round " << round;
        EXPECT_EQ(w.sent(5) - before[2], expected) << "round " << round;
    }
}

// Stream windows a SETTINGS_INITIAL_WINDOW_SIZE reopens together share the connection's window the same way.
TEST(HTTP2ServerProtocol, StreamWindowsASettingReopensTogetherShareTheConnectionsWindowInTurns) {
    ThreeWaiting w(0); // no stream may send a DATA octet yet
    ASSERT_EQ(w.sent(1) + w.sent(3) + w.sent(5), 0u);

    push_frame(w.io, FrameType::SETTINGS, 0, 0,
               encode_settings_payload({{Http2SettingIdentifier::SETTINGS_INITIAL_WINDOW_SIZE, 8u * 1024 * 1024}}));
    drive(w.protocol, w.io);
    ASSERT_TRUE(w.protocol.ok());
    EXPECT_EQ(w.sent(1) + w.sent(3) + w.sent(5), 65535u) << "the connection's whole window";
    for (const uint32_t id : {1u, 3u, 5u}) {
        EXPECT_GE(w.sent(id), ThreeWaiting::frame) << "stream " << id << " was served nothing";
        EXPECT_LE(w.sent(id), 2 * ThreeWaiting::frame) << "stream " << id;
    }
}

// Room the socket makes is shared the same way by the streamed responses that waited for it. Only the older
// interface is used: red on the code as it was, where the first stream of the table took all of it.
TEST(HTTP2ServerProtocol, RoomTheSocketMakesIsSharedInTurnsByTheStreamedResponsesThatWait) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    handshake_with_initial_window(protocol, io, 8 * 1024 * 1024);
    make_window_update_frame(io, 0, 8 * 1024 * 1024); // neither the streams' windows nor the connection's hold them
    drive(protocol, io);
    io.write_cap = 100000; // 75000 octets of room, under the quarter the cap keeps free
    for (const uint32_t id : {1u, 3u}) {
        open_get_stream_end_stream(protocol, io, id, "/stream");
        qb::http::Response head;
        head.status() = qb::http::status::OK;
        ASSERT_TRUE(protocol.begin_streamed_response(id, head, false));
    }
    socket_takes_everything(io);
    ASSERT_TRUE(protocol.write_streamed_body(1, std::string(200 * 1024, 'a'))); // takes the room
    ASSERT_TRUE(protocol.write_streamed_body(3, std::string(200 * 1024, 'b'))); // finds none
    ASSERT_TRUE(protocol.streams_wait_for_socket());
    ASSERT_EQ(sum_data_bytes(io.output, 3), 0u);

    socket_takes_everything(io); // the output now holds what the resume writes, and nothing else
    protocol.resume_streamed_responses();
    const auto first = sum_data_bytes(io.output, 1), second = sum_data_bytes(io.output, 3);
    EXPECT_GE(first, 16384u) << "stream 1 was served nothing";
    EXPECT_GE(second, 16384u) << "stream 3 was served nothing";
    EXPECT_LE(first > second ? first - second : second - first, 16384u) << "more than a frame apart";
}

// A turn can reset its stream -- a trailer section past the bound the client set since -- and the reset's observer may
// clear the io's protocols: the turns stop there, as the sweep does. The next stream was served through a protocol the
// io no longer ran.
TEST(HTTP2ServerProtocol, TheTurnsStopOnceAResetsObserverRetiredTheProtocol) {
    Connection c(0); // no stream may send a DATA octet yet
    for (const uint32_t id : {1u, 3u}) {
        c.get(id, "/stream");
        qb::http::Response head;
        head.status() = qb::http::status::OK;
        ASSERT_TRUE(c.protocol.begin_streamed_response(id, head, false));
        ASSERT_TRUE(c.protocol.write_streamed_body(id, "0123456789"));
        qb::http::Response last = head;
        last.trailers().set_header("x-sum", std::string(64, 's'));
        ASSERT_TRUE(c.protocol.end_streamed_response(id, &last)); // its pieces and its trailer section wait for a window
    }
    socket_takes_everything(c.io);
    c.io.observer_clears = true;
    // One SETTINGS: a header list bound the trailer sections no longer fit, then the windows that let the pieces out.
    push_frame(
        c.io, FrameType::SETTINGS, 0, 0,
        encode_settings_payload(
            {{Http2SettingIdentifier::SETTINGS_MAX_HEADER_LIST_SIZE, 16u}, {Http2SettingIdentifier::SETTINGS_INITIAL_WINDOW_SIZE, 65535u}}));
    drive(c.protocol, c.io);
    EXPECT_EQ(c.io.stream_error_count, 1) << "a second stream was served, and reset, after the protocol was retired";
    std::size_t resets = 0, data_frames = 0;
    for (const auto &frame : parse_emitted_frames(c.io.output)) {
        resets += frame.type == FrameType::RST_STREAM ? 1u : 0u;
        data_frames += frame.type == FrameType::DATA ? 1u : 0u;
    }
    EXPECT_EQ(resets, 1u);
    EXPECT_EQ(data_frames, 1u) << "the pieces of the stream whose turn came next";
    // Nor does the SETTINGS that let the turns run get its ACK from a protocol the io no longer runs.
    //
    bool        after_reset = false;
    std::size_t acks_after  = 0;
    for (const auto &frame : parse_emitted_frames(c.io.output)) {
        if (frame.type == FrameType::RST_STREAM) {
            after_reset = true;
        } else if (after_reset && frame.type == FrameType::SETTINGS && (frame.flags & qb::protocol::http2::FLAG_ACK) != 0) {
            ++acks_after;
        }
    }
    EXPECT_EQ(acks_after, 0u) << "a SETTINGS ACK written after the observer retired the protocol";
}

// The sweep stops at the reset whose observer retired the protocol -- before that reset closes its stream's context,
// which lets a pushed response that waits for the client's room out: its HEADERS left through the retired protocol.
// The waiting response is answered at 20 s, so the sweep at 31 s resets
// the open pushed stream alone, whatever the table's order.
TEST(HTTP2ServerProtocol, AResetWhoseObserverRetiredTheProtocolLetsNoWaitingResponseOut) {
    Connection c(0);
    push_frame(c.io, FrameType::SETTINGS, 0, 0,
               encode_settings_payload(
                   {{Http2SettingIdentifier::SETTINGS_ENABLE_PUSH, 1u}, {Http2SettingIdentifier::SETTINGS_MAX_CONCURRENT_STREAMS, 1u}}));
    drive(c.protocol, c.io);
    c.get(1, "/parent");
    for (const uint32_t id : {2u, 4u}) {
        ASSERT_FALSE(c.protocol.send_push_promise(1, id, make_promised_request("https://example.test/" + std::to_string(id))).has_value());
    }
    ASSERT_TRUE(c.protocol.send_response(2, pushed_response("abc"))); // opens: its body waits for a window
    socket_takes_everything(c.io);
    ASSERT_EQ(c.sweep(0s), 0u);
    ASSERT_TRUE(c.protocol.send_response(4, pushed_response("def"))); // 20 s: waits for the client's room
    ASSERT_EQ(c.sweep(20s), 0u);
    c.io.observer_clears = true;
    EXPECT_EQ(c.sweep(31s), 1u);
    ASSERT_EQ(c.io.running, nullptr) << "the observer did not retire the protocol: the case proves nothing";
    std::string after;
    bool        reset_seen = false;
    for (const auto &frame : parse_emitted_frames(c.io.output)) {
        if (!reset_seen) {
            reset_seen = frame.type == FrameType::RST_STREAM;
        } else {
            after += std::to_string(static_cast<int>(frame.type)) + "(" + std::to_string(frame.stream_id) + ") ";
        }
    }
    ASSERT_TRUE(reset_seen);
    EXPECT_EQ(after, "") << "written after the reset whose observer retired the protocol";
}

/// What the output holds after its first RST_STREAM, as "type(stream)"; an output without one fails the case.
[[nodiscard]] std::string
frames_after_the_first_reset(const qb::allocator::pipe<char> &output) {
    std::string after;
    bool        seen = false;
    for (const auto &frame : parse_emitted_frames(output)) {
        if (!seen) {
            seen = frame.type == FrameType::RST_STREAM;
            continue;
        }
        after += std::to_string(static_cast<int>(frame.type)) + "(" + std::to_string(frame.stream_id) + ") ";
    }
    EXPECT_TRUE(seen) << "no RST_STREAM in the output";
    return after;
}

/**
 * @test The streams a SETTINGS frame lets send are served once, by its last window, after its ACK
 * @brief Huly QB-1380: they were served at each window the frame carried, before the next value was read (RFC 9113 section
 *        6.5.3): one frame of 2 000 windows, each an octet wider, drew 6 000 DATA frames of one octet.
 */
TEST(HTTP2ServerProtocol, ASettingsFrameServesTheStreamsThatWaitOnceByItsLastWindow) {
    ThreeWaiting w(0); // no stream may send a DATA octet yet
    socket_takes_everything(w.io);
    std::vector<std::pair<Http2SettingIdentifier, uint32_t>> entries;
    for (uint32_t window = 1; window <= 2000; ++window) {
        entries.emplace_back(Http2SettingIdentifier::SETTINGS_INITIAL_WINDOW_SIZE, window);
    }
    push_frame(w.io, FrameType::SETTINGS, 0, 0, encode_settings_payload(entries));
    drive(w.protocol, w.io);
    ASSERT_TRUE(w.protocol.ok());
    std::string written;
    const auto  frames = parse_emitted_frames(w.io.output);
    for (const auto &frame : frames) {
        written += std::to_string(static_cast<int>(frame.type)) + "(" + std::to_string(frame.stream_id) + ") ";
    }
    ASSERT_EQ(written, "4(0) 0(1) 0(3) 0(5) ") << "the ACK, then one DATA frame a stream";
    EXPECT_EQ(frames[0].flags, qb::protocol::http2::FLAG_ACK) << "a SETTINGS frame of the server's own, not the ACK";
    for (const uint32_t id : {1u, 3u, 5u}) {
        EXPECT_EQ(w.sent(id), 2000u) << "stream " << id;
    }
}

/// @test A value refused ends the connection before any stream is served by the values it follows (Huly QB-1380).
TEST(HTTP2ServerProtocol, ASettingsFrameWithARefusedValueServesNoStream) {
    ThreeWaiting w(0);
    socket_takes_everything(w.io);
    push_frame(w.io, FrameType::SETTINGS, 0, 0,
               encode_settings_payload(
                   {{Http2SettingIdentifier::SETTINGS_INITIAL_WINDOW_SIZE, 65535u}, {Http2SettingIdentifier::SETTINGS_ENABLE_PUSH, 2u}}));
    drive(w.protocol, w.io);
    EXPECT_FALSE(w.protocol.ok());
    EXPECT_EQ(w.sent(1) + w.sent(3) + w.sent(5), 0u);
    const auto frames = parse_emitted_frames(w.io.output);
    ASSERT_EQ(frames.size(), 1u) << "the GOAWAY alone: no ACK for a frame refused";
    EXPECT_EQ(static_cast<int>(frames[0].type), static_cast<int>(FrameType::GOAWAY));
}

// Nor does a stream after it in the turns of a SETTINGS frame take one through a protocol the turns retired.
TEST(HTTP2ServerProtocol, AProtocolItsTurnsRetiredServesNoOtherStreamOfTheSettingsFrame) {
    qb::http::Response head;
    head.status() = qb::http::status::OK;
    Connection c(0);
    for (const uint32_t id : {1u, 3u}) {
        c.get(id, "/stream");
        ASSERT_TRUE(c.protocol.begin_streamed_response(id, head, false));
        ASSERT_TRUE(c.protocol.write_streamed_body(id, "0123456789"));
        qb::http::Response last = head;
        last.trailers().set_header("x-sum", std::string(64, 's'));
        ASSERT_TRUE(c.protocol.end_streamed_response(id, &last)); // its piece and its trailer section wait
    }
    socket_takes_everything(c.io);
    c.io.observer_clears = true;
    // A bound the trailer sections no longer fit, and windows that reopen both streams: the first one's turn sends its
    // piece, its trailer section is refused, and the reset's observer retires the protocol.
    push_frame(c.io, FrameType::SETTINGS, 0, 0,
               encode_settings_payload(
                   {{Http2SettingIdentifier::SETTINGS_MAX_HEADER_LIST_SIZE, 16u},
                    {Http2SettingIdentifier::SETTINGS_INITIAL_WINDOW_SIZE, 10u},
                    {Http2SettingIdentifier::SETTINGS_INITIAL_WINDOW_SIZE, 30u}}));
    drive(c.protocol, c.io);
    ASSERT_EQ(c.io.running, nullptr) << "the observer did not retire the protocol: the case proves nothing";
    ASSERT_EQ(c.io.stream_error_count, 1);
    EXPECT_EQ(frames_after_the_first_reset(c.io.output), "") << "written after the reset whose observer retired the protocol";
    EXPECT_EQ(c.io.goaway_count, 0) << "the retired protocol told its io it ended the connection";
    EXPECT_FALSE(c.protocol.ok()) << "a protocol seen retired still reads as one that may write";
}

// A stream alone is served everything its windows allow at once, as before: the turns share, they do not ration.
TEST(HTTP2ServerProtocol, AStreamAloneIsServedEverythingItsWindowsAllow) {
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    handshake_with_initial_window(protocol, io, 8 * 1024 * 1024);
    open_get_stream_end_stream(protocol, io, 1, "/big");
    qb::http::Response response;
    response.status() = qb::http::status::OK;
    response.body()   = std::string(1024 * 1024, 'b');
    ASSERT_TRUE(protocol.send_response(1, response));
    ASSERT_EQ(sum_data_bytes(io.output, 1), 65535u);
    make_window_update_frame(io, 0, 10 * 16384);
    drive(protocol, io);
    EXPECT_EQ(sum_data_bytes(io.output, 1), 65535u + 10u * 16384u);
}
} // namespace qb1248_sweep_test

// ===========================================================================
// The pushed streams a connection holds are bounded by a limit of the server's own (Huly QB-1288), whatever the client
// advertises: reserved, answered and waiting for the client's room, or open with their DATA held by a zero window. A
// promise past it is refused, the refusal that only has to wait -- after the ones that can never succeed --, and a
// stream that ends makes room. Every walk of the connection's streams then reads at most the client's streams and these.
// ===========================================================================

template <typename IO>
struct qb::protocol::http2::ProtocolTestPeer<qb::protocol::http2::ServerHttp2Protocol<IO>> {
    using ServerProtocol                      = qb::protocol::http2::ServerHttp2Protocol<IO>;
    static constexpr auto response_chunk_size = ServerProtocol::response_chunk_size;
    /// The entries of the connection's streams: what a walk of them -- a client's HEADERS, a promise, a SETTINGS
    /// entry, a sweep -- reads.
    [[nodiscard]] static std::size_t
    streams(ServerProtocol const &protocol) {
        return protocol._server_streams.size();
    }
    /// The pushed streams the connection holds: its even ids.
    [[nodiscard]] static std::size_t
    pushed_held(ServerProtocol const &protocol) {
        std::size_t held = 0;
        for (auto const &[id, stream] : protocol._server_streams)
            held += (id & 1u) == 0u ? 1u : 0u;
        return held;
    }
};

TEST(HTTP2ServerProtocol, ResponseChunkIsLimitedBeforeNarrowing) {
    using Peer = qb::protocol::http2::ProtocolTestPeer<ServerProtocol>;
    EXPECT_EQ(Peer::response_chunk_size(7, 16384), 7u);
    EXPECT_EQ(Peer::response_chunk_size(16384, 0), 0u);
#if SIZE_MAX > UINT32_MAX
    constexpr std::size_t four_gib = std::size_t{1} << 32;
    EXPECT_EQ(Peer::response_chunk_size(four_gib, 16384), 16384u);
    EXPECT_EQ(Peer::response_chunk_size(four_gib + 1, 1000), 1000u);
#endif
}

namespace qb1288_push_bound_test {

using Peer         = qb::protocol::http2::ProtocolTestPeer<ServerProtocol>;
using ObservedPeer = qb::protocol::http2::ProtocolTestPeer<qb1202_observer_test::ObservedProtocol>;

/// How the client holds the pushed streams: their DATA behind a zero window (the client sets no concurrency limit, a
/// response opens at once), or a limit of one (the answered responses wait for room), or not at all (the program has
/// not answered its promises yet: reserved).
enum class Held { OpenBehindAZeroWindow, AnsweredAndWaiting, Reserved };

struct Count {
    std::size_t made = 0, refused_to_wait = 0, refused_otherwise = 0, held = 0, streams_before_headers = 0;
    bool        next_request_served = false;
    bool        one_more_refused    = false; ///< a promise made once the answers were given (open, waiting) is refused
};

Count
promise(std::size_t P, Held how) {
    Count          count;
    Http2FakeIO    io;
    ServerProtocol protocol(io);
    push_preface(io);
    std::vector<std::pair<Http2SettingIdentifier, uint32_t>> settings{
        {Http2SettingIdentifier::SETTINGS_ENABLE_PUSH, 1}, {Http2SettingIdentifier::SETTINGS_INITIAL_WINDOW_SIZE, 0}
    };
    if (how == Held::AnsweredAndWaiting)
        settings.emplace_back(Http2SettingIdentifier::SETTINGS_MAX_CONCURRENT_STREAMS, 1);
    push_frame(io, FrameType::SETTINGS, 0, 0, encode_settings_payload(settings));
    drive(protocol, io);
    open_post_stream_open(protocol, io, 1, "/parent");
    std::vector<uint32_t> made;
    for (std::size_t i = 1; i <= P; ++i) {
        const auto id      = static_cast<uint32_t>(2 * i);
        const auto failure = protocol.send_push_promise(1, id, make_promised_request("https://example.test/" + std::to_string(i)));
        if (!failure)
            made.push_back(id);
        else if (*failure == PushPromiseFailureReason::PEER_CONCURRENCY_LIMIT_REACHED)
            ++count.refused_to_wait;
        else
            ++count.refused_otherwise;
    }
    count.made = made.size();
    if (how != Held::Reserved) {
        for (const uint32_t id : made)
            EXPECT_TRUE(protocol.send_response(id, pushed_response("held"))) << id;
    }
    const auto one_more = protocol.send_push_promise(1, static_cast<uint32_t>(2 * (P + 1)), make_promised_request("https://example.test/more"));
    count.one_more_refused       = one_more.has_value() && *one_more == PushPromiseFailureReason::PEER_CONCURRENCY_LIMIT_REACHED;
    count.held                   = Peer::pushed_held(protocol);
    count.streams_before_headers = Peer::streams(protocol);
    open_get_stream_end_stream(protocol, io, 3, "/next");
    count.next_request_served = protocol.ok() && io.last_request_stream_id == 3;
    return count;
}

} // namespace qb1288_push_bound_test

TEST(HTTP2ServerProtocol, ThePushedStreamsAConnectionHoldsAreBoundedByTheServersOwnLimit) {
    using namespace qb1288_push_bound_test;
    constexpr std::size_t bound = ::qb::http2::protocol_limits::MAX_PUSHED_STREAMS;
    for (const std::size_t P : {std::size_t{200}, std::size_t{1000}}) {
        for (const Held how : {Held::OpenBehindAZeroWindow, Held::AnsweredAndWaiting, Held::Reserved}) {
            const auto count = promise(P, how);
            const int  kind  = static_cast<int>(how);
            EXPECT_EQ(count.made, bound) << P << " promises, held as " << kind;
            EXPECT_EQ(count.refused_to_wait, P - bound) << P << ", " << kind << ": the refusal that only has to wait";
            EXPECT_EQ(count.refused_otherwise, 0u) << P << ", " << kind;
            EXPECT_TRUE(count.one_more_refused) << P << ", " << kind << ": a promise once the answers were given";
            EXPECT_LE(count.held, bound) << P << ", " << kind << ": pushed streams held";
            EXPECT_LE(count.streams_before_headers, bound + 1) << P << ", " << kind << ": the entries the next HEADERS walks";
            EXPECT_TRUE(count.next_request_served) << P << ", " << kind;
        }
    }
}

// A pushed stream that ends -- here the client resets it -- makes room: the next promise is made. A promise that can
// never succeed is refused for what it is, even at the bound: that refusal comes first.
TEST(HTTP2ServerProtocol, APushedStreamThatEndsMakesRoomAndADefinitiveRefusalComesFirst) {
    using namespace qb1288_push_bound_test;
    constexpr uint32_t bound = ::qb::http2::protocol_limits::MAX_PUSHED_STREAMS;
    Http2FakeIO        io;
    ServerProtocol     protocol(io);
    handshake_push_enabled(protocol, io);
    open_post_stream_open(protocol, io, 1, "/parent");
    for (uint32_t i = 1; i <= bound; ++i)
        ASSERT_FALSE(protocol.send_push_promise(1, 2 * i, make_promised_request("https://example.test/" + std::to_string(i))).has_value()) << i;
    const auto full = protocol.send_push_promise(1, 2 * (bound + 1), make_promised_request("https://example.test/full"));
    ASSERT_TRUE(full.has_value()) << "a promise past the bound was made";
    EXPECT_EQ(*full, PushPromiseFailureReason::PEER_CONCURRENCY_LIMIT_REACHED);
    qb::http::Request post{qb::io::uri{"https://example.test/never"}};
    post.method()    = qb::http::method::POST;
    const auto never = protocol.send_push_promise(1, 2 * (bound + 2), std::move(post));
    ASSERT_TRUE(never.has_value());
    EXPECT_EQ(*never, PushPromiseFailureReason::INVALID_PROMISED_REQUEST) << "a promise that can never succeed is refused for what it is";
    push_frame(io, FrameType::RST_STREAM, 0, 2, {0x00, 0x00, 0x00, 0x08}); // CANCEL: the client wants none of stream 2
    drive(protocol, io);
    ASSERT_TRUE(protocol.ok());
    EXPECT_EQ(Peer::pushed_held(protocol), bound - 1);
    EXPECT_FALSE(protocol.send_push_promise(1, 2 * (bound + 3), make_promised_request("https://example.test/room")).has_value())
        << "the stream that ended made room";
}

// The responses that wait for the client's room count toward the bound too. While one waits, the pushed streams open
// fill the client's limit, which refuses a promise on its own -- except from an observer of the stream whose end makes
// room, before the waiting responses leave: there a program that promises twice makes one promise at most.
TEST(HTTP2ServerProtocol, APromiseFromTheObserverOfAPushedStreamsEndCountsTheResponsesThatWait) {
    using namespace qb1202_observer_test;
    using qb1288_push_bound_test::ObservedPeer;
    constexpr uint32_t bound = ::qb::http2::protocol_limits::MAX_PUSHED_STREAMS;
    ObservingIO        io;
    ObservedProtocol   protocol(io);
    handshake(protocol, io, 1);
    for (uint32_t i = 1; i <= bound; ++i)
        ASSERT_FALSE(protocol.send_push_promise(1, 2 * i, make_promised_request("https://example.test/" + std::to_string(i))).has_value()) << i;
    for (uint32_t i = 1; i <= bound; ++i)
        ASSERT_TRUE(protocol.send_response(2 * i, pushed_response("held"))) << i; // stream 2 opens, the others wait
    uint32_t made      = 0;
    io.on_stream_error = [&](const qb::protocol::http2::Http2StreamErrorEvent &e) {
        if (e.stream_id != 2)
            return;
        for (const uint32_t id : {2 * bound + 2, 2 * bound + 4})
            made +=
                protocol.send_push_promise(1, id, make_promised_request("https://example.test/" + std::to_string(id))).has_value() ? 0u : 1u;
    };
    push_frame(io, FrameType::RST_STREAM, 0, 2, {0x00, 0x00, 0x00, 0x08}); // the client cancels stream 2: room
    drive(protocol, io);
    EXPECT_LE(made, 1u) << "promises made while " << bound - 1 << " responses waited";
    EXPECT_LE(ObservedPeer::pushed_held(protocol), bound);
    EXPECT_TRUE(protocol.ok());
}
