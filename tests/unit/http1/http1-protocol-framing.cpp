/**
 * @file qbm/http/tests/unit/http1/http1-protocol-framing.cpp
 * @brief Socket-less drive of the HTTP/1.x protocol message-framing state machine.
 *
 * The pure-`Parser<>` paths are covered by http1-parse-limits.cpp; this file
 * targets the layer above it — `qb::protocol::http::base<IO_Handler, Trait>`
 * (1.1/protocol/base.h) and its concrete `server` / `client` specializations
 * (1.1/protocol/server.h, 1.1/protocol/client.h). That `getMessageSize()` /
 * `onMessage()` state machine is what a real connection runs but no unit test
 * exercised: it is driven here without a socket or event loop via a tiny
 * "FakeIO" handler that owns an input/output `qb::allocator::pipe<char>` and the
 * `on(Request&&)` / `on(Response&&)` sinks the protocol dispatches to (the same
 * harness shape used by the HTTP/2 tests in shared/http2_fake_io.h).
 *
 * Wire behavior asserted against base.h:
 *   - Content-Length framing: getMessageSize() returns 0 until the whole
 *     (headers + declared body) is buffered, then returns the exact full size;
 *     the parsed body view equals the on-wire bytes; the request/response is
 *     dispatched exactly once by onMessage(); zero-length bodies frame on the
 *     header terminator alone.
 *   - Chunked Transfer-Encoding framing: the resume()+parse() body loop returns
 *     0 while chunks are still arriving and the precise message size once the
 *     0-CRLF terminator (optionally with trailers) lands; single chunk, multiple
 *     chunks and chunk-extension/trailer variants all reassemble the dechunked
 *     body.
 *   - Partial / streamed feeds: headers split mid-line, and a body split across
 *     reads, both frame correctly once the tail arrives (the header-incomplete
 *     branch resets the parser and re-feeds the whole buffer; the body branch
 *     keeps accumulating).
 *   - Pipelining: two complete messages back-to-back in one buffer are framed
 *     and dispatched one at a time as the consumed prefix is freed.
 *   - Malformed input: a bad request line / bad chunk size marks the protocol
 *     not_ok() (no message, ok()==false) instead of silently stalling.
 *   - Response specifics: status capture, no-body statuses (204/304) ignore a
 *     declared Content-Length, and the HEAD `http1_response_body_forbidden()`
 *     hook frames a body-bearing response on its headers alone -- a declared
 *     length past the body limit included (Huly QB-1248).
 *   - keep-alive / Connection close derivation surfaces on the dispatched msg.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <gtest/gtest.h>
#include <limits>
#include <optional>
#include <random>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <qb/system/allocator/pipe.h>

#include <qbm/http/1.1/protocol/client.h>
#include <qbm/http/1.1/protocol/server.h>
#include <qbm/http/http.h>

#include "../../shared/allocation_counter.h" // AllocScope::count(), allocation_counter_is_live(): the replaced operator new
#include "../../shared/log_of.h"             // log_of(): what the process logs while a body runs

using namespace qb::http;

namespace {

// ===========================================================================
// Socket-less IO handlers satisfying the protocol's IO concept.
//
// base<IO_Handler, Trait> needs:
//   - using base_io_t = <self>;     (AProtocol<_IO_>'s friend typename _IO_::base_io_t)
//   - in()  -> qb::allocator::pipe<char>&   (the unconsumed input buffer)
//   - on(Request&&) / on(Response&&)        (server.h / client.h dispatch sink)
// The client (Response) IO additionally exposes http1_response_body_forbidden()
// so the HEAD no-body-response branch in getMessageSize() can be reached.
// ===========================================================================

struct ServerFakeIO {
    using base_io_t = ServerFakeIO;

    qb::allocator::pipe<char> input;

    int                              request_count = 0;
    std::optional<qb::http::Request> last_request;

    qb::allocator::pipe<char> &
    in() noexcept {
        return input;
    }

    void
    on(qb::http::Request &&request) {
        ++request_count;
        last_request = std::move(request);
    }
};

struct ClientFakeIO {
    using base_io_t = ClientFakeIO;

    qb::allocator::pipe<char> input;

    int                               response_count      = 0;
    bool                              body_forbidden      = false;
    mutable int                       body_forbidden_asks = 0; // the protocol asks once per response (Huly QB-1248)
    std::optional<qb::http::Response> last_response;

    qb::allocator::pipe<char> &
    in() noexcept {
        return input;
    }

    // Reached by the response-body-forbidden (HEAD) branch in getMessageSize().
    [[nodiscard]] bool
    http1_response_body_forbidden() const noexcept {
        ++body_forbidden_asks;
        return body_forbidden;
    }

    void
    on(qb::http::Response &&response) {
        ++response_count;
        last_response = std::move(response);
    }
};

// --- raw-byte buffer helpers ----------------------------------------------

template <typename FakeIO>
void
feed(FakeIO &io, std::string_view bytes) {
    if (!bytes.empty()) {
        std::memcpy(io.input.allocate_back(bytes.size()), bytes.data(), bytes.size());
    }
}

// Drive one framing step: getMessageSize() -> (onMessage + free) when a whole
// message is available. Returns the size reported (0 if incomplete / error).
template <typename Protocol, typename FakeIO>
std::size_t
step(Protocol &protocol, FakeIO &io) {
    const std::size_t sz = protocol.getMessageSize();
    if (sz > 0) {
        protocol.onMessage(sz);
        io.input.free_front(sz);
    }
    return sz;
}

// ===========================================================================
// Server-side (Request) framing
// ===========================================================================

TEST(Http1ProtocolFraming, ContentLengthRequestFramesAndDispatchesExactlyOnce) {
    ServerFakeIO                             io;
    qb::protocol::http::server<ServerFakeIO> proto(io);

    feed(io, "POST /submit HTTP/1.1\r\n"
             "Host: example.test\r\n"
             "Content-Length: 11\r\n\r\n"
             "hello world");

    const std::size_t sz = step(proto, io);
    EXPECT_GT(sz, 0u);
    EXPECT_TRUE(proto.ok());
    EXPECT_EQ(io.request_count, 1);
    EXPECT_EQ(io.input.size(), 0u); // whole message consumed

    ASSERT_TRUE(io.last_request.has_value());
    auto &req = *io.last_request;
    EXPECT_EQ(req.method(), HTTP_POST);
    EXPECT_EQ(req.uri().path(), "/submit");
    EXPECT_EQ(req.header("Host"), "example.test");
    EXPECT_EQ(req.major_version, 1u);
    EXPECT_EQ(req.minor_version, 1u);
    EXPECT_EQ(req.body().size(), 11u);
    EXPECT_EQ(req.body().as<std::string>(), "hello world");
}

TEST(Http1ProtocolFraming, InformationalResponsesAreSeparateBodylessMessagesAtEveryByteBoundary) {
    ClientFakeIO                                   io;
    qb::protocol::http::client<ClientFakeIO>       proto(io);
    const std::vector<std::pair<std::string, int>> messages = {
        {"HTTP/1.1 100 Continue\r\n\r\n", 100},
        {"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n", 103},
        {"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone", 200}
    };
    int received = 0;
    for (auto const &[wire, status] : messages) {
        for (std::size_t n = 0; n < wire.size(); ++n) {
            feed(io, std::string_view(wire).substr(n, 1));
            step(proto, io);
            ASSERT_TRUE(proto.ok());
            EXPECT_EQ(io.response_count, received + (n + 1 == wire.size() ? 1 : 0));
        }
        ++received;
        ASSERT_TRUE(io.last_response);
        EXPECT_EQ(io.last_response->status(), status);
        EXPECT_EQ(io.last_response->body().as<std::string>(), status == 200 ? "done" : "");
    }
    EXPECT_EQ(io.input.size(), 0u);
}

TEST(Http1ProtocolFraming, HeaderOnlyGetFramesWithEmptyBody) {
    ServerFakeIO                             io;
    qb::protocol::http::server<ServerFakeIO> proto(io);

    feed(io, "GET /health HTTP/1.1\r\nHost: h\r\n\r\n");

    EXPECT_GT(step(proto, io), 0u);
    EXPECT_EQ(io.request_count, 1);
    ASSERT_TRUE(io.last_request.has_value());
    EXPECT_EQ(io.last_request->method(), HTTP_GET);
    EXPECT_EQ(io.last_request->body().size(), 0u);
    EXPECT_TRUE(io.last_request->keep_alive); // HTTP/1.1 default
}

TEST(Http1ProtocolFraming, IncompleteBodyReturnsZeroUntilFullyBuffered) {
    ServerFakeIO                             io;
    qb::protocol::http::server<ServerFakeIO> proto(io);

    // Headers + only part of the declared 10-byte body present.
    feed(io, "POST /x HTTP/1.1\r\nHost: example.test\r\nContent-Length: 10\r\n\r\nABCDE");
    EXPECT_EQ(step(proto, io), 0u); // body incomplete -> 0, no dispatch
    EXPECT_EQ(io.request_count, 0);
    EXPECT_TRUE(proto.ok());

    // Remaining body arrives.
    feed(io, "FGHIJ");
    EXPECT_GT(step(proto, io), 0u);
    EXPECT_EQ(io.request_count, 1);
    ASSERT_TRUE(io.last_request.has_value());
    EXPECT_EQ(io.last_request->body().as<std::string>(), "ABCDEFGHIJ");
}

TEST(Http1ProtocolFraming, HeadersSplitMidLineReassembleAndFrame) {
    ServerFakeIO                             io;
    qb::protocol::http::server<ServerFakeIO> proto(io);

    // First read ends mid header-block: parser cannot complete headers, returns 0.
    feed(io, "GET /partial HTTP/1.1\r\nHost: example.test\r\nX-Cus");
    EXPECT_EQ(step(proto, io), 0u);
    EXPECT_EQ(io.request_count, 0);
    EXPECT_TRUE(proto.ok());

    // Rest of the header block + terminator.
    feed(io, "tom: value\r\nContent-Length: 3\r\n\r\nabc");
    EXPECT_GT(step(proto, io), 0u);
    EXPECT_EQ(io.request_count, 1);
    ASSERT_TRUE(io.last_request.has_value());
    EXPECT_EQ(io.last_request->header("X-Custom"), "value");
    EXPECT_EQ(io.last_request->body().as<std::string>(), "abc");
}

TEST(Http1ProtocolFraming, PipelinedRequestsAreFramedOneAtATime) {
    ServerFakeIO                             io;
    qb::protocol::http::server<ServerFakeIO> proto(io);

    feed(io, "GET /first HTTP/1.1\r\nHost: h\r\n\r\n"
             "GET /second HTTP/1.1\r\nHost: h\r\n\r\n");

    EXPECT_GT(step(proto, io), 0u);
    ASSERT_EQ(io.request_count, 1);
    EXPECT_EQ(io.last_request->uri().path(), "/first");
    EXPECT_GT(io.input.size(), 0u); // second request still buffered

    EXPECT_GT(step(proto, io), 0u);
    ASSERT_EQ(io.request_count, 2);
    EXPECT_EQ(io.last_request->uri().path(), "/second");
    EXPECT_EQ(io.input.size(), 0u);
}

TEST(Http1ProtocolFraming, ConnectionCloseDerivesKeepAliveFalse) {
    ServerFakeIO                             io;
    qb::protocol::http::server<ServerFakeIO> proto(io);

    feed(io, "GET / HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n");
    EXPECT_GT(step(proto, io), 0u);
    ASSERT_TRUE(io.last_request.has_value());
    EXPECT_FALSE(io.last_request->keep_alive);
}

TEST(Http1ProtocolFraming, MalformedRequestLineMarksProtocolNotOk) {
    ServerFakeIO                             io;
    qb::protocol::http::server<ServerFakeIO> proto(io);

    // "SP/2.5" is not a valid HTTP version token -> llhttp errors at the request line.
    feed(io, "GET / SP/2.5\r\nHost: h\r\n\r\n");
    EXPECT_EQ(proto.getMessageSize(), 0u);
    EXPECT_FALSE(proto.ok());
    EXPECT_EQ(io.request_count, 0);
}

// ===========================================================================
// Chunked Transfer-Encoding framing (the resume()+parse() body loop)
// ===========================================================================

TEST(Http1ProtocolFraming, SingleChunkBodyFramesAndDechunks) {
    ServerFakeIO                             io;
    qb::protocol::http::server<ServerFakeIO> proto(io);

    feed(io, "POST /up HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n"
             "5\r\nhello\r\n0\r\n\r\n");

    EXPECT_GT(step(proto, io), 0u);
    EXPECT_EQ(io.request_count, 1);
    EXPECT_EQ(io.input.size(), 0u);
    ASSERT_TRUE(io.last_request.has_value());
    EXPECT_EQ(io.last_request->body().as<std::string>(), "hello");
}

TEST(Http1ProtocolFraming, MultipleChunksReassembleInOrder) {
    ServerFakeIO                             io;
    qb::protocol::http::server<ServerFakeIO> proto(io);

    feed(io, "POST /up HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n"
             "3\r\nabc\r\n"
             "3\r\ndef\r\n"
             "1\r\ng\r\n"
             "0\r\n\r\n");

    EXPECT_GT(step(proto, io), 0u);
    EXPECT_EQ(io.request_count, 1);
    ASSERT_TRUE(io.last_request.has_value());
    EXPECT_EQ(io.last_request->body().as<std::string>(), "abcdefg");
}

TEST(Http1ProtocolFraming, ChunkedBodyIncompleteUntilZeroTerminatorArrives) {
    ServerFakeIO                             io;
    qb::protocol::http::server<ServerFakeIO> proto(io);

    // Headers + one chunk, but no terminating 0-chunk yet.
    feed(io, "POST /up HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n");
    EXPECT_EQ(step(proto, io), 0u); // body loop returns 0 -> still accumulating
    EXPECT_EQ(io.request_count, 0);
    EXPECT_TRUE(proto.ok());

    // Another chunk, still no terminator.
    feed(io, "2\r\nde\r\n");
    EXPECT_EQ(step(proto, io), 0u);
    EXPECT_EQ(io.request_count, 0);

    // Final 0-chunk terminator.
    feed(io, "0\r\n\r\n");
    EXPECT_GT(step(proto, io), 0u);
    EXPECT_EQ(io.request_count, 1);
    ASSERT_TRUE(io.last_request.has_value());
    EXPECT_EQ(io.last_request->body().as<std::string>(), "abcde");
}

TEST(Http1ProtocolFraming, ChunkExtensionsAndTrailersAreAcceptedAndStripped) {
    ServerFakeIO                             io;
    qb::protocol::http::server<ServerFakeIO> proto(io);

    // Chunk-size line carries an extension (";a=b"); a trailer header follows the
    // 0-chunk. Both must be tolerated and excluded from the dechunked body.
    feed(io, "POST /up HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n"
             "4;a=b\r\nbody\r\n"
             "0\r\n"
             "X-Trailer: t\r\n\r\n");

    EXPECT_GT(step(proto, io), 0u);
    EXPECT_EQ(io.request_count, 1);
    ASSERT_TRUE(io.last_request.has_value());
    EXPECT_EQ(io.last_request->body().as<std::string>(), "body");
}

TEST(Http1ProtocolFraming, BadChunkSizeMarksProtocolNotOk) {
    ServerFakeIO                             io;
    qb::protocol::http::server<ServerFakeIO> proto(io);

    // "zz" is not a valid hex chunk size.
    feed(io, "POST /up HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nabc\r\n0\r\n\r\n");
    EXPECT_EQ(step(proto, io), 0u);
    EXPECT_FALSE(proto.ok());
    EXPECT_EQ(io.request_count, 0);
}

// ===========================================================================
// Client-side (Response) framing
// ===========================================================================

TEST(Http1ProtocolFraming, ResponseContentLengthFramesAndCapturesStatusAndBody) {
    ClientFakeIO                             io;
    qb::protocol::http::client<ClientFakeIO> proto(io);

    feed(io, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nworld");

    EXPECT_GT(step(proto, io), 0u);
    EXPECT_EQ(io.response_count, 1);
    EXPECT_EQ(io.input.size(), 0u);
    ASSERT_TRUE(io.last_response.has_value());
    auto &res = *io.last_response;
    EXPECT_EQ(res.status(), 200);
    EXPECT_EQ(res.body().as<std::string>(), "world");
    EXPECT_EQ(res.header("Content-Type"), "text/plain");
}

TEST(Http1ProtocolFraming, ResponseCloseDelimitedBodyAccumulatesAndFlushesOnEof) {
    ClientFakeIO                             io;
    qb::protocol::http::client<ClientFakeIO> proto(io);

    // No Content-Length, no Transfer-Encoding, body-bearing 200: the body is delimited by the
    // connection close (RFC 9112 §6.3). getMessageSize must NOT frame this as an empty body (the
    // old behaviour, which dropped the payload) — it returns 0 (keep buffering) and flush_eof()
    // delivers the accumulated body when the connection closes.
    feed(io, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nHELLO-CLOSE-DELIMITED-BODY");

    EXPECT_EQ(step(proto, io), 0u); // buffered, not dispatched yet
    EXPECT_EQ(io.response_count, 0);

    proto.flush_eof(); // connection closed -> deliver the body
    EXPECT_EQ(io.response_count, 1);
    ASSERT_TRUE(io.last_response.has_value());
    EXPECT_EQ(io.last_response->status(), 200);
    EXPECT_EQ(io.last_response->body().as<std::string>(), "HELLO-CLOSE-DELIMITED-BODY");

    // Idempotent: a second flush (teardown re-entry) must not re-dispatch.
    proto.flush_eof();
    EXPECT_EQ(io.response_count, 1);
}

TEST(Http1ProtocolFraming, ResponseCloseDelimitedBodyAccumulatesAcrossStreamedFeeds) {
    ClientFakeIO                             io;
    qb::protocol::http::client<ClientFakeIO> proto(io);

    feed(io, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n");
    EXPECT_EQ(step(proto, io), 0u); // headers complete, close-delimited -> accumulate
    feed(io, "part-one;");
    EXPECT_EQ(step(proto, io), 0u);
    feed(io, "part-two");
    EXPECT_EQ(step(proto, io), 0u);
    EXPECT_EQ(io.response_count, 0);

    proto.flush_eof();
    EXPECT_EQ(io.response_count, 1);
    ASSERT_TRUE(io.last_response.has_value());
    EXPECT_EQ(io.last_response->body().as<std::string>(), "part-one;part-two");
}

TEST(Http1ProtocolFraming, ResponseChunkedBodyFramesAndDechunks) {
    ClientFakeIO                             io;
    qb::protocol::http::client<ClientFakeIO> proto(io);

    feed(io, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
             "4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n");

    EXPECT_GT(step(proto, io), 0u);
    EXPECT_EQ(io.response_count, 1);
    ASSERT_TRUE(io.last_response.has_value());
    EXPECT_EQ(io.last_response->body().as<std::string>(), "Wikipedia");
}

TEST(Http1ProtocolFraming, NoContentResponseIgnoresDeclaredContentLength) {
    ClientFakeIO                             io;
    qb::protocol::http::client<ClientFakeIO> proto(io);

    // 204 must carry no body even though a (bogus) Content-Length is present.
    feed(io, "HTTP/1.1 204 No Content\r\nContent-Length: 4\r\n\r\n");

    EXPECT_GT(step(proto, io), 0u);
    EXPECT_EQ(io.response_count, 1);
    ASSERT_TRUE(io.last_response.has_value());
    EXPECT_EQ(io.last_response->status(), 204);
    EXPECT_EQ(io.last_response->body().size(), 0u);
    EXPECT_EQ(io.input.size(), 0u); // framed on the header terminator alone
}

TEST(Http1ProtocolFraming, NotModifiedResponseIgnoresDeclaredContentLength) {
    ClientFakeIO                             io;
    qb::protocol::http::client<ClientFakeIO> proto(io);

    feed(io, "HTTP/1.1 304 Not Modified\r\nContent-Length: 7\r\n\r\n");

    EXPECT_GT(step(proto, io), 0u);
    EXPECT_EQ(io.response_count, 1);
    ASSERT_TRUE(io.last_response.has_value());
    EXPECT_EQ(io.last_response->status(), 304);
    EXPECT_EQ(io.last_response->body().size(), 0u);
}

// The HEAD request path: the response to a HEAD declares a Content-Length but
// carries NO body on the wire. http1_response_body_forbidden() makes
// getMessageSize() frame on the headers alone and ignore the declared length.
TEST(Http1ProtocolFraming, HeadResponseBodyForbiddenFramesOnHeadersOnly) {
    ClientFakeIO io;
    io.body_forbidden = true;
    qb::protocol::http::client<ClientFakeIO> proto(io);

    feed(io, "HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\n");

    const std::size_t sz = step(proto, io);
    EXPECT_GT(sz, 0u);
    EXPECT_EQ(io.response_count, 1);
    EXPECT_EQ(io.input.size(), 0u); // no 42-byte body was awaited
    ASSERT_TRUE(io.last_response.has_value());
    EXPECT_EQ(io.last_response->status(), 200);
    EXPECT_EQ(io.last_response->body().size(), 0u);
}

TEST(Http1ProtocolFraming, ResponseBodySplitAcrossReadsFrames) {
    ClientFakeIO                             io;
    qb::protocol::http::client<ClientFakeIO> proto(io);

    feed(io, "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nfoo");
    EXPECT_EQ(step(proto, io), 0u); // half the body present
    EXPECT_EQ(io.response_count, 0);

    feed(io, "bar");
    EXPECT_GT(step(proto, io), 0u);
    EXPECT_EQ(io.response_count, 1);
    ASSERT_TRUE(io.last_response.has_value());
    EXPECT_EQ(io.last_response->body().as<std::string>(), "foobar");
}

// ===========================================================================
// Serializer round-trip: build -> serialize -> parse through the protocol,
// asserting the parsed message matches the source (real wire fidelity).
// ===========================================================================

TEST(Http1ProtocolFraming, RequestSerializerRoundTripsThroughParser) {
    qb::http::Request request{qb::http::method::POST, {"http://example.test/api/items?id=7"}};
    request.set_header("Host", "example.test");
    request.set_header("Content-Type", "text/plain");
    request.body() = "payload-bytes";

    qb::allocator::pipe<char> wire;
    ASSERT_NO_THROW(wire << request);

    ServerFakeIO                             io;
    qb::protocol::http::server<ServerFakeIO> proto(io);
    feed(io, std::string_view(wire.begin(), wire.size()));

    EXPECT_GT(step(proto, io), 0u);
    ASSERT_TRUE(io.last_request.has_value());
    auto &req = *io.last_request;
    EXPECT_EQ(req.method(), HTTP_POST);
    EXPECT_EQ(req.uri().path(), "/api/items");
    EXPECT_EQ(req.query("id"), "7");
    EXPECT_EQ(req.header("Content-Type"), "text/plain");
    EXPECT_EQ(req.body().as<std::string>(), "payload-bytes");
}

TEST(Http1ProtocolFraming, ResponseSerializerRoundTripsThroughParser) {
    qb::http::Response response;
    response.status() = qb::http::status::CREATED;
    response.set_header("Content-Type", "application/json");
    response.body() = R"({"ok":true})";

    qb::allocator::pipe<char> wire;
    ASSERT_NO_THROW(wire << response);

    ClientFakeIO                             io;
    qb::protocol::http::client<ClientFakeIO> proto(io);
    feed(io, std::string_view(wire.begin(), wire.size()));

    EXPECT_GT(step(proto, io), 0u);
    ASSERT_TRUE(io.last_response.has_value());
    auto &res = *io.last_response;
    EXPECT_EQ(res.status(), 201);
    EXPECT_EQ(res.header("Content-Type"), "application/json");
    EXPECT_EQ(res.body().as<std::string>(), R"({"ok":true})");
}

TEST(Http1ProtocolFraming, ChunkedSerializerRoundTripsThroughParser) {
    // The serializer emits chunked framing; the parser must dechunk back to the
    // original body bytes (end-to-end Transfer-Encoding fidelity).
    qb::http::Request request{qb::http::method::POST, {"http://example.test/stream"}};
    request.set_header("Host", "example.test");
    request.set_header("Transfer-Encoding", "chunked");
    request.body() = "streamed-content";

    qb::allocator::pipe<char> wire;
    ASSERT_NO_THROW(wire << request);
    // Sanity: the serialized form really is chunked, not Content-Length.
    const std::string wire_str(wire.begin(), wire.size());
    ASSERT_NE(wire_str.find("transfer-encoding: chunked\r\n"), std::string::npos);
    ASSERT_EQ(wire_str.find("content-length:"), std::string::npos);

    ServerFakeIO                             io;
    qb::protocol::http::server<ServerFakeIO> proto(io);
    feed(io, wire_str);

    EXPECT_GT(step(proto, io), 0u);
    ASSERT_TRUE(io.last_request.has_value());
    EXPECT_EQ(io.last_request->body().as<std::string>(), "streamed-content");
}

} // namespace

// ===========================================================================
// Header-block parsing must be LINEAR in the header size, not quadratic.
//
// While the header block is incomplete, getMessageSize() used to reset() the parser and re-feed
// it the ENTIRE accumulated buffer on every arrival — so a header block delivered in N segments
// was parsed N times, over a growing prefix each time. The peer chooses the segmentation, and the
// header block can legally reach ~793 KB (99 headers at the configured name/value ceilings), so a
// single well-formed request delivered in 64-byte segments cost 1.5 SECONDS of parsing, ~95 s
// extrapolated to byte-at-a-time. A VirtualCore is single-threaded: that stalls every actor on the
// core. One legal request per connection is a remote CPU denial of service.
//
// The parser's callbacks were already fragmentation-safe (on_header_field / on_header_value append
// and commit a pair exactly once on the field<->value transition; on_url accumulates), so the reset
// was not needed — only its stale rationale comment said otherwise. getMessageSize() now feeds only
// the bytes that arrived since the previous call.
//
// The oracle is llhttp's own consumption, not wall-clock: `total_parsed` sums how many bytes the
// parser was handed across the whole delivery. Linear means it stays within a small constant of the
// header block size; the quadratic shape makes it O(size^2 / segment), which for these numbers is
// four orders of magnitude larger. That is deterministic and cannot flake on a loaded machine.
// ===========================================================================

namespace {

std::string
big_header_block(std::size_t headers, std::size_t value_len) {
    std::string raw = "GET /linear HTTP/1.1\r\nHost: x\r\n";
    for (std::size_t i = 0; i < headers; ++i)
        raw += "X-Pad-" + std::to_string(i) + ": " + std::string(value_len, 'v') + "\r\n";
    raw += "\r\n";
    return raw;
}

/// Exposes the protected parser so the test can observe PARTIAL header state between arrivals —
/// the deterministic signal that separates incremental parsing from reset-and-re-feed.
struct PeekableServer : qb::protocol::http::server<ServerFakeIO> {
    using qb::protocol::http::server<ServerFakeIO>::server;
    [[nodiscard]] const qb::http::Request &
    peek() const noexcept {
        return const_cast<PeekableServer *>(this)->_http_obj.get_parsed_message();
    }
};

} // namespace

TEST(Http1ProtocolFraming, LargeHeaderBlockInSmallSegmentsIsParsedOnce) {
    // 90 headers x 8000 bytes — comfortably inside MAX_HEADERS_COUNT (100) and
    // MAX_HEADER_VALUE_LENGTH (8192), i.e. a request the server must accept.
    const std::string raw = big_header_block(90, 8000);
    ASSERT_GT(raw.size(), std::size_t{700000});

    ServerFakeIO   io;
    PeekableServer proto(io);

    constexpr std::size_t kSegment = 64;

    // --- half the block, one segment at a time -----------------------------------------------
    const std::size_t half = raw.size() / 2;
    for (std::size_t off = 0; off < half; off += kSegment) {
        const auto n = std::min(kSegment, half - off);
        feed(io, std::string_view(raw.data() + off, n));
        ASSERT_EQ(step(proto, io), 0u) << "the header block is not complete yet";
    }

    // THE oracle: parsing is incremental, so roughly half the headers are already committed.
    // Reset-and-re-feed throws this state away on every arrival, leaving it empty — which is
    // exactly the shape whose cost is quadratic.
    EXPECT_GT(proto.peek().headers().size(), std::size_t{10})
        << "the parser was reset between arrivals: the whole buffer is being re-parsed every time, "
           "which is O(n^2) in the header-block size and remotely triggerable";

    // --- the rest ------------------------------------------------------------------------------
    std::size_t framed = 0;
    for (std::size_t off = half; off < raw.size(); off += kSegment) {
        const auto n = std::min(kSegment, raw.size() - off);
        feed(io, std::string_view(raw.data() + off, n));
        framed = step(proto, io);
        if (framed)
            break;
    }

    ASSERT_GT(framed, 0u) << "the request must frame once its header block is complete";
    ASSERT_EQ(io.request_count, 1);
    EXPECT_EQ(io.last_request->uri().path(), "/linear");
    // Every header survived the incremental parse exactly once — the property the old reset() was
    // there to protect, now upheld by the append-based callbacks instead.
    EXPECT_EQ(io.last_request->header("X-Pad-0"), std::string(8000, 'v'));
    EXPECT_EQ(io.last_request->header("X-Pad-89"), std::string(8000, 'v'));
    EXPECT_EQ(io.last_request->headers().find("X-Pad-42")->second.size(), 1u) << "a header must be committed once, not once per re-parse";
}

// ===========================================================================
// The typed Content-Type a dispatched message carries agrees with its raw header on
// EVERY framing path.
//
// The header callbacks fill the raw map; the typed cache (content_type()) was refreshed
// only by the parser's on_message_complete, which runs on the chunked path alone. The
// Content-Length, empty-body, HEAD and close-delimited paths frame in the protocol and
// hand the message over without that callback, so content_type() kept the defaults
// whatever the peer sent (Huly QB-506). The refresh now happens where the header section
// ends, which every path crosses. on_message_complete also re-wrote the header through
// set_content_type(), adding an EMPTY Content-Type to a chunked message that had none.
// ===========================================================================

namespace {

void
expect_typed_content_type(qb::http::Headers const &msg, std::string_view type, std::string_view charset, const char *path) {
    EXPECT_EQ(msg.content_type().type(), type) << path;
    EXPECT_EQ(msg.content_type().charset(), charset) << path;
}

} // namespace

TEST(Http1ProtocolFraming, TypedContentTypeMatchesTheRawHeaderOnEveryFramingPath) {
    const std::string ct    = "Content-Type: application/problem+json; charset=utf-16\r\n";
    const auto        typed = [](qb::http::Headers const &msg, const char *path) {
        EXPECT_EQ(msg.header("Content-Type"), "application/problem+json; charset=utf-16") << path << ": raw header";
        expect_typed_content_type(msg, "application/problem+json", "utf-16", path);
    };

    {
        ServerFakeIO                             io;
        qb::protocol::http::server<ServerFakeIO> proto(io);
        feed(io, "POST /a HTTP/1.1\r\nHost: example.test\r\n" + ct + "Content-Length: 3\r\n\r\nabc");
        ASSERT_GT(step(proto, io), 0u);
        ASSERT_TRUE(io.last_request.has_value());
        typed(*io.last_request, "request, Content-Length");
    }
    {
        ServerFakeIO                             io;
        qb::protocol::http::server<ServerFakeIO> proto(io);
        feed(io, "GET /b HTTP/1.1\r\nHost: example.test\r\n" + ct + "\r\n");
        ASSERT_GT(step(proto, io), 0u);
        ASSERT_TRUE(io.last_request.has_value());
        typed(*io.last_request, "request, no body");
    }
    {
        ServerFakeIO                             io;
        qb::protocol::http::server<ServerFakeIO> proto(io);
        feed(io, "POST /c HTTP/1.1\r\nHost: example.test\r\n" + ct + "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n");
        ASSERT_GT(step(proto, io), 0u);
        ASSERT_TRUE(io.last_request.has_value());
        typed(*io.last_request, "request, chunked (control)");
        EXPECT_EQ(io.last_request->headers().at("content-type").size(), 1u);
    }
    {
        ClientFakeIO                             io;
        qb::protocol::http::client<ClientFakeIO> proto(io);
        feed(io, "HTTP/1.1 200 OK\r\n" + ct + "Content-Length: 2\r\n\r\nok");
        ASSERT_GT(step(proto, io), 0u);
        ASSERT_TRUE(io.last_response.has_value());
        typed(*io.last_response, "response, Content-Length");
    }
    {
        ClientFakeIO io;
        io.body_forbidden = true;
        qb::protocol::http::client<ClientFakeIO> proto(io);
        feed(io, "HTTP/1.1 200 OK\r\n" + ct + "Content-Length: 42\r\n\r\n");
        ASSERT_GT(step(proto, io), 0u);
        ASSERT_TRUE(io.last_response.has_value());
        typed(*io.last_response, "response to HEAD");
    }
    {
        ClientFakeIO                             io;
        qb::protocol::http::client<ClientFakeIO> proto(io);
        feed(io, "HTTP/1.1 200 OK\r\n" + ct + "\r\nclose-delimited");
        ASSERT_EQ(step(proto, io), 0u);
        proto.flush_eof();
        ASSERT_TRUE(io.last_response.has_value());
        typed(*io.last_response, "response, close-delimited");
    }
    {
        ClientFakeIO                             io;
        qb::protocol::http::client<ClientFakeIO> proto(io);
        feed(io, "HTTP/1.1 200 OK\r\n" + ct + "Transfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n");
        ASSERT_GT(step(proto, io), 0u);
        ASSERT_TRUE(io.last_response.has_value());
        typed(*io.last_response, "response, chunked (control)");
    }
}

TEST(Http1ProtocolFraming, ConsecutiveMessagesEachCarryTheirOwnContentType) {
    ServerFakeIO                             io;
    qb::protocol::http::server<ServerFakeIO> proto(io);
    feed(io, "POST /1 HTTP/1.1\r\nHost: example.test\r\nContent-Type: text/csv; charset=iso-8859-1\r\nContent-Length: 1\r\n\r\nx"
             "GET /2 HTTP/1.1\r\nHost: h\r\n\r\n"
             "POST /3 HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n1\r\ny\r\n0\r\n\r\n"
             "POST /4 HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nz\r\n0\r\n\r\n");

    ASSERT_GT(step(proto, io), 0u);
    ASSERT_TRUE(io.last_request.has_value());
    expect_typed_content_type(*io.last_request, "text/csv", "iso-8859-1", "first message");

    ASSERT_GT(step(proto, io), 0u);
    expect_typed_content_type(*io.last_request, qb::http::Headers::default_content_type, qb::http::Headers::default_charset,
                              "second message, no Content-Type: the defaults, nothing left over");
    EXPECT_FALSE(io.last_request->has_header("Content-Type"));

    ASSERT_GT(step(proto, io), 0u);
    expect_typed_content_type(*io.last_request, "application/json", qb::http::Headers::default_charset, "third message, chunked");

    ASSERT_GT(step(proto, io), 0u);
    EXPECT_EQ(io.request_count, 4);
    expect_typed_content_type(*io.last_request, qb::http::Headers::default_content_type, qb::http::Headers::default_charset,
                              "fourth message, chunked without Content-Type");
    EXPECT_FALSE(io.last_request->has_header("Content-Type")) << "a chunked message gained a Content-Type header the peer never sent";
}

// An empty chunked body is framed by its last-chunk alone (RFC 9112 §7.1), so what the
// serializer emits for it must frame on the peer BEFORE the next message on the same
// connection (Huly QB-493): without the last-chunk the peer reads the next message's
// start line as a chunk size and the connection fails.
TEST(Http1ProtocolFraming, EmptyChunkedMessagesFrameBeforeTheNextOne) {
    {
        qb::http::Request empty{qb::http::method::POST, {"http://example.test/empty"}};
        empty.set_header("Host", "example.test");
        empty.set_header("Transfer-Encoding", "chunked");
        qb::http::Request next{qb::http::method::GET, {"http://example.test/next"}};
        next.set_header("Host", "example.test");

        qb::allocator::pipe<char> wire;
        ASSERT_NO_THROW(wire << empty << next);

        ServerFakeIO                             io;
        qb::protocol::http::server<ServerFakeIO> proto(io);
        feed(io, std::string_view(wire.begin(), wire.size()));

        ASSERT_GT(step(proto, io), 0u) << "the empty chunked request never completed";
        ASSERT_TRUE(io.last_request.has_value());
        EXPECT_EQ(io.last_request->uri().path(), "/empty");
        EXPECT_EQ(io.last_request->body().size(), 0u);
        ASSERT_GT(step(proto, io), 0u);
        EXPECT_TRUE(proto.ok());
        EXPECT_EQ(io.request_count, 2);
        EXPECT_EQ(io.last_request->uri().path(), "/next");
        EXPECT_EQ(io.input.size(), 0u);
    }
    {
        qb::http::Response empty;
        empty.status() = qb::http::status::OK;
        empty.set_header("Transfer-Encoding", "chunked");
        qb::http::Response next;
        next.status() = qb::http::status::ACCEPTED;
        next.body()   = "second";

        qb::allocator::pipe<char> wire;
        ASSERT_NO_THROW(wire << empty << next);

        ClientFakeIO                             io;
        qb::protocol::http::client<ClientFakeIO> proto(io);
        feed(io, std::string_view(wire.begin(), wire.size()));

        ASSERT_GT(step(proto, io), 0u) << "the empty chunked response never completed";
        ASSERT_TRUE(io.last_response.has_value());
        EXPECT_EQ(io.last_response->status(), 200);
        EXPECT_EQ(io.last_response->body().size(), 0u);
        ASSERT_GT(step(proto, io), 0u);
        EXPECT_TRUE(proto.ok());
        EXPECT_EQ(io.response_count, 2);
        EXPECT_EQ(io.last_response->status(), 202);
        EXPECT_EQ(io.last_response->body().as<std::string>(), "second");
    }
}

// The other half of the same contract: a body streamed by hand writes the message's HEAD
// (qb::http::MessageHead), then its chunks and the terminating Chunk{}. The peer frames it as
// one message and the next one stays intact.
TEST(Http1ProtocolFraming, AHandStreamedChunkedBodyFramesAfterItsHead) {
    qb::http::Request upload{qb::http::method::POST, {"http://example.test/stream"}};
    upload.set_header("Host", "example.test");
    upload.set_header("Transfer-Encoding", "chunked");
    qb::http::Request next{qb::http::method::GET, {"http://example.test/after"}};
    next.set_header("Host", "example.test");

    qb::allocator::pipe<char> wire;
    wire << qb::http::MessageHead{upload};
    wire << qb::http::Chunk("part-1|", 7) << qb::http::Chunk("part-2", 6) << qb::http::Chunk();
    wire << next;

    ServerFakeIO                             io;
    qb::protocol::http::server<ServerFakeIO> proto(io);
    feed(io, std::string_view(wire.begin(), wire.size()));

    ASSERT_GT(step(proto, io), 0u);
    ASSERT_TRUE(io.last_request.has_value());
    EXPECT_EQ(io.last_request->uri().path(), "/stream");
    EXPECT_EQ(io.last_request->body().as<std::string>(), "part-1|part-2");
    ASSERT_GT(step(proto, io), 0u);
    EXPECT_TRUE(proto.ok());
    EXPECT_EQ(io.request_count, 2);
    EXPECT_EQ(io.last_request->uri().path(), "/after");
}

// ===========================================================================
// Chunked trailer sections (Huly QB-1067)
//
// The parser stored a field when the NEXT field began or when the header section ended; a trailer
// section has neither after its last field, so the last trailer field was dropped -- the only one,
// for a one-field trailer. Received trailer fields reach the message the way HTTP/2 and HTTP/3
// surface theirs: through the ordinary header API (readme 19). A field a trailer section must not
// carry -- framing, connection management, routing -- refuses the message, as HTTP/2 and HTTP/3
// refuse their stream: merged, a trailer `Content-Length` would sit beside the chunked framing.
// ===========================================================================

namespace {

constexpr std::string_view kTrailedRequest = "POST /up HTTP/1.1\r\nHost: x\r\nX-Empty-Head:\r\nTransfer-Encoding: chunked\r\n"
                                             "Trailer: X-Checksum, X-Note, X-Count\r\n\r\n"
                                             "5\r\nhello\r\n0\r\n"
                                             "X-Checksum: abc\r\nX-Note:\r\nX-Count: 2\r\n\r\n";

} // namespace

TEST(Http1ProtocolFraming, EveryChunkedTrailerFieldReachesTheMessage) {
    ServerFakeIO                             io;
    qb::protocol::http::server<ServerFakeIO> proto(io);
    feed(io, kTrailedRequest);
    feed(io, "GET /next HTTP/1.1\r\nHost: x\r\n\r\n");

    ASSERT_GT(step(proto, io), 0u);
    ASSERT_TRUE(proto.ok());
    ASSERT_EQ(io.request_count, 1);
    EXPECT_EQ(io.last_request->body().as<std::string>(), "hello");
    EXPECT_EQ(io.last_request->header("X-Checksum"), "abc");
    EXPECT_EQ(io.last_request->header("X-Count"), "2") << "the last trailer field must not be dropped";
    // An empty value is a value: the field is there, empty, and the next name stays its own.
    EXPECT_TRUE(io.last_request->has_header("X-Note"));
    EXPECT_EQ(io.last_request->header("X-Note"), "");
    EXPECT_TRUE(io.last_request->has_header("X-Empty-Head"));
    EXPECT_EQ(io.last_request->header("Transfer-Encoding"), "chunked");
    // The trailer section is the message's trailers(), apart from its header section (Huly QB-1073);
    // the header fields above keep it too, for 3.x source compatibility.
    const auto &trailers = io.last_request->trailers();
    EXPECT_EQ(trailers.header_count(), 3u);
    EXPECT_EQ(trailers.header("X-Checksum"), "abc");
    EXPECT_EQ(trailers.header("x-count"), "2");
    EXPECT_TRUE(trailers.has_header("X-Note"));
    EXPECT_FALSE(trailers.has_header("X-Empty-Head")) << "a header-section field is not a trailer field";
    EXPECT_FALSE(trailers.has_header("Trailer"));
    EXPECT_FALSE(trailers.has_header("Host"));

    // The next message starts clean: no trailer field of the previous one leaks into it.
    ASSERT_GT(step(proto, io), 0u);
    ASSERT_EQ(io.request_count, 2);
    EXPECT_EQ(io.last_request->uri().path(), "/next");
    EXPECT_FALSE(io.last_request->has_header("X-Count"));
    EXPECT_FALSE(io.last_request->has_header("X-Checksum"));
    EXPECT_FALSE(io.last_request->has_trailers());

    // A response's trailer section, on the client side, alike -- a one-field one included.
    ClientFakeIO                             cio;
    qb::protocol::http::client<ClientFakeIO> cproto(cio);
    feed(cio, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: Server-Timing\r\n\r\n"
              "4\r\nWiki\r\n0\r\nServer-Timing: db;dur=53\r\n\r\n");
    ASSERT_GT(step(cproto, cio), 0u);
    ASSERT_TRUE(cproto.ok());
    ASSERT_EQ(cio.response_count, 1);
    EXPECT_EQ(cio.last_response->body().as<std::string>(), "Wiki");
    EXPECT_EQ(cio.last_response->header("Server-Timing"), "db;dur=53");
    EXPECT_EQ(cio.last_response->trailers().header_count(), 1u);
    EXPECT_EQ(cio.last_response->trailers().header("Server-Timing"), "db;dur=53");
}

// Every field of the one trailer list HTTP/1.1, HTTP/2 and HTTP/3 share
// (qb::http::detail::is_forbidden_trailer_field) refuses the message -- `HTTP2-Settings` included,
// which HTTP/2 refused and HTTP/1.1 accepted (Huly QB-1073).
TEST(Http1ProtocolFraming, ATrailerFieldThatFramesOrRoutesRefusesTheMessage) {
    for (const char *field :
         {"Content-Length: 5", "Transfer-Encoding: chunked", "Trailer: X-A", "Host: elsewhere.test", "Connection: close", "TE: trailers",
          "Upgrade: h2c", "Keep-Alive: timeout=5", "Proxy-Connection: close", "Proxy-Authenticate: Basic",
          "Proxy-Authorization: Basic eA==", "HTTP2-Settings: AAMAAABk"}) {
        // First and last in its trailer section, so both storing paths are covered.
        for (const bool last : {true, false}) {
            ServerFakeIO                             io;
            qb::protocol::http::server<ServerFakeIO> proto(io);
            std::string                              raw = "POST /up HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"
                                                           "5\r\nhello\r\n0\r\n";
            raw += field;
            raw += "\r\n";
            if (!last)
                raw += "X-After: 1\r\n";
            raw += "\r\n";
            feed(io, raw);
            (void) step(proto, io);
            EXPECT_FALSE(proto.ok()) << field << (last ? " (last)" : " (not last)");
            EXPECT_EQ(io.request_count, 0) << field << (last ? " (last)" : " (not last)") << ": the message must not be dispatched";
        }
    }

    // An ordinary field is not refused, whatever its name looks like.
    ServerFakeIO                             io;
    qb::protocol::http::server<ServerFakeIO> proto(io);
    feed(io, "POST /up HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Content-Length-Hint: 5\r\n\r\n");
    ASSERT_GT(step(proto, io), 0u);
    EXPECT_TRUE(proto.ok());
    EXPECT_EQ(io.last_request->header("X-Content-Length-Hint"), "5");
}

TEST(Http1ProtocolFraming, AnnouncedTrailerFieldsRoundTripThroughTheTrailerSection) {
    qb::http::Request request{qb::http::method::POST, {"http://example.test/up"}};
    request.set_header("Host", "example.test");
    request.set_header("Transfer-Encoding", "chunked");
    request.set_header("Trailer", "X-Checksum");
    request.set_header("X-Checksum", "abc");
    request.body() = "hello";

    qb::allocator::pipe<char> wire;
    ASSERT_NO_THROW(wire << request);
    const std::string raw{wire.begin(), wire.size()};
    const auto        head_end = raw.find("\r\n\r\n");
    ASSERT_NE(head_end, std::string::npos);
    EXPECT_EQ(raw.substr(0, head_end).find("x-checksum:"), std::string::npos) << "an announced field leaves the header section: " << raw;

    ServerFakeIO                             io;
    qb::protocol::http::server<ServerFakeIO> proto(io);
    feed(io, raw);
    ASSERT_GT(step(proto, io), 0u);
    ASSERT_TRUE(proto.ok());
    EXPECT_EQ(io.last_request->body().as<std::string>(), "hello");
    EXPECT_EQ(io.last_request->header("X-Checksum"), "abc");
    EXPECT_EQ(io.last_request->trailers().header("X-Checksum"), "abc") << "an announced field arrives as a trailer field";
}

// What a chunked message carries in its trailers() is what the peer's parser finds in its own:
// sent after the last chunk, announced by a `Trailer` field the message did not write, an empty
// body included (Huly QB-1073).
TEST(Http1ProtocolFraming, TrailersContainerRoundTripsThroughAChunkedMessage) {
    for (const std::string body : {"hello", ""}) {
        qb::http::Response response;
        response.status() = qb::http::status::OK;
        response.set_header("Transfer-Encoding", "chunked");
        response.body() = body;
        response.trailers().set_header("Server-Timing", "db;dur=53");
        response.trailers().add_header("X-Sum", "a");
        response.trailers().add_header("X-Sum", "b");

        qb::allocator::pipe<char> wire;
        ASSERT_NO_THROW(wire << response);
        const std::string raw{wire.begin(), wire.size()};

        ClientFakeIO                             cio;
        qb::protocol::http::client<ClientFakeIO> cproto(cio);
        feed(cio, raw);
        ASSERT_GT(step(cproto, cio), 0u) << raw;
        ASSERT_TRUE(cproto.ok()) << raw;
        ASSERT_EQ(cio.response_count, 1);
        const auto &received = *cio.last_response;
        EXPECT_EQ(received.body().as<std::string>(), body);
        EXPECT_EQ(received.trailers().header_count(), 2u) << raw;
        EXPECT_EQ(received.trailers().header("server-timing"), "db;dur=53");
        ASSERT_EQ(received.trailers().headers().at("x-sum").size(), 2u);
        EXPECT_EQ(received.trailers().header("x-sum", 1), "b");
        EXPECT_FALSE(received.trailers().has_header("Trailer")) << "the announcement is a header field";
        EXPECT_TRUE(received.has_header("Trailer"));
    }
}

// ===========================================================================
// A request over the server's body cap is ANSWERED, not dropped (Huly QB-168).
//
// The cap used to be the constant protocol_limits::MAX_BODY_SIZE, and a request over it failed the
// parse, which invalidated the protocol: the connection closed with no response at all. The protocol
// now reads the cap from its io when a request begins (`http_request_limits()`, the server's
// `set_request_limits` / `set_max_body_size`) and hands a refusal to the io (`http1_refuse_request(413)`), which answers it
// and closes; the bytes that follow are dropped. An io without the hook keeps the old contract.
// ===========================================================================

namespace {

/// The server session's two hooks, observable: the limits it reports, the refusals it is handed.
struct RefusingServerFakeIO {
    using base_io_t = RefusingServerFakeIO;

    qb::allocator::pipe<char>        input;
    qb::http::request_limits         limits;
    int                              request_count = 0;
    std::optional<qb::http::Request> last_request;
    std::vector<int>                 refusals;

    qb::allocator::pipe<char> &
    in() noexcept {
        return input;
    }

    [[nodiscard]] qb::http::request_limits const &
    http_request_limits() const noexcept {
        return limits;
    }

    void
    http1_refuse_request(qb::http::Status status) noexcept {
        refusals.push_back(status.code());
    }

    void
    on(qb::http::Request &&request) {
        ++request_count;
        last_request = std::move(request);
    }
};

} // namespace

// The default cap, a declared length one byte over it: refused at the end of the header section,
// before a body byte is read, with 413 -- and the protocol stays valid, so the session can answer.
TEST(Http1ProtocolFraming, AContentLengthOverTheCapIsRefusedWith413BeforeTheBody) {
    RefusingServerFakeIO                             io;
    qb::protocol::http::server<RefusingServerFakeIO> proto(io);

    feed(io, "POST /upload HTTP/1.1\r\nHost: h\r\nContent-Length: " + std::to_string(qb::http::protocol_limits::MAX_BODY_SIZE + 1)
                 + "\r\n\r\nfirst body bytes");

    EXPECT_EQ(step(proto, io), 0u);
    EXPECT_EQ(io.request_count, 0) << "a refused request is never dispatched";
    ASSERT_EQ(io.refusals.size(), 1u) << "the request must be handed to the io for an answer, not dropped";
    EXPECT_EQ(io.refusals.front(), 413);
    EXPECT_TRUE(proto.ok()) << "the io answers before the connection ends: the protocol must stay valid";
    EXPECT_EQ(io.input.size(), 0u) << "what followed the refused header section is dropped";
}

// A request target that names no resource is answered 400 (Huly QB-1177): one the reader refuses (`/a^b`, `*` for
// GET) and one llhttp refuses itself (`?x`, HPE_INVALID_URL). A request malformed elsewhere -- its version, a field
// line, its method -- is answered 400 as well since QB-1248 (piece 11, below), the protocol kept for the answer.
TEST(Http1ProtocolFraming, ATargetThatNamesNoResourceIsRefusedWith400AsIsAnyMalformedRequest) {
    for (const char *target : {"/a^b", "*", "?x"}) {
        RefusingServerFakeIO                             io;
        qb::protocol::http::server<RefusingServerFakeIO> proto(io);
        feed(io, std::string("GET ") + target + " HTTP/1.1\r\nHost: h\r\n\r\n");
        EXPECT_EQ(step(proto, io), 0u) << target;
        EXPECT_EQ(io.request_count, 0) << target;
        EXPECT_EQ(io.refusals, std::vector<int>{400}) << target;
        EXPECT_TRUE(proto.ok()) << target << ": the io answers before the connection ends";
    }
    for (const char *malformed :
         {"GET /x HTTP/9.9\r\nHost: h\r\n\r\n", "POST /x HTTP/1.1\r\nHost: h\r\nX y: 1\r\n\r\n", "G@T /x HTTP/1.1\r\nHost: h\r\n\r\n"}) {
        RefusingServerFakeIO                             io;
        qb::protocol::http::server<RefusingServerFakeIO> proto(io);
        feed(io, malformed);
        (void) step(proto, io);
        EXPECT_EQ(io.refusals, std::vector<int>{400}) << malformed << ": a malformed request is answered (QB-1248)";
        EXPECT_TRUE(proto.ok()) << malformed;
    }
}

// For each byte, `GET /a<byte>b` is dispatched, with the path as it was sent, exactly when the byte may stand in a
// request path -- RFC 3986's path bytes and `[`, `]`, `|`, which a browser sends unencoded (Huly QB-1187) -- or begins
// the query. Any other byte is refused with 400, by the target reader or by llhttp; so are two that end what they
// interrupt -- a space, which ends the target and leaves `b` where the version belongs, and LF, which ends the line --
// whose request is malformed, and was never answered until QB-1248 (piece 11).
TEST(Http1ProtocolFraming, ARequestPathIsDispatchedExactlyWhenItsBytesMayStandInOne) {
    constexpr std::string_view path_bytes = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~!$&'()*+,;=:@%/[]|";
    for (int c = 0; c < 256; ++c) {
        std::string const                                path     = std::string{"/a"} + static_cast<char>(c) + "b";
        bool const                                       accepted = path_bytes.find(static_cast<char>(c)) != std::string_view::npos || c == '?';
        bool const                                       ends_line = c == ' ' || c == '\n';
        RefusingServerFakeIO                             io;
        qb::protocol::http::server<RefusingServerFakeIO> proto(io);
        feed(io, "GET " + path + " HTTP/1.1\r\nHost: h\r\n\r\n");
        (void) step(proto, io);
        EXPECT_EQ(io.request_count, accepted ? 1 : 0) << "byte " << c;
        if (accepted) {
            ASSERT_TRUE(io.last_request.has_value()) << "byte " << c;
            EXPECT_EQ(io.last_request->uri().path(), c == '?' ? std::string{"/a"} : path) << "byte " << c;
            EXPECT_TRUE(io.refusals.empty()) << "byte " << c;
        } else if (ends_line) { // malformed: answered 400 as well (QB-1248)
            EXPECT_EQ(io.refusals, std::vector<int>{400}) << "byte " << c;
            EXPECT_TRUE(proto.ok()) << "byte " << c;
        } else {
            EXPECT_EQ(io.refusals, std::vector<int>{400}) << "byte " << c;
        }
    }
}

// A request whose Host field names no authority -- none on HTTP/1.1, two field lines, a value that is no host and
// port -- is handed to the io for a 400 once its header section has ended (Huly QB-1186); HTTP/1.0 may send none.
TEST(Http1ProtocolFraming, AHostFieldThatNamesNoAuthorityIsRefusedWith400) {
    for (const char *head :
         {"GET /x HTTP/1.1\r\n\r\n", "GET /x HTTP/1.1\r\nHost: h\r\nHOST: h\r\n\r\n", "GET /x HTTP/1.0\r\nHost: h\r\nHost: i\r\n\r\n",
          "GET /x HTTP/1.1\r\nHost: h/x\r\n\r\n"}) {
        RefusingServerFakeIO                             io;
        qb::protocol::http::server<RefusingServerFakeIO> proto(io);
        feed(io, head);
        EXPECT_EQ(step(proto, io), 0u) << head;
        EXPECT_EQ(io.request_count, 0) << head;
        EXPECT_EQ(io.refusals, std::vector<int>{400}) << head;
        EXPECT_TRUE(proto.ok()) << head << ": the io answers before the connection ends";
    }
    RefusingServerFakeIO                             io;
    qb::protocol::http::server<RefusingServerFakeIO> proto(io);
    feed(io, "GET /x HTTP/1.0\r\n\r\n");
    EXPECT_GT(step(proto, io), 0u);
    EXPECT_EQ(io.request_count, 1);
    EXPECT_TRUE(io.refusals.empty());
}

// An HTTP/0.9 request -- a request line with no version, which llhttp reads with the field lines that follow it, or
// the version HTTP/0.9 written out -- is refused with 505, the answer to a major version the server does not support
// (RFC 9110 §15.6.6), once its header section has ended. It was dispatched: the Host rule exempts a version below
// 1.1, so `GET /admin` reached its route with no Host field and no version at all.
TEST(Http1ProtocolFraming, AnHttp09RequestIsRefusedWith505) {
    for (const char *head : {"GET /\r\n\r\n", "GET /admin\r\nX-A: b\r\n\r\n", "GET /admin HTTP/0.9\r\nHost: h\r\n\r\n"}) {
        RefusingServerFakeIO                             io;
        qb::protocol::http::server<RefusingServerFakeIO> proto(io);
        feed(io, head);
        EXPECT_EQ(step(proto, io), 0u) << head;
        EXPECT_EQ(io.request_count, 0) << head;
        EXPECT_EQ(io.refusals, std::vector<int>{505}) << head;
        EXPECT_TRUE(proto.ok()) << head << ": the io answers before the connection ends";
    }
}

// So is a request line of HTTP/2.0, the one other version llhttp reads: HTTP/2 is no text protocol, and the server
// read the request as HTTP/1.1 -- dispatched with its Host, or refused 400 for having none, its body read as HTTP/1.1
// frames it. Refused with 505 before the Host rule and before a body byte.
TEST(Http1ProtocolFraming, ARequestLineOfHttp20IsRefusedWith505) {
    for (const char *head :
         {"GET / HTTP/2.0\r\nHost: h\r\n\r\n", "GET /admin HTTP/2.0\r\n\r\n", "POST /x HTTP/2.0\r\nHost: h\r\nContent-Length: 3\r\n\r\nabc"}) {
        RefusingServerFakeIO                             io;
        qb::protocol::http::server<RefusingServerFakeIO> proto(io);
        feed(io, head);
        EXPECT_EQ(step(proto, io), 0u) << head;
        EXPECT_EQ(io.request_count, 0) << head;
        EXPECT_EQ(io.refusals, std::vector<int>{505}) << head;
        EXPECT_TRUE(proto.ok()) << head << ": the io answers before the connection ends";
    }
}

// The two ways an HTTP/2 client meets a server over cleartext, neither of which qbm-http speaks -- its HTTP/2 is TLS
// and ALPN only -- keep their HTTP/1.1 answers. The prior-knowledge connection preface (RFC 9113 §3.3) names the target
// `*` for the method PRI: refused 400 as a target that names no resource, before its version is read, and the frames
// after it are dropped with the connection. A preface whose target names a resource passes that check, and llhttp stops
// at its `SM` line, before any field: 400 too (Huly QB-1248) -- it was closed with no answer. An `Upgrade: h2c` request
// (RFC 7540 §3.2) is an HTTP/1.1 request: served as one, the upgrade left to the application, and the connection keeps
// reading HTTP/1.1.
TEST(Http1ProtocolFraming, AnHttp2ClientOverCleartextKeepsItsHttp11Answers) {
    for (const std::string_view preface :
         {"PRI /x HTTP/2.0\r\n\r\nSM\r\n\r\n", "PRI /x HTTP/2.0\r\n\r\nSM\r\n\r\nGET /y HTTP/1.1\r\nHost: h\r\n\r\n"}) {
        RefusingServerFakeIO                             io;
        qb::protocol::http::server<RefusingServerFakeIO> proto(io);
        feed(io, preface);
        EXPECT_EQ(step(proto, io), 0u) << preface;
        EXPECT_EQ(io.request_count, 0) << preface;
        EXPECT_EQ(io.refusals, std::vector<int>{400}) << preface << ": a preface whose target names a resource had no answer";
        EXPECT_TRUE(proto.ok()) << preface << ": the io answers before the connection ends";
        EXPECT_EQ(io.input.size(), 0u) << preface << ": what follows the preface is dropped";
    }
    {
        RefusingServerFakeIO                             io;
        qb::protocol::http::server<RefusingServerFakeIO> proto(io);
        feed(io, std::string_view{"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00", 33});
        EXPECT_EQ(step(proto, io), 0u);
        EXPECT_EQ(io.request_count, 0);
        EXPECT_EQ(io.refusals, std::vector<int>{400});
        EXPECT_TRUE(proto.ok()) << "the io answers before the connection ends";
        EXPECT_EQ(io.input.size(), 0u) << "the frames after the preface are dropped";
    }
    RefusingServerFakeIO                             io;
    qb::protocol::http::server<RefusingServerFakeIO> proto(io);
    feed(io, "GET /x HTTP/1.1\r\nHost: h\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n\r\n"
             "GET /y HTTP/1.1\r\nHost: h\r\n\r\n");
    EXPECT_GT(step(proto, io), 0u);
    ASSERT_EQ(io.request_count, 1);
    EXPECT_EQ(io.last_request->uri().path(), "/x");
    EXPECT_EQ(io.last_request->major_version, 1);
    EXPECT_EQ(io.last_request->minor_version, 1);
    EXPECT_TRUE(io.last_request->upgrade);
    EXPECT_EQ(io.last_request->header("Upgrade"), "h2c");
    EXPECT_GT(step(proto, io), 0u);
    ASSERT_EQ(io.request_count, 2);
    EXPECT_EQ(io.last_request->uri().path(), "/y");
    EXPECT_TRUE(io.refusals.empty());
    EXPECT_TRUE(proto.ok());
}

// A field line's value excludes the whitespace around it (RFC 9112 §5): llhttp drops the run before it, the parser
// the run after it -- a field followed by another, the last field of the header section, a trailer field alike.
TEST(Http1ProtocolFraming, AFieldValueEndsAtItsLastOctetThatIsNoWhitespace) {
    ServerFakeIO                             io;
    qb::protocol::http::server<ServerFakeIO> proto(io);
    feed(io, "POST /up HTTP/1.1\r\nHost: example.test \t\r\nX-Inner: \t a  b \t \r\nTransfer-Encoding: chunked\r\nX-Last: c\t \r\n\r\n"
             "3\r\nabc\r\n0\r\nX-Trailer: t \t\r\n\r\n");
    EXPECT_GT(step(proto, io), 0u);
    ASSERT_EQ(io.request_count, 1);
    auto const &request = *io.last_request;
    EXPECT_EQ(request.header("Host"), "example.test");
    EXPECT_EQ(request.header("X-Inner"), "a  b") << "the whitespace inside a value is part of it";
    EXPECT_EQ(request.header("X-Last"), "c");
    EXPECT_EQ(request.trailers().header("X-Trailer"), "t");
    EXPECT_EQ(request.body().as<std::string>(), "abc");
}

// The server's own cap, read live: a request AT it passes, one byte over is refused -- the declared
// length and the bytes a chunked body delivers alike -- and a new value applies to the next request.
TEST(Http1ProtocolFraming, TheServerCapIsReadWhenEachRequestBegins) {
    RefusingServerFakeIO                             io;
    qb::protocol::http::server<RefusingServerFakeIO> proto(io);
    io.limits.max_body_size = 16;

    feed(io, "POST /a HTTP/1.1\r\nHost: example.test\r\nContent-Length: 16\r\n\r\n0123456789abcdef");
    EXPECT_GT(step(proto, io), 0u);
    ASSERT_EQ(io.request_count, 1) << "a body exactly at the cap is accepted";
    EXPECT_EQ(io.last_request->body().as<std::string>(), "0123456789abcdef");

    io.limits.max_body_size = 8; // the server lowers it between two requests
    feed(io, "POST /b HTTP/1.1\r\nHost: example.test\r\nContent-Length: 9\r\n\r\n012345678");
    EXPECT_EQ(step(proto, io), 0u);
    EXPECT_EQ(io.request_count, 1);
    ASSERT_EQ(io.refusals, std::vector<int>{413}) << "the next request is judged under the new cap";
    EXPECT_TRUE(proto.ok());

    // Everything after the refusal is dropped, a complete valid request included: the connection
    // has lost its framing (the refused body was never read) and ends with the answer.
    feed(io, "GET /c HTTP/1.1\r\nHost: h\r\n\r\n");
    EXPECT_EQ(step(proto, io), 0u);
    EXPECT_EQ(io.request_count, 1);
    EXPECT_EQ(io.refusals.size(), 1u);
    EXPECT_EQ(io.input.size(), 0u);
}

TEST(Http1ProtocolFraming, AChunkedBodyPassingTheCapIsRefusedWith413) {
    RefusingServerFakeIO                             io;
    qb::protocol::http::server<RefusingServerFakeIO> proto(io);
    io.limits.max_body_size = 8;

    feed(io, "POST /up HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n8\r\n01234567\r\n0\r\n\r\n");
    EXPECT_GT(step(proto, io), 0u);
    ASSERT_EQ(io.request_count, 1) << "a chunked body exactly at the cap is accepted";
    EXPECT_EQ(io.last_request->body().as<std::string>(), "01234567");

    feed(io, "POST /up HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n01234\r\n");
    EXPECT_EQ(step(proto, io), 0u);
    EXPECT_TRUE(io.refusals.empty()) << "5 bytes of 8: not yet";
    feed(io, "4\r\n5678\r\n");
    EXPECT_EQ(step(proto, io), 0u);
    ASSERT_EQ(io.refusals, std::vector<int>{413}) << "the ninth byte passes the cap";
    EXPECT_EQ(io.request_count, 1);
    EXPECT_TRUE(proto.ok());
}

// 0 means no cap of the protocol's own: a length past the default constant is framed normally.
TEST(Http1ProtocolFraming, AZeroCapLeavesTheBodyUnbounded) {
    RefusingServerFakeIO                             io;
    qb::protocol::http::server<RefusingServerFakeIO> proto(io);
    io.limits.max_body_size = 0;

    feed(io, "POST /big HTTP/1.1\r\nHost: example.test\r\nContent-Length: " + std::to_string(qb::http::protocol_limits::MAX_BODY_SIZE + 1)
                 + "\r\n\r\nxyz");
    EXPECT_EQ(step(proto, io), 0u) << "the body is still arriving";
    EXPECT_TRUE(io.refusals.empty());
    EXPECT_TRUE(proto.ok());
}

// An io that cannot answer (no http1_refuse_request) keeps the contract it had: the protocol is
// invalidated and the connection closes.
TEST(Http1ProtocolFraming, AnIoThatCannotAnswerStillClosesOnAnOversizedRequest) {
    ServerFakeIO                             io;
    qb::protocol::http::server<ServerFakeIO> proto(io);

    feed(io, "POST /upload HTTP/1.1\r\nHost: example.test\r\nContent-Length: " + std::to_string(qb::http::protocol_limits::MAX_BODY_SIZE + 1)
                 + "\r\n\r\n");
    EXPECT_EQ(proto.getMessageSize(), 0u);
    EXPECT_FALSE(proto.ok());
    EXPECT_EQ(io.request_count, 0);
}

// ===========================================================================
// The server's request limits (Huly QB-94), each in both polarities: a request exactly at a limit is
// served, one byte (or one field) over is handed to the io for its answer -- 414 for the target, 431
// for a field name, a field value or a section's field count, 413 for a chunk. They used to be
// constants, and a breach closed the connection with no answer. A trailer section counts its fields on
// its own, as HTTP/2 and HTTP/3 count theirs; 0 means no limit of that kind.
// ===========================================================================

namespace {

/// What one exchange under @p limits produced: the requests dispatched, the refusals handed to the io.
struct LimitOutcome {
    int              requests = 0;
    std::vector<int> refusals;
    bool             ok = true;
};

LimitOutcome
serve_under(qb::http::request_limits const &limits, std::string const &wire) {
    RefusingServerFakeIO                             io;
    qb::protocol::http::server<RefusingServerFakeIO> proto(io);
    io.limits = limits;
    feed(io, wire);
    while (step(proto, io) > 0) {
    }
    return {io.request_count, io.refusals, proto.ok()};
}

std::string
get_request(std::string const &target, std::string const &fields = "") {
    return "GET " + target + " HTTP/1.1\r\nHost: h\r\n" + fields + "\r\n";
}

} // namespace

TEST(Http1ProtocolFraming, TheTargetLimitIsAnswered414) {
    qb::http::request_limits limits;
    limits.max_url_length = 16;

    const auto at = serve_under(limits, get_request("/" + std::string(15, 'a')));
    EXPECT_EQ(at.requests, 1) << "a target of exactly 16 bytes is served";
    EXPECT_TRUE(at.refusals.empty());

    const auto over = serve_under(limits, get_request("/" + std::string(16, 'a')));
    EXPECT_EQ(over.requests, 0);
    EXPECT_EQ(over.refusals, std::vector<int>{414});
    EXPECT_TRUE(over.ok) << "the io answers before the connection ends";
}

TEST(Http1ProtocolFraming, TheFieldNameLimitIsAnswered431) {
    qb::http::request_limits limits;
    limits.max_header_name_length = 8;

    const auto at = serve_under(limits, get_request("/", "x-abcdef: v\r\n"));
    EXPECT_EQ(at.requests, 1) << "a name of exactly 8 bytes is served";
    EXPECT_TRUE(at.refusals.empty());

    const auto over = serve_under(limits, get_request("/", "x-abcdefg: v\r\n"));
    EXPECT_EQ(over.requests, 0);
    EXPECT_EQ(over.refusals, std::vector<int>{431});
}

TEST(Http1ProtocolFraming, TheFieldValueLimitIsAnswered431) {
    qb::http::request_limits limits;
    limits.max_header_value_length = 8;

    const auto at = serve_under(limits, get_request("/", "x-v: 12345678\r\n"));
    EXPECT_EQ(at.requests, 1) << "a value of exactly 8 bytes is served";
    EXPECT_TRUE(at.refusals.empty());

    const auto over = serve_under(limits, get_request("/", "x-v: 123456789\r\n"));
    EXPECT_EQ(over.requests, 0);
    EXPECT_EQ(over.refusals, std::vector<int>{431});

    // The last field of the section is judged at its end, not only when the next one begins.
    const auto last = serve_under(limits, "GET / HTTP/1.1\r\nHost: example.test\r\nx-v: 123456789\r\n\r\n");
    EXPECT_EQ(last.refusals, std::vector<int>{431});
}

TEST(Http1ProtocolFraming, TheFieldCountLimitIsAnswered431) {
    qb::http::request_limits limits;
    limits.max_headers_count = 3;

    const auto at = serve_under(limits, get_request("/", "a: 1\r\nb: 2\r\n")); // Host, a, b
    EXPECT_EQ(at.requests, 1) << "exactly 3 fields are served";
    EXPECT_TRUE(at.refusals.empty());

    const auto over = serve_under(limits, get_request("/", "a: 1\r\nb: 2\r\nc: 3\r\n"));
    EXPECT_EQ(over.requests, 0);
    EXPECT_EQ(over.refusals, std::vector<int>{431});
}

TEST(Http1ProtocolFraming, TheChunkLimitIsAnswered413) {
    qb::http::request_limits limits;
    limits.max_chunk_size = 8;

    const auto at =
        serve_under(limits, "POST /up HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n8\r\n01234567\r\n0\r\n\r\n");
    EXPECT_EQ(at.requests, 1) << "a chunk of exactly 8 bytes is served";
    EXPECT_TRUE(at.refusals.empty());

    const auto over =
        serve_under(limits, "POST /up HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n9\r\n012345678\r\n0\r\n\r\n");
    EXPECT_EQ(over.requests, 0);
    EXPECT_EQ(over.refusals, std::vector<int>{413});
}

// A trailer section is a section of its own: its field count starts again, its fields are held to the same
// name and value limits, and a breach there is answered 431 too.
TEST(Http1ProtocolFraming, ATrailerSectionIsHeldToTheFieldLimitsOnItsOwn) {
    qb::http::request_limits limits;
    limits.max_headers_count       = 2;
    limits.max_header_value_length = 8;
    const std::string head         = "POST /up HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n"; // 2 fields

    const auto at = serve_under(limits, head + "x-a: 1\r\nx-b: 12345678\r\n\r\n");
    EXPECT_EQ(at.requests, 1) << "2 header fields, then 2 trailer fields: each section within its limit";
    EXPECT_TRUE(at.refusals.empty());

    const auto count_over = serve_under(limits, head + "x-a: 1\r\nx-b: 2\r\nx-c: 3\r\n\r\n");
    EXPECT_EQ(count_over.requests, 0);
    EXPECT_EQ(count_over.refusals, std::vector<int>{431});

    const auto value_over = serve_under(limits, head + "x-a: 123456789\r\n\r\n");
    EXPECT_EQ(value_over.requests, 0);
    EXPECT_EQ(value_over.refusals, std::vector<int>{431});
}

// 0 means no limit of that kind: a target and a value past the default constants are served.
TEST(Http1ProtocolFraming, ZeroRequestLimitsMeanNone) {
    qb::http::request_limits limits{0, 0, 0, 0, 0, 0};

    const auto out =
        serve_under(limits, get_request("/" + std::string(qb::http::protocol_limits::MAX_URL_LENGTH, 'u'),
                                        "x-v: " + std::string(qb::http::protocol_limits::MAX_HEADER_VALUE_LENGTH + 1, 'v') + "\r\n"));
    EXPECT_EQ(out.requests, 1);
    EXPECT_TRUE(out.refusals.empty());
}

// The defaults are the constants: a server that never set its limits answers a target one byte past
// MAX_URL_LENGTH with 414 (it used to close with no answer).
TEST(Http1ProtocolFraming, TheDefaultLimitsAreTheConstants) {
    const auto at = serve_under({}, get_request("/" + std::string(qb::http::protocol_limits::MAX_URL_LENGTH - 1, 'u')));
    EXPECT_EQ(at.requests, 1);
    const auto over = serve_under({}, get_request("/" + std::string(qb::http::protocol_limits::MAX_URL_LENGTH, 'u')));
    EXPECT_EQ(over.refusals, std::vector<int>{414});
}

// ===========================================================================
// A response to HEAD declares the length a GET's would have and carries no body (RFC 9110 §9.3.2), so a declared length
// past the body limit is no refusal (Huly QB-1248). The parser refused it at the end of the header section, before the
// protocol asked whether a body may follow (http1_response_body_forbidden()): the response to HEAD failed, and the
// connection with it. The protocol now tells its parser when a response begins, and the parser reads the declared
// length of a HEAD's response as none. A response to another method, and one a Parser driven directly reads, are still
// refused.
// ===========================================================================

namespace http1_head_past_limit_test {
[[nodiscard]] std::string
past_the_body_limit() {
    return std::to_string(qb::http::protocol_limits::MAX_BODY_SIZE + 1);
}

[[nodiscard]] std::string
declaring_past_the_body_limit() {
    return "HTTP/1.1 200 OK\r\nContent-Length: " + past_the_body_limit() + "\r\nX-Head: past-limit\r\n\r\n";
}
} // namespace http1_head_past_limit_test

TEST(Http1ProtocolFraming, AHeadResponseDeclaringPastTheBodyLimitIsDeliveredAndTheNextResponseFramed) {
    using namespace http1_head_past_limit_test;
    ClientFakeIO                             io;
    qb::protocol::http::client<ClientFakeIO> proto(io);
    io.body_forbidden = true;
    feed(io, declaring_past_the_body_limit() + "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong");

    ASSERT_GT(step(proto, io), 0u) << "the response to HEAD was refused";
    ASSERT_TRUE(proto.ok());
    ASSERT_EQ(io.response_count, 1);
    EXPECT_EQ(io.last_response->status(), 200);
    EXPECT_EQ(io.last_response->header("Content-Length"), past_the_body_limit()) << "the declared length is the GET's, kept";
    EXPECT_EQ(io.last_response->header("X-Head"), "past-limit");
    EXPECT_TRUE(io.last_response->body().empty());

    io.body_forbidden = false; // the next request is a GET: its response has the body it declares
    ASSERT_GT(step(proto, io), 0u);
    EXPECT_TRUE(proto.ok());
    ASSERT_EQ(io.response_count, 2);
    EXPECT_EQ(io.last_response->body().as<std::string>(), "pong") << "the response after the HEAD's lost its framing";
    EXPECT_EQ(io.input.size(), 0u);
    EXPECT_EQ(io.body_forbidden_asks, 2) << "the client is asked once per response, as it begins";
}

// The protocol asks the client once, when the response BEGINS, and its parser and its HEAD branch read that answer: a
// header section that arrives in two reads, cut anywhere.
TEST(Http1ProtocolFraming, AHeadResponseDeclaringPastTheBodyLimitIsDeliveredAtEveryByteBoundary) {
    using namespace http1_head_past_limit_test;
    const auto wire = declaring_past_the_body_limit();
    for (std::size_t cut = 1; cut < wire.size(); ++cut) {
        ClientFakeIO                             io;
        qb::protocol::http::client<ClientFakeIO> proto(io);
        io.body_forbidden = true;
        feed(io, std::string_view(wire).substr(0, cut));
        ASSERT_EQ(step(proto, io), 0u) << "cut at " << cut;
        feed(io, std::string_view(wire).substr(cut));
        ASSERT_EQ(step(proto, io), wire.size()) << "cut at " << cut;
        ASSERT_TRUE(proto.ok()) << "cut at " << cut;
        ASSERT_EQ(io.response_count, 1) << "cut at " << cut;
        EXPECT_TRUE(io.last_response->body().empty()) << "cut at " << cut;
        EXPECT_EQ(io.body_forbidden_asks, 1) << "cut at " << cut;
    }
}

// Controls, as they were: the response to another method that declares past the limit is refused at the end of its
// header section; a Parser driven directly, which nobody tells about the request, refuses it with 413.
TEST(Http1ProtocolFraming, AResponseToAnotherMethodDeclaringPastTheBodyLimitIsStillRefused) {
    using namespace http1_head_past_limit_test;
    ClientFakeIO                             io;
    qb::protocol::http::client<ClientFakeIO> proto(io);
    feed(io, declaring_past_the_body_limit());

    EXPECT_EQ(step(proto, io), 0u);
    EXPECT_EQ(io.response_count, 0);
    EXPECT_FALSE(proto.ok()) << "a response declaring past the body limit was accepted";

    qb::http::Parser<Response> parser;
    const auto                 wire = declaring_past_the_body_limit();
    EXPECT_NE(parser.parse(wire.data(), wire.size()), HPE_PAUSED);
    EXPECT_FALSE(parser.headers_completed());
    EXPECT_EQ(parser.refusal_status(), 413);
}

// ===========================================================================
// A response to HEAD that declares no length keeps its connection (Huly QB-1248). It ends at its header section
// (RFC 9112 §6.3), and llhttp marks a response to HEAD (F_SKIPBODY) only when on_headers_complete returns 1; this
// parser pauses there instead. Unmarked, a response with neither Content-Length nor Transfer-Encoding had its
// keep_alive computed as for a body delimited by the connection's close: false, and the persistent client retired a
// connection it could keep. The parser now marks it when the protocol says the response answers a HEAD. Every other
// response keeps the keep-alive it had.
// ===========================================================================

namespace http1_head_keep_alive_test {
[[nodiscard]] bool
keep_alive_of(std::string_view wire, bool answers_head) {
    ClientFakeIO                             io;
    qb::protocol::http::client<ClientFakeIO> proto(io);
    io.body_forbidden = answers_head;
    feed(io, wire);
    if (step(proto, io) == 0u)
        proto.flush_eof(); // a body delimited by the connection's close, delivered at its end
    EXPECT_TRUE(proto.ok()) << wire;
    EXPECT_EQ(io.response_count, 1) << wire;
    return io.last_response.has_value() && io.last_response->keep_alive;
}
} // namespace http1_head_keep_alive_test

TEST(Http1ProtocolFraming, AHeadResponseWithNoLengthKeepsItsConnectionAndTheNextResponseIsFramed) {
    ClientFakeIO                             io;
    qb::protocol::http::client<ClientFakeIO> proto(io);
    io.body_forbidden = true;
    feed(io, "HTTP/1.1 200 OK\r\nX-Head: no-length\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong"
             "HTTP/1.1 200 OK\r\n\r\nrest");

    ASSERT_GT(step(proto, io), 0u);
    ASSERT_EQ(io.response_count, 1);
    EXPECT_TRUE(io.last_response->keep_alive) << "keep-alive was computed as for a body delimited by the close";
    EXPECT_EQ(io.last_response->header("X-Head"), "no-length");
    EXPECT_TRUE(io.last_response->body().empty());

    io.body_forbidden = false; // the next request is a GET
    ASSERT_GT(step(proto, io), 0u);
    ASSERT_EQ(io.response_count, 2);
    EXPECT_EQ(io.last_response->body().as<std::string>(), "pong");
    EXPECT_TRUE(io.last_response->keep_alive);

    // And a response with no length to the GET after it: still delimited by the close.
    ASSERT_EQ(step(proto, io), 0u);
    proto.flush_eof();
    ASSERT_EQ(io.response_count, 3) << "the response after the HEAD's was not read to the close";
    EXPECT_EQ(io.last_response->body().as<std::string>(), "rest");
    EXPECT_FALSE(io.last_response->keep_alive);
    EXPECT_TRUE(proto.ok());

    // HTTP/1.0 keeps a connection only when the response asks for it: one that does, to HEAD, with no length, keeps it.
    EXPECT_TRUE(http1_head_keep_alive_test::keep_alive_of("HTTP/1.0 200 OK\r\nConnection: keep-alive\r\n\r\n", true));
}

// Controls, as they were: a response to another method with no length is delimited by the close; a response to HEAD
// that says Connection: close, or an HTTP/1.0 one that does not ask to be kept, closes; one with a Content-Length
// keeps its connection; and a Parser driven directly, which nobody tells about the request, reads no length as a body
// to the close.
TEST(Http1ProtocolFraming, EveryOtherResponseKeepsTheKeepAliveItHad) {
    using http1_head_keep_alive_test::keep_alive_of;
    EXPECT_FALSE(keep_alive_of("HTTP/1.1 200 OK\r\n\r\nclose-delimited", false));
    EXPECT_FALSE(keep_alive_of("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n", true));
    EXPECT_FALSE(keep_alive_of("HTTP/1.0 200 OK\r\n\r\n", true));
    EXPECT_TRUE(keep_alive_of("HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\n", true));
    EXPECT_TRUE(keep_alive_of("HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\n0123456789012345678901234567890123456789ab", false));

    qb::http::Parser<Response> parser;
    const std::string          wire = "HTTP/1.1 200 OK\r\n\r\n";
    ASSERT_EQ(parser.parse(wire.data(), wire.size()), HPE_PAUSED);
    EXPECT_FALSE(parser.get_parsed_message().keep_alive);
    EXPECT_EQ(http_message_needs_eof(&parser), 1);
}

// ===========================================================================
// A response with no body may name any transfer coding (Huly QB-1248). A response to HEAD and a 304 may carry the
// Transfer-Encoding the origin would have applied (RFC 9112 §6.1), and every response to HEAD, 204 and 304 ends at its
// header section whatever its fields say (§6.3): nothing follows to decode. The parser refused every coding but
// `chunked` alone, and the client lost the response and its connection. A HEAD's response, a 204 (which breaks §6.1
// naming one, but §6.3 frames it all the same) and a 304 now pass; a 1xx answering a HEAD passes with them, framed at
// its header section on the HEAD path; every other 1xx joins them in the next block. A response with a body, which qb
// cannot decode, is held to `chunked`.
// ===========================================================================

namespace http1_bodyless_coding_test {
/// The client protocol over `first` then a 4-byte response: what each delivered, and whether the protocol stayed valid.
struct Outcome {
    int                               responses = 0;
    bool                              ok        = false;
    std::optional<qb::http::Response> first;
    std::optional<qb::http::Response> next;
};

[[nodiscard]] Outcome
deliver(std::string_view first, bool answers_head) {
    ClientFakeIO                             io;
    qb::protocol::http::client<ClientFakeIO> proto(io);
    io.body_forbidden = answers_head;
    feed(io, first);
    feed(io, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong");
    Outcome out;
    if (step(proto, io) > 0u) {
        out.first         = io.last_response;
        io.body_forbidden = false; // the next request is a GET
        if (step(proto, io) > 0u)
            out.next = io.last_response;
    }
    out.responses = io.response_count;
    out.ok        = proto.ok() && io.input.size() == 0u;
    return out;
}

/// `wire` alone, a 101 that nothing after it may be read as HTTP: framed at its header section, delivered once, the
/// upgrade flag as expected.
[[nodiscard]] bool
framed_alone(std::string_view wire, bool upgrade = false) {
    ClientFakeIO                             io;
    qb::protocol::http::client<ClientFakeIO> proto(io);
    feed(io, wire);
    return step(proto, io) == wire.size() && proto.ok() && io.response_count == 1 && io.last_response->upgrade == upgrade;
}

/// `wire` alone: the protocol failed it, delivering nothing (a body read to the close would leave it valid).
[[nodiscard]] bool
refused_alone(std::string_view wire, bool answers_head) {
    ClientFakeIO                             io;
    qb::protocol::http::client<ClientFakeIO> proto(io);
    io.body_forbidden = answers_head;
    feed(io, wire);
    return step(proto, io) == 0u && !proto.ok() && io.response_count == 0;
}
} // namespace http1_bodyless_coding_test

TEST(Http1ProtocolFraming, AResponseToHeadA204OrA304MayNameAnyCodingAndTheNextResponseIsFramed) {
    using http1_bodyless_coding_test::deliver;
    const std::vector<std::pair<std::string, bool>> bodyless = {
        {"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", true}, // to HEAD
        {"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", true},
        {"HTTP/1.1 103 Early Hints\r\nTransfer-Encoding: gzip\r\n\r\n", true}, // a 1xx answering a HEAD
        {"HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", false},
        {"HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: br\r\n\r\n", false},
        {"HTTP/1.1 204 No Content\r\nTransfer-Encoding: gzip\r\n\r\n", false},
    };
    for (auto const &[wire, answers_head] : bodyless) {
        const auto out = deliver(wire, answers_head);
        ASSERT_TRUE(out.first.has_value()) << "refused: " << wire;
        EXPECT_TRUE(out.first->has_header("Transfer-Encoding")) << wire;
        EXPECT_TRUE(out.first->body().empty()) << wire;
        EXPECT_TRUE(out.first->keep_alive) << wire;
        ASSERT_TRUE(out.next.has_value()) << "the response after it was not framed: " << wire;
        EXPECT_EQ(out.next->body().as<std::string>(), "pong") << wire;
        EXPECT_EQ(out.responses, 2) << wire;
        EXPECT_TRUE(out.ok) << wire;
    }

    // A 304 that ends the buffer: the parser, resumed on no byte, completes it at its header section.
    ClientFakeIO                             io;
    qb::protocol::http::client<ClientFakeIO> proto(io);
    const std::string                        wire = "HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: gzip\r\n\r\n";
    feed(io, wire);
    EXPECT_EQ(step(proto, io), wire.size());
    EXPECT_EQ(io.response_count, 1);
    EXPECT_TRUE(proto.ok());

    // A Parser driven directly knows no request, but a 204 or a 304 says by its status that no body follows.
    qb::http::Parser<Response> not_modified;
    EXPECT_EQ(not_modified.parse(wire.data(), wire.size()), HPE_PAUSED);
    EXPECT_TRUE(not_modified.headers_completed());
}

// Controls, as they were: a response with a body names `chunked` alone, Transfer-Encoding beside Content-Length is
// refused on any response (by llhttp, at its field line, before on_headers_complete), and
// `chunked` alone frames as before. Each refused case is fed alone: refused is the protocol failed, no response
// delivered, not a body waiting for the close. A Parser driven directly knows no request: a 200 naming a coding is
// refused there.
TEST(Http1ProtocolFraming, EveryOtherCodingIsRefusedAsItWas) {
    using http1_bodyless_coding_test::deliver;
    using http1_bodyless_coding_test::refused_alone;
    const std::vector<std::pair<std::string, bool>> refused = {
        {"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", false},
        {"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", false},
        {"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\nContent-Length: 5\r\n\r\n", true},
        {"HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n", false},
    };
    for (auto const &[wire, answers_head] : refused) {
        EXPECT_TRUE(refused_alone(wire, answers_head)) << "accepted, or left waiting: " << wire;
    }

    const auto head_chunked = deliver("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", true);
    ASSERT_TRUE(head_chunked.first.has_value());
    EXPECT_TRUE(head_chunked.first->body().empty());
    EXPECT_EQ(head_chunked.responses, 2);
    const auto chunked = deliver("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n", false);
    ASSERT_TRUE(chunked.first.has_value());
    EXPECT_EQ(chunked.first->body().as<std::string>(), "ok");
    EXPECT_EQ(chunked.responses, 2);

    qb::http::Parser<Response> with_body;
    const std::string          coded = "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n";
    EXPECT_NE(with_body.parse(coded.data(), coded.size()), HPE_PAUSED);
    EXPECT_FALSE(with_body.headers_completed());
}

// ===========================================================================
// Every 1xx ends at its header section (RFC 9112 §6.3), and a client handles an unknown 1xx as interim (RFC 9110
// §15.2) (Huly QB-1248). A 1xx that named a coding other than `chunked` alone was refused, whatever its status; one
// that named `chunked` was read as a chunked body once the protocol resumed the parser, unless llhttp ended it by its
// status (100, 102, 103) or for the upgrade (101) -- the final response's status line taken for a chunk size, the
// request failed with its connection. The parser now marks every
// 1xx F_SKIPBODY, llhttp's own mark of a message with no body, and lets every 1xx name any coding: nothing follows.
// ===========================================================================

TEST(Http1ProtocolFraming, EveryInformationalResponseEndsAtItsHeaderSectionWhateverItsCoding) {
    using http1_bodyless_coding_test::deliver;
    for (std::string const wire :
         {"HTTP/1.1 104 Unassigned\r\nTransfer-Encoding: chunked\r\n\r\n", "HTTP/1.1 199 Unassigned\r\nTransfer-Encoding: chunked\r\n\r\n",
          "HTTP/1.1 199 Unassigned\r\nTransfer-Encoding: gzip\r\n\r\n", "HTTP/1.1 104 Unassigned\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
          "HTTP/1.1 103 Early Hints\r\nTransfer-Encoding: gzip\r\n\r\n"}) {
        const auto out = deliver(wire, false);
        ASSERT_TRUE(out.first.has_value()) << "refused: " << wire;
        EXPECT_TRUE(out.first->body().empty()) << wire;
        ASSERT_TRUE(out.next.has_value()) << "the final response was not framed: " << wire;
        EXPECT_EQ(out.next->body().as<std::string>(), "pong") << wire;
        EXPECT_EQ(out.responses, 2) << wire;
        EXPECT_TRUE(out.ok) << wire;
    }

    // A 101 leaves for the upgrade: what follows it is no HTTP. It is framed at its header section, whatever it names.
    EXPECT_TRUE(http1_bodyless_coding_test::framed_alone("HTTP/1.1 101 Switching Protocols\r\nTransfer-Encoding: gzip\r\n\r\n"));
}

// Controls, as they were: 100, 102 and 103 naming `chunked`, which llhttp ends by their status; a 1xx with no length; a
// 101 naming `chunked`, and one with its upgrade (the flag kept), which llhttp leaves for the upgrade and the protocol
// frames at its header section, alone (what follows a 101 is no HTTP); a 200 naming `chunked` reads its body.
TEST(Http1ProtocolFraming, InformationalResponsesLlhttpAlreadyEndedFrameAsTheyDid) {
    using http1_bodyless_coding_test::deliver;
    for (std::string const wire :
         {"HTTP/1.1 100 Continue\r\nTransfer-Encoding: chunked\r\n\r\n", "HTTP/1.1 102 Processing\r\nTransfer-Encoding: chunked\r\n\r\n",
          "HTTP/1.1 103 Early Hints\r\nTransfer-Encoding: chunked\r\n\r\n", "HTTP/1.1 199 Unassigned\r\n\r\n"}) {
        const auto out = deliver(wire, false);
        ASSERT_TRUE(out.first.has_value()) << "refused: " << wire;
        ASSERT_TRUE(out.next.has_value()) << "the final response was not framed: " << wire;
        EXPECT_EQ(out.next->body().as<std::string>(), "pong") << wire;
        EXPECT_TRUE(out.ok) << wire;
    }
    EXPECT_TRUE(http1_bodyless_coding_test::framed_alone("HTTP/1.1 101 Switching Protocols\r\nTransfer-Encoding: chunked\r\n\r\n"));
    EXPECT_TRUE(http1_bodyless_coding_test::framed_alone("HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: x\r\n\r\n",
                                                         /*upgrade=*/true));
    const auto chunked = deliver("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n", false);
    ASSERT_TRUE(chunked.first.has_value());
    EXPECT_EQ(chunked.first->body().as<std::string>(), "ok");
}

// The chunk limit on the wire (Huly QB-1248): a request's chunk declaring past the server's max_chunk_size is refused
// with 413 at its chunk-size line, before a byte of it is read, whatever pieces it arrives in; it was dispatched, the
// limit compared with pieces no larger than a read. A response's chunk is held by the body limit alone: a client sets
// no chunk limit, and nothing is sized from a chunk's size.
TEST(Http1ProtocolFraming, AChunkDeclaredPastTheLimitIsRefusedWith413AtItsSizeLine) {
    for (const std::size_t piece : {std::size_t{1}, std::size_t{1024}, std::size_t{1} << 20}) {
        RefusingServerFakeIO                             io;
        qb::protocol::http::server<RefusingServerFakeIO> proto(io);
        io.limits.max_chunk_size = 64 * 1024;
        const std::string wire =
            "POST /up HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n20000\r\n" + std::string(0x20000, 'x') + "\r\n0\r\n\r\n";
        for (std::size_t at = 0; at < wire.size() && io.refusals.empty() && io.request_count == 0; at += piece) {
            feed(io, std::string_view(wire).substr(at, piece));
            (void) step(proto, io);
        }
        EXPECT_EQ(io.request_count, 0) << piece << ": a chunk of 128 KiB passed a limit of 64 KiB";
        EXPECT_EQ(io.refusals, std::vector<int>{413}) << piece;
        EXPECT_TRUE(proto.ok()) << piece << ": the io answers before the connection ends";
    }
    RefusingServerFakeIO                             io; // the control: a chunk at the limit is dispatched
    qb::protocol::http::server<RefusingServerFakeIO> proto(io);
    io.limits.max_chunk_size = 64 * 1024;
    feed(io, "POST /up HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n10000\r\n" + std::string(0x10000, 'x') + "\r\n0\r\n\r\n");
    EXPECT_GT(step(proto, io), 0u);
    EXPECT_EQ(io.request_count, 1);
    EXPECT_TRUE(io.refusals.empty());
}

TEST(Http1ProtocolFraming, AResponseChunkIsHeldByTheBodyLimitAlone) {
    ClientFakeIO                             io;
    qb::protocol::http::client<ClientFakeIO> proto(io);
    const std::size_t                        size = qb::http::protocol_limits::MAX_CHUNK_SIZE + 1;
    char                                     line[32];
    std::snprintf(line, sizeof line, "%zx\r\n", size);
    feed(io, std::string("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n") + line + std::string(size, 'x') + "\r\n0\r\n\r\n");
    EXPECT_GT(step(proto, io), 0u);
    EXPECT_TRUE(proto.ok()) << "a response's chunk was refused by the chunk limit";
    ASSERT_EQ(io.response_count, 1);
    EXPECT_EQ(io.last_response->body().size(), size);
}

// What qb writes, qb reads (Huly QB-1248): the serializers write a whole chunked body as one chunk, and the chunk
// serializer writes one past 64 KiB -- a server's read -- as frames of 64 KiB, so a server whose chunk limit is at least
// that takes a qb client's chunked request of any size under its body limit, and a response the same way.
TEST(Http1ProtocolFraming, AChunkedBodyPastTheChunkLimitIsWrittenInFramesAServerTakes) {
    const std::size_t size  = qb::http::protocol_limits::MAX_CHUNK_SIZE + 5;
    const std::size_t frame = 64 * 1024;
    qb::http::Request request(qb::http::method::POST, qb::io::uri("/up"));
    request.set_header("Host", "h");
    request.set_header("Transfer-Encoding", "chunked");
    request.body() = std::string(size, 'y');
    qb::allocator::pipe<char> wire;
    wire << request;
    const std::string_view written(wire.begin(), wire.size());
    EXPECT_NE(written.find("\r\n\r\n10000\r\n"), std::string_view::npos) << "the first frame is not 64 KiB";
    EXPECT_NE(written.find("y\r\n5\r\nyyyyy\r\n0\r\n\r\n"), std::string_view::npos) << "the rest is not a frame of its own";
    EXPECT_EQ(written.size() - written.find("\r\n\r\n") - 4, size + (size / frame) * (5 + 2 + 2) + (1 + 2 + 2) + 5) << "not frames of 64 KiB";

    for (const std::size_t chunk_limit : {std::size_t{0}, std::size_t{1024 * 1024}, frame}) { // the default, 1 MiB, 64 KiB
        RefusingServerFakeIO                             io;
        qb::protocol::http::server<RefusingServerFakeIO> proto(io);
        if (chunk_limit)
            io.limits.max_chunk_size = chunk_limit;
        feed(io, written);
        EXPECT_GT(step(proto, io), 0u) << chunk_limit;
        EXPECT_TRUE(io.refusals.empty()) << chunk_limit << ": a server refused what qb wrote";
        ASSERT_EQ(io.request_count, 1) << chunk_limit;
        EXPECT_EQ(io.last_request->body().size(), size) << chunk_limit;
    }

    const std::string         at_frame(frame, 'z');
    qb::http::Chunk           exact(at_frame.data(), at_frame.size()); // a chunk of 64 KiB stays one frame
    qb::allocator::pipe<char> one;
    one << exact;
    EXPECT_EQ(std::count(one.begin(), one.end(), '\n'), 2) << "a chunk of 64 KiB was split";
}

// A request whose framing llhttp or the parser refuses is answered, then the connection closed (RFC 9112 §6.3, §7.1;
// Huly QB-1248): 400 for a Content-Length that is no length -- past 2^64-1 (llhttp's overflow), not a number, given twice,
// beside Transfer-Encoding -- for a Transfer-Encoding whose final coding is not `chunked` or that names it twice, for a
// chunk size llhttp refuses (not hex, past 2^64-1) and for a field the trailer section must not carry; 501 for a coding
// before a final `chunked`, which the server does not implement (§6.1). The connection closed with no answer. `chunked`
// named on two field lines is 400 as on one: llhttp refuses both. So is a CONNECT that declares content (RFC 9110 §9.3.6: it
// has none): one that named `chunked` was dispatched at the end of its header section, what followed left in the buffer as
// the next request, one that named `gzip, chunked` was answered 501, and one that declared a length had that many octets
// read as its content -- a request written behind its header section swallowed.
TEST(Http1ProtocolFraming, ARequestWhoseFramingIsRefusedIsAnswered) {
    const std::string                              chunked = "POST /up HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n";
    const std::vector<std::pair<std::string, int>> table   = {
        {"POST /up HTTP/1.1\r\nHost: h\r\nContent-Length: 18446744073709551616\r\n\r\n", 400},
        {"POST /up HTTP/1.1\r\nHost: h\r\nContent-Length: 99999999999999999999\r\n\r\n", 400},
        {"POST /up HTTP/1.1\r\nHost: h\r\nContent-Length: abc\r\n\r\n", 400},
        {"POST /up HTTP/1.1\r\nHost: h\r\nContent-Length: -1\r\n\r\n", 400},
        {"POST /up HTTP/1.1\r\nHost: h\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab", 400},
        {"POST /up HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n0\r\n\r\n", 400},
        {"POST /up HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 400},
        {"POST /up HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: gzip\r\n\r\n", 400},
        {"POST /up HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n", 400},
        {"POST /up HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked, gzip\r\n\r\n0\r\n\r\n", 400},
        {chunked + "zz\r\n", 400},
        {chunked + "10000000000000000\r\n", 400},
        {chunked + "1\r\na\r\n0\r\nContent-Length: 1\r\n\r\n", 400}, // llhttp refuses it
        {chunked + "1\r\na\r\n0\r\nHost: elsewhere\r\n\r\n", 400},   // the parser does (store_trailer_field())
        {"POST /up HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n", 501},
        {"POST /up HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 501},
        {"POST /up HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 400},
        {"POST /up HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked, gzip\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 400},
        {"CONNECT h:443 HTTP/1.1\r\nHost: h:443\r\nTransfer-Encoding: chunked\r\n\r\n", 400}, // the next request right behind it
        {"CONNECT h:443 HTTP/1.1\r\nHost: h:443\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 400},
        {"CONNECT h:443 HTTP/1.1\r\nHost: h:443\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n", 400},
        {"CONNECT h:443 HTTP/1.1\r\nHost: h:443\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n", 400},
        {"CONNECT h:443 HTTP/1.1\r\nHost: h:443\r\nContent-Length: 1\r\n\r\na", 400}, // a length: no content to declare
        {"CONNECT a:443 HTTP/1.1\r\nHost: a:443\r\nContent-Length: 32\r\n\r\nGET /admin HTTP/1.1\r\nHost: a\r\n\r\n", 400}, // 32 octets
        {"CONNECT h:443 HTTP/1.1\r\nHost: h:443\r\nContent-Length: 5\r\n\r\n", 400},                         // declared, not sent
        {"POST /up HTTP/1.0\r\nHost: h\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\nabc", 400}, // HTTP/1.0 as HTTP/1.1
    };
    for (auto const &[wire, status] : table) {
        RefusingServerFakeIO                             io;
        qb::protocol::http::server<RefusingServerFakeIO> proto(io);
        feed(io, wire + "GET /next HTTP/1.1\r\nHost: h\r\n\r\n");
        EXPECT_EQ(step(proto, io), 0u) << wire;
        EXPECT_EQ(io.request_count, 0) << wire << ": a request whose framing is refused, or the one after it, was dispatched";
        EXPECT_EQ(io.refusals, std::vector<int>{status}) << wire;
        EXPECT_TRUE(proto.ok()) << wire << ": the io answers before the connection ends";
        EXPECT_EQ(io.input.size(), 0u) << wire << ": what followed the refused request is dropped";
    }
    // The control: a well-formed request with each framing is dispatched, and nothing is refused.
    for (std::string const &wire :
         {std::string("POST /up HTTP/1.1\r\nHost: h\r\nContent-Length: 1\r\n\r\na"), chunked + "1\r\na\r\n0\r\n\r\n",
          std::string("CONNECT h:443 HTTP/1.1\r\nHost: h:443\r\n\r\n"),                         // a CONNECT that declares no content: routed
          std::string("CONNECT h:443 HTTP/1.1\r\nHost: h:443\r\nContent-Length: 0\r\n\r\n")}) { // nor does a length of 0
        RefusingServerFakeIO                             io;
        qb::protocol::http::server<RefusingServerFakeIO> proto(io);
        feed(io, wire);
        EXPECT_GT(step(proto, io), 0u) << wire;
        EXPECT_EQ(io.request_count, 1) << wire;
        EXPECT_TRUE(io.refusals.empty()) << wire;
    }
}

// A response is not answered: its framing refused, the client's protocol fails, as it did (Huly QB-1248).
TEST(Http1ProtocolFraming, AResponseWhoseFramingIsRefusedFailsTheClientProtocol) {
    for (const char *wire :
         {"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551616\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\n",
          "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n"}) {
        ClientFakeIO                             io;
        qb::protocol::http::client<ClientFakeIO> proto(io);
        feed(io, wire);
        EXPECT_EQ(step(proto, io), 0u) << wire;
        EXPECT_FALSE(proto.ok()) << wire;
        EXPECT_EQ(io.response_count, 0) << wire;
    }
}

// Every malformed request is answered 400, then the connection closed (RFC 9112 §2.2, §3; Huly QB-1248): a request
// llhttp refuses -- its method, its version, a field line, a line not ended by CRLF, a chunk not ended by one, bytes that
// are no HTTP -- with no status of its own (refusal_status()) is answered as a framing it refuses is. Each closed the
// connection with no answer. A pause is no refusal, an io that cannot answer still closes, and a refusal with its own
// status keeps it.
namespace http1_malformed_request_test {
std::string
shown(std::string const &bytes) {
    std::string out;
    for (const unsigned char c : bytes)
        out += c == '\r'              ? std::string("\\r")
               : c == '\n'            ? std::string("\\n")
               : c < 0x20 || c > 0x7e ? std::string("?")
                                      : std::string(1, char(c));
    return out;
}
} // namespace http1_malformed_request_test

TEST(Http1ProtocolFraming, EveryMalformedRequestIsAnswered400) {
    using http1_malformed_request_test::shown;
    const std::string chunked = "POST /up HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n";
    for (std::string const &wire : std::vector<std::string>{
             "G@T / HTTP/1.1\r\nHost: h\r\n\r\n",           // a method that is no token
             "GET / HTTP/9.9\r\nHost: h\r\n\r\n",           // a version llhttp refuses
             "GET / HTTQ/1.1\r\nHost: h\r\n\r\n",           // a protocol name that is no HTTP
             "GET / HTTP/1.1\r\nX y: 1\r\nHost: h\r\n\r\n", // a field name that is no token
             "GET / HTTP/1.1\r\nHost : h\r\n\r\n",          // whitespace before the colon (RFC 9112 §5.1)
             "GET / HTTP/1.1\rHost: h\r\n\r\n",             // a CR with no LF
             "GET / HTTP/1.1\r\nHost: h\r\nX: a\x01"
             "b\r\n\r\n",                                                     // a control byte in a field value
             chunked + "5\r\nhelloX",                                         // chunk data not ended by CRLF
             chunked + "5\rhello\r\n",                                        // a chunk-size line not ended by CRLF
             std::string("\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03", 11), // a TLS ClientHello on a plain port
         }) {
        RefusingServerFakeIO                             io;
        qb::protocol::http::server<RefusingServerFakeIO> proto(io);
        feed(io, wire + "GET /next HTTP/1.1\r\nHost: h\r\n\r\n");
        EXPECT_EQ(step(proto, io), 0u) << shown(wire);
        EXPECT_EQ(io.request_count, 0) << shown(wire) << ": a malformed request, or the one after it, was dispatched";
        EXPECT_EQ(io.refusals, std::vector<int>{400}) << shown(wire) << ": closed with no answer";
        EXPECT_TRUE(proto.ok()) << shown(wire) << ": the io answers before the connection ends";
    }
    // The controls: an io that cannot answer still closes; a refusal with its own status keeps it.
    ServerFakeIO                             io;
    qb::protocol::http::server<ServerFakeIO> proto(io);
    feed(io, "G@T / HTTP/1.1\r\nHost: h\r\n\r\n");
    EXPECT_EQ(step(proto, io), 0u);
    EXPECT_FALSE(proto.ok()) << "an io that cannot answer kept the connection";
    RefusingServerFakeIO                             limited;
    qb::protocol::http::server<RefusingServerFakeIO> refusing(limited);
    limited.limits.max_url_length = 4;
    feed(limited, "GET /abcdefgh HTTP/1.1\r\nHost: h\r\n\r\n");
    EXPECT_EQ(step(refusing, limited), 0u);
    EXPECT_EQ(limited.refusals, std::vector<int>{414}) << "a refusal's own status was replaced";
}

// A Content-Length given twice is refused even when the values agree (`1` and `1`, `1, 1`), a deliberate deviation from
// the "unless" of RFC 9112 §6.3, which lets a recipient take the single value: llhttp, Node.js and nginx refuse it too, so
// no two parsers in a chain can disagree on the length (Huly QB-1248, answered 400 since piece 10).
TEST(Http1ProtocolFraming, AContentLengthGivenTwiceIsRefusedEvenWhenTheValuesAgree) {
    for (const char *fields : {"Content-Length: 1\r\nContent-Length: 1\r\n", "Content-Length: 1, 1\r\n", "Content-Length: 1,1\r\n"}) {
        RefusingServerFakeIO                             io;
        qb::protocol::http::server<RefusingServerFakeIO> proto(io);
        feed(io, std::string("POST /up HTTP/1.1\r\nHost: h\r\n") + fields + "\r\na");
        EXPECT_EQ(step(proto, io), 0u) << fields;
        EXPECT_EQ(io.request_count, 0) << fields;
        EXPECT_EQ(io.refusals, std::vector<int>{400}) << fields;
    }
}

// The inactivity timeout restarts at what a read brings of a request (Huly QB-1248): at its first byte -- the header section
// has the whole timeout from there, however it is cut, so a read inside it restarts nothing -- and at each read of its body,
// either framing. The read that completes a message restarts nothing: the response will. Until 3.4 only the session's
// writes restarted it: a request had to arrive whole within the timeout of the connection's opening or of its last response.
struct ProgressServerFakeIO {
    using base_io_t = ProgressServerFakeIO;

    qb::allocator::pipe<char> input;
    int                       request_count = 0;
    int                       progress      = 0;

    qb::allocator::pipe<char> &
    in() noexcept {
        return input;
    }
    void
    on(qb::http::Request &&) {
        ++request_count;
    }
    void
    http1_request_progress() noexcept {
        ++progress;
    }
};

TEST(Http1ProtocolFraming, TheInactivityTimeoutRestartsAtARequestsFirstByteAndAtEachReadOfItsBody) {
    ProgressServerFakeIO                             io;
    qb::protocol::http::server<ProgressServerFakeIO> proto(io);

    // A header section in three reads: its first byte restarts the timeout, the two reads after it nothing.
    for (const char *piece : {"GET / HT", "TP/1.1\r\nHost:", " h\r\n\r\n"}) {
        feed(io, piece);
        (void) step(proto, io);
    }
    EXPECT_EQ(io.request_count, 1);
    EXPECT_EQ(io.progress, 1) << "a read inside a header section restarted the timeout, or its first byte did not";

    // A declared length: the first byte, then each read of the body but the one that completes it.
    feed(io, "POST /up HTTP/1.1\r\nHost: h\r\nContent-Length: 6\r\n\r\nab");
    EXPECT_EQ(step(proto, io), 0u);
    EXPECT_EQ(io.progress, 3) << "the read that ends the header section and begins the body";
    feed(io, "cd");
    EXPECT_EQ(step(proto, io), 0u);
    EXPECT_EQ(io.progress, 4) << "a read of the body";
    feed(io, "ef");
    EXPECT_GT(step(proto, io), 0u);
    EXPECT_EQ(io.request_count, 2);
    EXPECT_EQ(io.progress, 4) << "the read that completes the message";

    // A chunked body, likewise.
    feed(io, "POST /up HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab");
    EXPECT_EQ(step(proto, io), 0u);
    EXPECT_EQ(io.progress, 6);
    feed(io, "\r\n2\r\ncd\r\n");
    EXPECT_EQ(step(proto, io), 0u);
    EXPECT_EQ(io.progress, 7);
    feed(io, "0\r\n\r\n");
    EXPECT_GT(step(proto, io), 0u);
    EXPECT_EQ(io.request_count, 3);
    EXPECT_EQ(io.progress, 7);

    // Two requests in one read: each begins, and only its first byte restarts the timeout.
    feed(io, "GET /a HTTP/1.1\r\nHost: h\r\n\r\nGET /b HTTP/1.1\r\nHost: h\r\n\r\n");
    while (step(proto, io) > 0) {
    }
    EXPECT_EQ(io.request_count, 5);
    EXPECT_EQ(io.progress, 9);
    EXPECT_TRUE(proto.ok());
}

// `Transfer-Encoding: chunked,` -- an empty list element after the final coding -- is refused 400, a deliberate deviation
// (Huly QB-1248): RFC 9110 §5.6.1.2 lets a recipient ignore an empty list element, but Transfer-Encoding is the field
// request smuggling plays on, and a value two parsers in a chain could read differently is refused, as a Content-Length given
// twice is. The refusal is llhttp's -- it marks a body chunked only when `chunked` ends the field -- with no status of the
// parser's own (qb's scan reads `chunked` last and passes it); the general rule answers it 400. `,chunked`, the control, ends in
// `chunked` and is read as chunked.
TEST(Http1ProtocolFraming, ATransferEncodingEndingInAnEmptyElementIsRefused400) {
    const std::string body = "\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    for (const char *coding : {"chunked,", "chunked, ", "chunked ,"}) {
        RefusingServerFakeIO                             io;
        qb::protocol::http::server<RefusingServerFakeIO> proto(io);
        feed(io, std::string("POST /up HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: ") + coding + body);
        EXPECT_EQ(step(proto, io), 0u) << coding;
        EXPECT_EQ(io.request_count, 0) << coding;
        EXPECT_EQ(io.refusals, std::vector<int>{400}) << coding;

        qb::http::Parser<qb::http::Request> parser; // where the 400 comes from: llhttp's refusal, no status of the parser's
        const std::string                   wire = std::string("POST /up HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: ") + coding + body;
        auto                                err  = parser.parse(wire.data(), wire.size());
        if (err == HPE_PAUSED && parser.headers_completed()) {
            const auto at = static_cast<std::size_t>(parser.error_pos - wire.data());
            parser.resume();
            err = parser.parse(wire.data() + at, wire.size() - at);
        }
        EXPECT_EQ(err, HPE_INVALID_TRANSFER_ENCODING) << coding << ": " << http_errno_name(err);
        EXPECT_EQ(parser.refusal_status(), 0) << coding;
    }
    ServerFakeIO                             io; // the control: a leading empty element leaves `chunked` last
    qb::protocol::http::server<ServerFakeIO> proto(io);
    feed(io, "POST /up HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: ,chunked" + body);
    EXPECT_GT(step(proto, io), 0u);
    EXPECT_EQ(io.request_count, 1);
    ASSERT_TRUE(io.last_request.has_value());
    EXPECT_EQ(io.last_request->body().as<std::string>(), "hello");
}

// An HTTP/1.0 message with Transfer-Encoding (RFC 9112 §6.1): its framing is treated as faulty -- the message is processed,
// its chunked body read -- and its connection closes after it, `Connection: keep-alive` notwithstanding (Huly QB-1248), a
// request's as a response's. Both kept their connection.
TEST(Http1ProtocolFraming, AnHttp10MessageWithTransferEncodingIsProcessedThenItsConnectionCloses) {
    const auto request_of = [](std::string_view wire) {
        ServerFakeIO                             io;
        qb::protocol::http::server<ServerFakeIO> proto(io);
        feed(io, wire);
        EXPECT_GT(step(proto, io), 0u) << wire;
        EXPECT_EQ(io.request_count, 1) << wire;
        return io.last_request.value_or(qb::http::Request{});
    };
    const auto chunked = request_of("POST /up HTTP/1.0\r\nHost: h\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\n\r\n"
                                    "3\r\nabc\r\n0\r\n\r\n");
    EXPECT_EQ(chunked.body().as<std::string>(), "abc") << "the message is processed";
    EXPECT_FALSE(chunked.keep_alive) << "an HTTP/1.0 request with Transfer-Encoding kept its connection";
    EXPECT_FALSE(http1_head_keep_alive_test::keep_alive_of(
        "HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n", false))
        << "an HTTP/1.0 response with Transfer-Encoding kept its connection";
    // Whatever the response: one to HEAD, a 204, and one of a version before 1.0, which llhttp reads the same way.
    for (auto const &[wire, answers_head] : std::vector<std::pair<std::string, bool>>{
             {"HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\n\r\n", true},
             {"HTTP/1.0 204 No Content\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\n\r\n", false},
             {"HTTP/0.9 200 OK\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n", false}
         })
        EXPECT_FALSE(http1_head_keep_alive_test::keep_alive_of(wire, answers_head)) << wire;
    // The controls: the same keep-alive request framed by its length, and an HTTP/1.1 one with Transfer-Encoding, keep it.
    EXPECT_TRUE(request_of("POST /up HTTP/1.0\r\nHost: h\r\nConnection: keep-alive\r\nContent-Length: 3\r\n\r\nabc").keep_alive);
    EXPECT_TRUE(request_of("POST /up HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n").keep_alive);
    EXPECT_TRUE(http1_head_keep_alive_test::keep_alive_of("HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nContent-Length: 2\r\n\r\nok", false));
}

// `close` has precedence over `keep-alive` (RFC 9112 §9.3) on every version, in a request as in a response, and an option
// of Connection ends at the whitespace after it, a HTAB as a SP (RFC 9110 §5.6.3; Huly QB-1248). Below HTTP/1.1 llhttp
// reads `keep-alive` alone, so a message that named both was kept; and it did not read an option followed by a HTAB at
// all: `close<HTAB>` kept an HTTP/1.1 connection, `keep-alive<HTAB>` did not keep an HTTP/1.0 one, and `Upgrade<HTAB>`
// beside `Upgrade: websocket` was no upgrade.
TEST(Http1ProtocolFraming, CloseHasPrecedenceAndAnOptionEndsAtTheWhitespaceAfterIt) {
    const auto request_keeps = [](std::string const &version, std::string const &fields) {
        const std::string                        wire = "GET /x HTTP/" + version + "\r\nHost: h\r\n" + fields + "\r\n";
        ServerFakeIO                             io;
        qb::protocol::http::server<ServerFakeIO> proto(io);
        feed(io, wire);
        EXPECT_GT(step(proto, io), 0u) << wire;
        EXPECT_EQ(io.request_count, 1) << wire;
        return io.last_request.has_value() && io.last_request->keep_alive;
    };
    const auto response_keeps = [](std::string const &version, std::string const &fields) {
        return http1_head_keep_alive_test::keep_alive_of("HTTP/" + version + " 200 OK\r\nContent-Length: 2\r\n" + fields + "\r\nok", false);
    };
    struct Row {
        const char *version;
        const char *fields;
        bool        kept;
    };
    for (auto const &row : std::vector<Row>{
             {"1.0", "Connection: keep-alive, close\r\n", false},
             {"1.0", "Connection: close, keep-alive\r\n", false},
             {"1.0", "Connection: Keep-Alive\r\nConnection: Close\r\n", false},
             {"1.0", "Connection: close\r\nConnection: keep-alive\r\n", false},
             {"1.0", "Proxy-Connection: keep-alive, close\r\n", false},
             {"1.1", "Connection: keep-alive, close\r\n", false},
             {"1.1", "Connection: close\t\r\n", false},
             {"1.1", "Connection: close \t \r\n", false},
             {"1.1", "Connection: close\t, te\r\n", false},
             {"1.1", "Connection: te\t,\tclose\t\r\n", false},
             {"1.0", "Connection: keep-alive\t\r\n", true},
             {"1.0", "Connection: keep-alive\t, te\r\n", true},
             // `close` ends at that whitespace whatever follows it, another word included (Huly QB-1463): not a list, and
             // closing is what loses nothing. `keep-alive` is not read out of such a word pair.
             {"1.1", "Connection: close x\r\n", false},
             {"1.1", "Connection: close\tx\r\n", false},
             {"1.1", "Connection: te, close x, y\r\n", false},
             {"1.0", "Connection: keep-alive, close x\r\n", false},
             {"1.0", "Connection: keep-alive x\r\n", false},
             {"1.0", "Connection: keep-alive\tx\r\n", false},
             // The controls, as they were.
             {"1.0", "Connection: keep-alive\r\n", true},
             {"1.0", "Connection: keep-alive , te\r\n", true},
             {"1.0", "", false},
             {"1.0", "Connection: close\r\n", false},
             {"1.1", "", true},
             {"1.1", "Connection: keep-alive\r\n", true},
             {"1.1", "Connection: close\r\n", false},
             {"1.1", "Connection: close , te\r\n", false},
             {"1.1", "Connection: closed\t\r\n", true}, // no option of that name
             {"1.1", "Connection: x close\r\n", true}   // nor one that begins with it
         }) {
        EXPECT_EQ(request_keeps(row.version, row.fields), row.kept) << "request HTTP/" << row.version << " " << row.fields;
        EXPECT_EQ(response_keeps(row.version, row.fields), row.kept) << "response HTTP/" << row.version << " " << row.fields;
    }
    // `upgrade` too: a request whose option is followed by a HTAB is an upgrade -- `upgrade`, which the WebSocket handshake
    // reads, set -- where it read false. The controls: the option alone, and followed by another octet (no `upgrade` then).
    for (auto const &[fields, upgrade] : std::vector<std::pair<std::string, bool>>{
             {"Connection: Upgrade\t\r\nUpgrade: websocket\r\n", true},
             {"Connection: keep-alive, Upgrade\t\r\nUpgrade: websocket\r\n", true},
             {"Connection: Upgrade\r\nUpgrade: websocket\r\n", true},
             {"Connection: Upgrade\tx\r\nUpgrade: websocket\r\n", false}
         }) {
        const std::string                                wire = "GET / HTTP/1.1\r\nHost: h\r\n" + fields + "\r\n";
        RefusingServerFakeIO                             io;
        qb::protocol::http::server<RefusingServerFakeIO> proto(io);
        feed(io, wire);
        EXPECT_GT(step(proto, io), 0u) << wire;
        ASSERT_EQ(io.request_count, 1) << wire;
        ASSERT_TRUE(io.last_request.has_value()) << wire;
        EXPECT_EQ(io.last_request->upgrade, upgrade) << wire;
    }
}

// What the session's keep-alive override relies on: an HTTP/1.1 request the parser does not keep carries a Connection or
// a Proxy-Connection field -- nothing else ends an HTTP/1.1 request's connection -- so a request with neither that is not
// kept is an HTTP/1.0 one, whatever else it carries.
TEST(Http1ProtocolFraming, AnHttp11RequestThatIsNotKeptCarriesAConnectionOrAProxyConnectionField) {
    int not_kept = 0, kept = 0;
    for (const char *version : {"1.1", "1.0"})
        for (const char *connection :
             {"", "Connection: close\r\n", "Connection: te, close\r\n", "Connection: keep-alive\r\n", "Connection: te\r\n",
              "Proxy-Connection: close\r\n", "Proxy-Connection: keep-alive\r\n", "Connection: upgrade\r\nUpgrade: x\r\n"})
            for (const char *framing :
                 {"\r\n", "Content-Length: 3\r\n\r\nabc", "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
                  "Expect: 100-continue\r\nContent-Length: 3\r\n\r\nabc", "Keep-Alive: timeout=1\r\n\r\n"}) {
                const std::string wire = std::string("POST /x HTTP/") + version + "\r\nHost: h\r\n" + connection + framing;
                ServerFakeIO      io;
                qb::protocol::http::server<ServerFakeIO> proto(io);
                feed(io, wire);
                ASSERT_GT(step(proto, io), 0u) << wire;
                ASSERT_TRUE(io.last_request.has_value()) << wire;
                auto const &request = *io.last_request;
                ++(request.keep_alive ? kept : not_kept);
                if (request.minor_version != 0) {
                    EXPECT_TRUE(request.keep_alive || request.has_header("Connection") || request.has_header("Proxy-Connection")) << wire;
                }
            }
    EXPECT_GT(kept, 0);
    EXPECT_GT(not_kept, 0) << "the table holds no request that is not kept";
    { // And HTTP/1.1 is the only version past 1.0 a request is read with: llhttp refuses any other minor version.
        RefusingServerFakeIO                             io;
        qb::protocol::http::server<RefusingServerFakeIO> proto(io);
        feed(io, "GET /x HTTP/1.2\r\nHost: h\r\n\r\n");
        EXPECT_EQ(step(proto, io), 0u);
        EXPECT_EQ(io.request_count, 0);
        EXPECT_EQ(io.refusals, std::vector<int>{400});
    }
    // The control: an HTTP/1.0 request with neither field is not kept -- the silence the override fills.
    ServerFakeIO                             io;
    qb::protocol::http::server<ServerFakeIO> proto(io);
    feed(io, "GET /x HTTP/1.0\r\nHost: h\r\n\r\n");
    ASSERT_GT(step(proto, io), 0u);
    ASSERT_TRUE(io.last_request.has_value());
    EXPECT_FALSE(io.last_request->keep_alive);
    EXPECT_FALSE(io.last_request->has_header("Connection") || io.last_request->has_header("Proxy-Connection"));
}

// `chunked` named twice is no framing (RFC 9112 §6.1: a sender applies it once): 400, not the 501 of a coding the server does
// not implement before a final `chunked` (§6.1). llhttp refuses both shapes of it for a request before the parser's own scan
// is reached (ARequestWhoseFramingIsRefusedIsAnswered); the scan's own verdict is read here behind an llhttp told to let
// every Transfer-Encoding through, which qb never does. It answered 501 for each (Huly QB-1248).
TEST(Http1ProtocolFraming, TheParsersOwnScanRefusesChunkedNamedTwiceWith400) {
    const auto status_of = [](std::string const &fields) {
        const std::string                   wire = "POST /u HTTP/1.1\r\nHost: h\r\n" + fields + "\r\n\r\n";
        qb::http::Parser<qb::http::Request> parser;
        http_set_lenient_transfer_encoding(static_cast<http_t *>(&parser), 1);
        (void) parser.parse(wire.data(), wire.size());
        return parser.refusal_status();
    };
    for (const char *twice :
         {"Transfer-Encoding: chunked, chunked", "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked",
          "Transfer-Encoding: CHUNKED,chunked", "Transfer-Encoding: gzip, chunked, chunked",
          "Transfer-Encoding: chunked, gzip\r\nTransfer-Encoding: chunked"})
        EXPECT_EQ(status_of(twice), 400) << twice;
    // The controls: a coding before a final `chunked` is 501, on one field line or two; `chunked` alone is accepted.
    EXPECT_EQ(status_of("Transfer-Encoding: gzip, chunked"), 501);
    EXPECT_EQ(status_of("Transfer-Encoding: gzip\r\nTransfer-Encoding: chunked"), 501);
    EXPECT_EQ(status_of("Transfer-Encoding: chunked"), 0);
    EXPECT_EQ(status_of("Transfer-Encoding: chunked,"), 0);
}

// What the parser holds of a header section while it reads one, on a connection that carries many (Huly QB-1284): the name and
// the value of the field it is at, whether the section has a Transfer-Encoding and a Cookie, and the last Host it accepted.
namespace http1_header_section_test {

using section = qb::http::detail::header_section;
using Lines   = std::vector<std::pair<std::string, std::vector<std::string>>>;

/// Parses one message with the parser alone, @p piece octets at a time, past the pause that ends its header section; returns
/// what llhttp said last: HPE_CB_MESSAGE_COMPLETE for a message with a body, HPE_PAUSED for one with none.
template <typename Message>
int
parse(qb::http::Parser<Message> &parser, std::string_view wire, std::size_t const piece = std::string_view::npos) {
    int code = HPE_OK;
    while (!wire.empty()) {
        auto const part = wire.substr(0, piece);
        code            = parser.parse(part.data(), part.size());
        if (code != HPE_OK && code != HPE_PAUSED)
            return code;
        std::size_t const read = code == HPE_PAUSED ? static_cast<std::size_t>(parser.error_pos - part.data()) : part.size();
        wire.remove_prefix(read);
        if (code == HPE_PAUSED && !wire.empty())
            parser.resume();
    }
    return code;
}

template <typename Message>
Lines
lines_of(Message const &message) {
    Lines lines;
    for (auto const &[name, values] : message.headers())
        lines.emplace_back(name, std::vector<std::string>(values.begin(), values.end()));
    std::sort(lines.begin(), lines.end());
    return lines;
}

} // namespace http1_header_section_test

// The map takes the name out of the parser's buffer, and leaves it there when it holds that name already -- a field sent twice:
// the next field still begins with nothing of it, wherever the next field is.
TEST(Http1ProtocolFraming, AFieldCarriesNoOctetOfTheOneBeforeIt) {
    using namespace http1_header_section_test;
    const std::string wire =
        "POST / HTTP/1.1\r\nHost: h\r\nX-R: one\r\nX-R: two\r\nX-B: three\r\nX-R:\r\nX-C: \r\nx-r: four\r\n"
        "X-A-Name-Longer-Than-Any-Small-Buffer-Holds: five\r\nx-a-name-longer-than-any-small-buffer-holds: six\r\n"
        "X-D: seven\r\nTransfer-Encoding: chunked\r\nX-R: eight\r\nx-R: nine\r\n\r\n0\r\nX-T: ten\r\nX-T: eleven\r\nX-U: twelve\r\n\r\n";
    const Lines expected = {
        {"host", {"h"}},
        {"transfer-encoding", {"chunked"}},
        {"x-a-name-longer-than-any-small-buffer-holds", {"five", "six"}},
        {"x-b", {"three"}},
        {"x-c", {""}},
        {"x-d", {"seven"}},
        {"x-r", {"one", "two", "", "four", "eight", "nine"}},
        {"x-t", {"ten", "eleven"}},
        {"x-u", {"twelve"}}
    };
    for (std::size_t const piece : {std::string::npos, std::size_t{1}, std::size_t{2}, std::size_t{7}}) {
        qb::http::Parser<qb::http::Request> parser;
        for (int message = 0; message < 3; ++message) { // the first field of a message follows the last trailer field of another
            ASSERT_EQ(parse(parser, wire, piece), HPE_CB_MESSAGE_COMPLETE) << piece << " octets at a time, message " << message;
            EXPECT_EQ(lines_of(parser.get_parsed_message()), expected) << piece << " octets at a time, message " << message;
            EXPECT_EQ(lines_of(parser.get_parsed_message().trailers()), (Lines{{"x-t", {"ten", "eleven"}}, {"x-u", {"twelve"}}}));
            parser.reset();
        }
        // A message refused in the middle of a name, of a value, and after a field sent twice; then one that is read.
        for (const char *refused :
             {"GET / HTTP/1.1\r\nHost: h\r\nX-R\x01: 1\r\n\r\n", "GET / HTTP/1.1\r\nHost: h\r\nX-R: 1\x01\r\n\r\n",
              "GET / HTTP/1.1\r\nHost: h\r\nX-R: 1\r\nX-R: 2\r\n\x01"}) {
            int const code = parse(parser, refused, piece);
            EXPECT_TRUE(code != HPE_OK && code != HPE_PAUSED && code != HPE_CB_MESSAGE_COMPLETE)
                << http_errno_name(static_cast<http_errno_t>(code));
            parser.reset();
            EXPECT_EQ(parse(parser, "GET / HTTP/1.1\r\nHost: h\r\nX-B: 1\r\n\r\n", piece), HPE_PAUSED);
            EXPECT_EQ(lines_of(parser.get_parsed_message()), (Lines{{"host", {"h"}}, {"x-b", {"1"}}}));
            parser.reset();
        }
    }
    // The same on a connection, where a Host that began with the octets of the last name would be no Host: 400.
    RefusingServerFakeIO                             io;
    qb::protocol::http::server<RefusingServerFakeIO> proto(io);
    for (int request = 1; request <= 3; ++request) {
        feed(io, "GET / HTTP/1.1\r\nHost: h\r\nX-R: 1\r\nX-R: 2\r\n\r\n");
        ASSERT_GT(step(proto, io), 0u);
        ASSERT_EQ(io.request_count, request);
        EXPECT_EQ(lines_of(*io.last_request), (Lines{{"host", {"h"}}, {"x-r", {"1", "2"}}}));
    }
    EXPECT_TRUE(io.refusals.empty());
}

// Whether a message has a Transfer-Encoding, and a request a Cookie, is what its own header section says: not its trailer
// section, nor the message before it, nor a name that has the length of either.
TEST(Http1ProtocolFraming, TheHeaderSectionAloneTellsATransferEncodingAndACookie) {
    using namespace http1_header_section_test;
    const std::string post = "POST / HTTP/1.1\r\nHost: h\r\n", chunk = "\r\n3\r\nabc\r\n0\r\n";
    struct Row {
        std::string wire;
        bool        transfer_encoding, cookie;
    };
    qb::http::Parser<qb::http::Request> parser; // one for every row: each is the message after the one before it
    for (Row const &row : std::vector<Row>{
             {"GET / HTTP/1.1\r\nHost: h\r\n\r\n", false, false},
             {post + "Cookie: a=1\r\nTransfer-Encoding: chunked\r\n" + chunk + "\r\n", true, true},
             {"GET / HTTP/1.1\r\nHost: h\r\n\r\n", false, false},
             {post + "tRANSFER-eNCODING: chunked\r\n" + chunk + "Cookie: a=1\r\ncookie: b=2\r\n\r\n", true, false},
             {"GET / HTTP/1.1\r\nHost: h\r\ncOOKIE: a=1\r\n\r\n", false, true},
             {"GET / HTTP/1.1\r\nHost: h\r\nX-Cook: a=1\r\nTransfer-Encodinh: chunked\r\n\r\n", false, false},
             {post + "Content-Length: 3\r\n\r\nabc", false, false}
         }) {
        int const code = parse(parser, row.wire);
        EXPECT_TRUE(code == HPE_PAUSED || code == HPE_CB_MESSAGE_COMPLETE) << http_errno_name(static_cast<http_errno_t>(code)) << "\n"
                                                                           << row.wire;
        EXPECT_EQ(section::has_transfer_encoding(parser), row.transfer_encoding) << row.wire;
        EXPECT_EQ(section::has_cookie(parser), row.cookie) << row.wire;
        parser.reset();
    }
    { // On a connection: a message with a length, or with none, after a chunked one, is framed as the first of a connection is.
        ServerFakeIO                             io;
        qb::protocol::http::server<ServerFakeIO> proto(io);
        for (std::string const &wire :
             {post + "Transfer-Encoding: chunked\r\nCookie: a=1\r\n" + chunk + "Cookie: b=2\r\n\r\n", post + "Content-Length: 3\r\n\r\nabc",
              post + "Cookie: c=3\r\n\r\n", post + "\r\n"}) {
            feed(io, wire);
            ASSERT_EQ(step(proto, io), wire.size()) << wire;
            EXPECT_EQ(io.last_request->body().size(), wire.find("abc") == std::string::npos ? 0u : 3u) << wire;
            EXPECT_EQ(io.last_request->cookies().size(), wire.find("\r\nCookie") == std::string::npos ? 0u : 1u) << wire;
        }
        EXPECT_EQ(io.request_count, 4);
    }
    { // A response with neither a length nor a coding lasts until its connection ends, though the one before it was chunked.
        ClientFakeIO                             io;
        qb::protocol::http::client<ClientFakeIO> proto(io);
        feed(io, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n" + chunk + "\r\n");
        ASSERT_GT(step(proto, io), 0u);
        feed(io, "HTTP/1.1 200 OK\r\n\r\nabc");
        EXPECT_EQ(step(proto, io), 0u) << "its end is the connection's";
        EXPECT_EQ(io.response_count, 1);
        EXPECT_TRUE(proto.ok());
    }
}

// One connection's requests, whatever Host each has: the value the parser keeps is one it accepted, and it is told by its octets.
TEST(Http1ProtocolFraming, AHostIsReadAsOnAFirstRequestWhateverTheOnesBeforeIt) {
    using namespace http1_header_section_test;
    const std::string                                       longest(253, 'h');
    const std::vector<std::pair<std::string, const char *>> table = {
        {"example.test", ""},
        {"example.test", ""},
        {"example.test/", "400"},
        {"example.test/", "400"},
        {"example.test", ""},
        {"", ""},
        {"example.test", ""},
        {"EXAMPLE.test", ""},
        {"example.tes", ""},
        {"example.test:80", ""},
        {"example.test:65536", "400"},
        {"example.test", ""},
        {"[2001:db8::1]:8080", ""},
        {"[2001:db8::1]:8080", ""},
        {"[2001:db8::1:8080", "400"},
        {"[2001:db8::1]:8080", ""},
        {longest + ":65535", ""},
        {longest + ":65535", ""},
        {longest + ":65536", "400"},
        {longest + ":65535", ""},
        {longest + "h:65535", ""},
        {longest + "h:65536", "400"},
        {longest + "h:65535", ""},
        {"u@example.test", "400"},
        {"h", ""},
        {"h h", "400"},
        {"h", ""}
    };
    qb::http::Parser<qb::http::Request> parser;
    for (int round = 0; round < 2; ++round)
        for (auto const &[host, refused] : table) {
            int const code = parse(parser, "GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n");
            EXPECT_EQ(parser.refusal_status(), *refused ? 400 : 0) << host;
            EXPECT_EQ(code == HPE_PAUSED, !*refused) << host;
            EXPECT_EQ(parser.get_parsed_message().header("Host"), host);
            parser.reset();
        }
    // Two Host fields, one the value kept, are two still, in either order; so is a field refused beside it.
    for (const char *two : {"Host: h\r\nHost: h\r\n", "Host: h\r\nHost: i\r\n", "Host: i\r\nHost: h\r\n", "Host: h/\r\nHost: h\r\n"}) {
        EXPECT_EQ(parse(parser, "GET / HTTP/1.1\r\nHost: h\r\n\r\n"), HPE_PAUSED);
        parser.reset();
        EXPECT_NE(parse(parser, std::string("GET / HTTP/1.1\r\n") + two + "\r\n"), HPE_PAUSED) << two;
        EXPECT_EQ(parser.refusal_status(), 400) << two;
        parser.reset();
    }
    // And with none, on a connection that has named one.
    EXPECT_NE(parse(parser, "GET / HTTP/1.1\r\n\r\n"), HPE_PAUSED);
    EXPECT_EQ(parser.refusal_status(), 400);
}

// What a request costs a connection that has read others, counted in allocations, the same on every machine: a time is not. The
// parser holds the Host it accepted, once and up to a bound; a cookie is read into the request's jar and into nothing else.
TEST(Http1ProtocolFraming, AConnectionsNextRequestPaysForItsOwnFieldsAlone) {
    if (!allocation_counter_is_live())
        GTEST_SKIP() << "the replaced operator new does not see the code's allocations on this toolchain";
#if defined(_ITERATOR_DEBUG_LEVEL) && _ITERATOR_DEBUG_LEVEL > 0
    GTEST_SKIP() << "Microsoft's debug library allocates for the iterators of every container";
#endif
    ServerFakeIO                             io;
    qb::protocol::http::server<ServerFakeIO> proto(io);
    const auto                               cost = [&](std::string const &fields) {
        const std::string wire = "GET / HTTP/1.1\r\n" + fields + "\r\n";
        feed(io, wire);
        const AllocScope  scope;
        std::size_t const read = step(proto, io);
        std::pair const   made{AllocScope::count(), AllocScope::bytes()};
        EXPECT_EQ(read, wire.size()) << fields;
        return made;
    };
    const auto host = [](std::size_t const size) {
        return "Host: " + std::string(size - 3, 'h') + ":80\r\n";
    };
    cost("Host: h\r\nX-A: " + std::string(700, 'v') + "\r\n"); // the parser's own buffers grown, for good
    for (std::size_t const size : {std::size_t{68}, std::size_t{200}, std::size_t{259}}) {
        auto const first = cost(host(size)), next = cost(host(size));
        EXPECT_EQ(first.first, next.first + 1) << "a host of " << size << " octets is kept once";
        EXPECT_LE(first.second, next.second + size + 32) << "in a block of its size, however long the one before it";
        EXPECT_EQ(cost(host(size)), next) << size;
    }
    EXPECT_EQ(cost(host(100)), cost(host(100))) << "a shorter one is kept in the block there is";
    for (std::size_t const size : {std::size_t{260}, std::size_t{600}}) { // the second is past what any library's block of 259 holds
        auto const past = cost(host(size));
        EXPECT_EQ(cost(host(size)), past) << "one past the longest host and a port is not kept: " << size;
    }
    EXPECT_EQ(cost(host(259)), cost(host(259))) << "and took the place of none";

    const std::string h = "Host: h\r\n";
    cost(h);
    auto const two = cost(h + "Cookie: a=b; c=d\r\n");
    EXPECT_EQ(cost(h + "Cookie: a=b; c=d; e=f\r\n").first, two.first + 1) << "a cookie costs its place in the jar";
}

// ===========================================================================
// A declared length of 2^64-1, and any length no buffer can follow (Huly QB-1280). llhttp stores
// `Content-Length: 18446744073709551615` exactly, and it is a length like another: every declared length meets the body
// limit, and the framing checks that the header section and the declared length fit in a size_t together before it adds
// them. With the limit disabled, a length past `SIZE_MAX - body_offset` is refused, 413 -- as one the io's read cap
// cannot hold is (below).
// ===========================================================================

namespace http1_qb1280_framing_test {
constexpr std::string_view max_length = "18446744073709551615"; // 2^64-1

[[nodiscard]] std::string
request_head(std::string_view length) {
    return "POST /upload HTTP/1.1\r\nHost: h\r\nContent-Length: " + std::string(length) + "\r\n\r\n";
}

[[nodiscard]] std::string
response_head(std::string_view length) {
    return "HTTP/1.1 200 OK\r\nContent-Length: " + std::string(length) + "\r\n\r\n";
}

/// The length that ends exactly at SIZE_MAX after @p head's own bytes (plus @p over): the same digit count either way.
[[nodiscard]] std::string
length_reaching_size_max(std::string (*head)(std::string_view), std::size_t over) {
    const auto size = head(max_length).size(); // 20 digits, as every length near 2^64
    return std::to_string(std::numeric_limits<std::size_t>::max() - size + over);
}

/// A server's io that tells a read cap -- 64 KiB, or the largest size for none -- as a session of qb-io's would.
struct CappedServerFakeIO {
    using base_io_t = CappedServerFakeIO;

    qb::allocator::pipe<char>        input;
    qb::http::request_limits         limits;
    std::size_t                      cap           = 64 * 1024;
    int                              request_count = 0;
    std::optional<qb::http::Request> last_request;
    std::vector<int>                 refusals;

    qb::allocator::pipe<char> &
    in() noexcept {
        return input;
    }

    [[nodiscard]] qb::http::request_limits const &
    http_request_limits() const noexcept {
        return limits;
    }

    [[nodiscard]] std::size_t
    max_read_buffer_size() const noexcept {
        return cap;
    }

    void
    http1_refuse_request(qb::http::Status status) noexcept {
        refusals.push_back(status.code());
    }

    void
    on(qb::http::Request &&request) {
        ++request_count;
        last_request = std::move(request);
    }
};

/// A client's io that tells its limits and a read cap.
struct CappedClientFakeIO {
    using base_io_t = CappedClientFakeIO;

    qb::allocator::pipe<char> input;
    qb::http::request_limits  limits;
    std::size_t               cap            = 64 * 1024;
    int                       response_count = 0;

    qb::allocator::pipe<char> &
    in() noexcept {
        return input;
    }

    [[nodiscard]] qb::http::request_limits const &
    http_request_limits() const noexcept {
        return limits;
    }

    [[nodiscard]] std::size_t
    max_read_buffer_size() const noexcept {
        return cap;
    }

    void
    on(qb::http::Response &&) {
        ++response_count;
    }
};
} // namespace http1_qb1280_framing_test

// Every declared length meets the body's bound, 2^64-1 included, whatever the method (Huly QB-1280). llhttp starts each
// message at a length of 0 and stores a declared one exactly: 2^64-1 is a length a peer declared, never "no length". A GET
// and a POST are refused by the bound, 413; a CONNECT that declares content by its own rule, 400.
TEST(Http1ProtocolFraming, ARequestDeclaring2To64Minus1IsRefusedWhateverItsMethodAndWhatFollowsIsNoRequest) {
    using namespace http1_qb1280_framing_test;
    const auto refusals_of = [](std::string const &wire) {
        RefusingServerFakeIO                             io;
        qb::protocol::http::server<RefusingServerFakeIO> proto(io);
        feed(io, wire);
        EXPECT_EQ(step(proto, io), 0u) << wire;
        EXPECT_TRUE(proto.ok()) << "the io answers the refusal before the connection ends";
        EXPECT_EQ(step(proto, io), 0u) << wire;
        EXPECT_EQ(io.request_count, 0) << "the bytes behind the header section were served as a request: " << wire;
        return io.refusals;
    };
    const std::string length = "Content-Length: " + std::string(max_length) + "\r\n\r\n";
    const std::string next   = "GET /next HTTP/1.1\r\nHost: h\r\n\r\n";
    EXPECT_EQ(refusals_of("GET /r HTTP/1.1\r\nHost: h\r\n" + length + next), std::vector<int>{413});
    EXPECT_EQ(refusals_of("POST /r HTTP/1.1\r\nHost: h\r\n" + length + next), std::vector<int>{413});
    // Whether this parser refuses a CONNECT that declares content: asked with a length of 5, no octet of it sent.
    const bool connect_rule = refusals_of("CONNECT h:443 HTTP/1.1\r\nHost: h:443\r\nContent-Length: 5\r\n\r\n") == std::vector<int>{400};
    EXPECT_EQ(refusals_of("CONNECT h:443 HTTP/1.1\r\nHost: h:443\r\n" + length + next), std::vector<int>{connect_rule ? 400 : 413});
}

TEST(Http1ProtocolFraming, AResponseDeclaring2To64Minus1IsRefused) {
    using namespace http1_qb1280_framing_test;
    ClientFakeIO                             io;
    qb::protocol::http::client<ClientFakeIO> proto(io);
    feed(io, response_head(max_length) + "abc");

    EXPECT_EQ(step(proto, io), 0u);
    EXPECT_EQ(io.response_count, 0);
    EXPECT_FALSE(proto.ok()) << "a response past the body limit was taken";
}

// With the body limit disabled (0, read as none) and an io whose read cap is none, the declared length passes both; the
// framing refuses a length that no buffer can follow after the header section -- 413 on the server, a failure on the
// client -- and waits for one that can.
TEST(Http1ProtocolFraming, WithTheBodyLimitDisabledALengthNoBufferCanFollowIsRefused) {
    using namespace http1_qb1280_framing_test;
    const auto past_request  = length_reaching_size_max(request_head, 1);
    const auto past_response = length_reaching_size_max(response_head, 1);
    for (std::string const &length : {std::string(max_length), past_request}) {
        CappedServerFakeIO io;
        io.limits.max_body_size = 0;
        io.cap                  = std::numeric_limits<std::size_t>::max();
        qb::protocol::http::server<CappedServerFakeIO> proto(io);
        feed(io, request_head(length) + "GET /next HTTP/1.1\r\nHost: h\r\n\r\n");
        EXPECT_EQ(step(proto, io), 0u) << length;
        EXPECT_EQ(io.refusals, std::vector<int>{413}) << "a length no buffer can follow was framed: " << length;
        EXPECT_TRUE(proto.ok()) << "the io answers the refusal before the connection ends";
        EXPECT_EQ(io.request_count, 0) << length;
        EXPECT_EQ(step(proto, io), 0u) << length;
        EXPECT_EQ(io.request_count, 0) << "the body's bytes were read as a request: " << length;
    }
    for (std::string const &length : {std::string(max_length), past_response}) {
        CappedClientFakeIO io;
        io.limits.max_body_size = 0;
        io.cap                  = std::numeric_limits<std::size_t>::max();
        qb::protocol::http::client<CappedClientFakeIO> proto(io);
        feed(io, response_head(length) + "abc");
        EXPECT_EQ(step(proto, io), 0u) << length;
        EXPECT_FALSE(proto.ok()) << "a length no buffer can follow was framed: " << length;
        EXPECT_EQ(io.response_count, 0) << length;
    }
}

// The boundary: a length that ends exactly at SIZE_MAX after the header section is one a buffer could follow -- the
// protocol waits for its body, as for any length.
TEST(Http1ProtocolFraming, WithTheBodyLimitDisabledALengthEndingAtSizeMaxWaitsForItsBody) {
    using namespace http1_qb1280_framing_test;
    {
        CappedServerFakeIO io;
        io.limits.max_body_size = 0;
        io.cap                  = std::numeric_limits<std::size_t>::max();
        qb::protocol::http::server<CappedServerFakeIO> proto(io);
        feed(io, request_head(length_reaching_size_max(request_head, 0)) + "abc");
        EXPECT_EQ(step(proto, io), 0u);
        EXPECT_TRUE(proto.ok());
        EXPECT_EQ(io.request_count, 0);
    }
    {
        CappedClientFakeIO io;
        io.limits.max_body_size = 0;
        io.cap                  = std::numeric_limits<std::size_t>::max();
        qb::protocol::http::client<CappedClientFakeIO> proto(io);
        feed(io, response_head(length_reaching_size_max(response_head, 0)) + "abc");
        EXPECT_EQ(step(proto, io), 0u);
        EXPECT_TRUE(proto.ok());
        EXPECT_EQ(io.response_count, 0);
    }
}

// A chunked message's framing is not held (Huly QB-1280). Once llhttp has read the bytes it was handed, the protocol
// drops them from its input -- the header section, the chunk sizes, their extensions, the CRLFs -- and the parser keeps
// the body it decoded: a message holds its body, under the body's bound, and what one read brought. Each test feeds what a
// server reads, 64 KiB at a time, and reads the input's size after each step.
namespace http1_qb1280_chunk_framing_test {
constexpr std::size_t kRead = 64 * 1024;

/// Feeds @p wire in reads of 64 KiB, a framing step after each; the largest input the protocol held after a step.
template <typename Protocol, typename FakeIO>
std::size_t
held_after_each_read(Protocol &proto, FakeIO &io, std::string_view wire) {
    std::size_t peak = 0;
    for (std::size_t at = 0; at < wire.size(); at += kRead) {
        feed(io, wire.substr(at, kRead));
        while (step(proto, io) > 0) {
        }
        peak = std::max(peak, io.input.size());
    }
    return peak;
}

const std::string head = "POST /up HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n";

/// 500 chunks of 2000 octets, each behind a size line of 4000 -- its credit is 4016, so the debt stays at 0: 2 MB of
/// framing, every octet of it inside the rules, for a body of 1 MB.
[[nodiscard]] std::string
framed_two_to_one() {
    const std::string chunk = "7d0;a=" + std::string(4000 - 8, 'e') + "\r\n" + std::string(2000, 'b') + "\r\n";
    std::string       body;
    for (int i = 0; i < 500; ++i)
        body += chunk;
    return body + "0\r\n\r\n";
}
} // namespace http1_qb1280_chunk_framing_test

// A body that is SERVED, with megabytes of framing the rules allow: the input never holds more than a read brought,
// so the message holds a read and its body -- 64 KiB and the body's bound -- whatever its framing weighs.
TEST(Http1ProtocolFraming, TheFramingOfABodyThatIsServedIsNotHeld) {
    using namespace http1_qb1280_chunk_framing_test;
    RefusingServerFakeIO                             io;
    qb::protocol::http::server<RefusingServerFakeIO> proto(io);
    io.limits.max_body_size = 1024 * 1024;
    const auto peak         = held_after_each_read(proto, io, head + framed_two_to_one());
    ASSERT_EQ(io.request_count, 1) << "a body inside every rule was refused";
    EXPECT_TRUE(io.refusals.empty());
    EXPECT_EQ(io.last_request->body().size(), 500u * 2000);
    EXPECT_LE(peak, kRead) << "the input held " << peak << " octets of a message whose body is 1 MB under a limit of 1 MiB";
}

TEST(Http1ProtocolFraming, TheFramingOfAResponseThatIsDeliveredIsNotHeld) {
    using namespace http1_qb1280_chunk_framing_test;
    ClientFakeIO                             io;
    qb::protocol::http::client<ClientFakeIO> proto(io);
    const auto peak = held_after_each_read(proto, io, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + framed_two_to_one());
    ASSERT_EQ(io.response_count, 1);
    EXPECT_EQ(io.last_response->body().size(), 500u * 2000);
    EXPECT_LE(peak, kRead) << "the input held " << peak << " octets of a response of 1 MB";
}

// The control: what follows the last chunk is the next request's, and stays to be framed; a refusal of a later chunk
// still answers; a response's chunked framing is dropped the same way on the client.
TEST(Http1ProtocolFraming, WhatFollowsTheLastChunkIsStillFramed) {
    using namespace http1_qb1280_chunk_framing_test;
    RefusingServerFakeIO                             io;
    qb::protocol::http::server<RefusingServerFakeIO> proto(io);
    feed(io, head + "3\r\nabc\r\n");
    EXPECT_EQ(step(proto, io), 0u);
    EXPECT_EQ(io.input.size(), 0u) << "the bytes llhttp read were kept";
    feed(io, "2\r\nde\r\n0\r\n\r\nGET /next HTTP/1.1\r\nHost: h\r\n\r\n");
    EXPECT_GT(step(proto, io), 0u);
    ASSERT_EQ(io.request_count, 1);
    EXPECT_EQ(io.last_request->body().as<std::string>(), "abcde");
    EXPECT_GT(step(proto, io), 0u);
    ASSERT_EQ(io.request_count, 2) << "the request after the chunked one was lost";
    EXPECT_EQ(io.last_request->uri().path(), "/next");

    RefusingServerFakeIO                             limited;
    qb::protocol::http::server<RefusingServerFakeIO> refusing(limited);
    limited.limits.max_body_size = 4;
    feed(limited, head + "3\r\nabc\r\n");
    EXPECT_EQ(step(refusing, limited), 0u);
    feed(limited, "3\r\ndef\r\n");
    EXPECT_EQ(step(refusing, limited), 0u);
    EXPECT_EQ(limited.refusals, std::vector<int>{413}) << "the body limit across reads";

    ClientFakeIO                             client_io;
    qb::protocol::http::client<ClientFakeIO> client(client_io);
    feed(client_io,
         "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;a=" + std::string(4000, 'e')); // a size line in progress, under its limit
    EXPECT_EQ(step(client, client_io), 0u);
    EXPECT_EQ(client_io.input.size(), 0u) << "a response's chunk-size line was held";
    feed(client_io, "\r\nabc\r\n0\r\n\r\n");
    EXPECT_GT(step(client, client_io), 0u);
    ASSERT_EQ(client_io.response_count, 1);
    EXPECT_EQ(client_io.last_response->body().as<std::string>(), "abc");
}

// A chunked body's framing is held to Go's rules (Huly QB-1280; net/http/internal/chunked.go). A
// chunk's size line -- its size, its extensions, its CRLF -- is 4096 octets at most, counted while it is in progress, so
// an endless one is cut where no end can keep it under them; its size has 16 hex digits at most, leading zeros
// included. And each line's octets join a debt that its chunk's credit -- 16 octets and twice the chunk's size -- pays
// down to 0 and no further (no credit is banked): past 16 KiB the body is refused. All stop at the last chunk's line:
// the trailer section is held by the field limits and by the raw octets they allow (below). A request refused is
// answered 400 and a response fails. Releasing the framing (above) bounds what a message holds; this bounds the octets a
// body may take to read.
namespace http1_qb1280_framing_budget_test {
using http1_qb1280_chunk_framing_test::head;
using http1_qb1280_chunk_framing_test::held_after_each_read;
constexpr std::size_t kBudget = 16 * 1024;

struct Outcome {
    int              dispatched = 0;
    std::vector<int> refusals;
    std::size_t      body = 0;
    std::size_t      peak = 0; ///< the largest input held after a read (0 for a request fed whole)
};

/// The request @p wire, fed a read of 64 KiB at a time, or whole when @p whole.
Outcome
serve(std::string const &wire, bool whole = false, std::size_t body_limit = 0) {
    RefusingServerFakeIO                             io;
    qb::protocol::http::server<RefusingServerFakeIO> proto(io);
    io.limits.max_body_size = body_limit ? body_limit : 100 * 1024 * 1024;
    std::size_t peak        = 0;
    if (whole) {
        feed(io, wire);
        while (step(proto, io) > 0) {
        }
    } else
        peak = held_after_each_read(proto, io, wire);
    return {io.request_count, io.refusals, io.last_request ? io.last_request->body().size() : 0, peak};
}
} // namespace http1_qb1280_framing_budget_test

TEST(Http1ProtocolFraming, ALineThatNeverEndsIsCutAtItsLimit) {
    using namespace http1_qb1280_framing_budget_test;
    for (const char *start : {"1;a=", ""}) { // an extension, then leading zeros (the size's own digits)
        const char  fill = *start ? 'e' : '0';
        std::string wire = head + start + std::string(4 * 1024 * 1024, fill); // never a CRLF
        const auto  got  = serve(wire);
        EXPECT_EQ(got.dispatched, 0) << start;
        EXPECT_EQ(got.refusals, std::vector<int>{400}) << '[' << start << "]: a line of 4 MiB with no end was read to its end";
        EXPECT_EQ(got.peak, 0u) << '[' << start << "]: refused by its first read, which holds nothing";
    }
}

TEST(Http1ProtocolFraming, ManyModerateExtensionsPassTheFramingBudget) {
    using namespace http1_qb1280_framing_budget_test;
    std::string wire = head;
    for (int i = 0; i < 64; ++i) // 1 KiB of extension per byte of data: 64 KiB of framing for 64 bytes
        wire += "1;a=" + std::string(1024, 'e') + "\r\nx\r\n";
    wire += "0\r\n\r\n";
    const auto got = serve(wire, true);
    EXPECT_EQ(got.dispatched, 0);
    EXPECT_EQ(got.refusals, std::vector<int>{400}) << "64 KiB of extensions for 64 bytes of data";
}

TEST(Http1ProtocolFraming, TheFramingBudgetIsSixteenKiBPastTheCredit) {
    using namespace http1_qb1280_framing_budget_test;
    // Chunks of one byte: the credit of each is 16 + 2, its line `1;a=<n>\r\n` is 6 + n octets. Four lines of 4096, the
    // longest taken, leave a debt of 4 x 4078 = 16312; a fifth of 90 brings it to 16 KiB exactly, which is taken, and one
    // octet more is refused.
    std::string four = head;
    for (int i = 0; i < 4; ++i)
        four += "1;a=" + std::string(4096 - 6, 'e') + "\r\nx\r\n";
    const std::size_t at_budget = kBudget - 4 * (4096 - 18) + 18 - 6;
    const auto        taken     = serve(four + "1;a=" + std::string(at_budget, 'e') + "\r\nx\r\n0\r\n\r\n", true);
    EXPECT_EQ(taken.dispatched, 1) << "a debt of 16 KiB exactly was refused";
    EXPECT_TRUE(taken.refusals.empty());
    const auto refused = serve(four + "1;a=" + std::string(at_budget + 1, 'e') + "\r\nx\r\n0\r\n\r\n", true);
    EXPECT_EQ(refused.dispatched, 0);
    EXPECT_EQ(refused.refusals, std::vector<int>{400});
}

TEST(Http1ProtocolFraming, CreditIsNotBanked) {
    using namespace http1_qb1280_framing_budget_test;
    // A chunk of 64 KiB earns 128 KiB of credit, spent on its own line: what follows starts from a debt of 0.
    std::string wire = head + "10000\r\n" + std::string(64 * 1024, 'd') + "\r\n";
    for (int i = 0; i < 32; ++i) // 32 KiB of extensions on chunks of one byte after it
        wire += "1;a=" + std::string(1024, 'e') + "\r\nx\r\n";
    wire += "0\r\n\r\n";
    const auto got = serve(wire, true);
    EXPECT_EQ(got.dispatched, 0) << "the first chunk's credit paid for the extensions after it";
    EXPECT_EQ(got.refusals, std::vector<int>{400});
}

// The controls: what a client streams or sends with care stays inside the budget.
TEST(Http1ProtocolFraming, LegitimateChunkingStaysInsideTheFramingBudget) {
    using namespace http1_qb1280_framing_budget_test;
    std::string bytes = head; // a byte at a time over 64 KiB: 5 bytes of framing for each
    for (int i = 0; i < 64 * 1024; ++i)
        bytes += "1\r\nx\r\n";
    bytes += "0\r\n\r\n";
    const auto one = serve(bytes);
    EXPECT_EQ(one.dispatched, 1) << "a body streamed a byte at a time was refused";
    EXPECT_EQ(one.body, 64u * 1024);
    EXPECT_LE(one.peak, http1_qb1280_chunk_framing_test::kRead) << "its framing, five octets for each of its own, was held";

    std::string named = head; // short extensions on every chunk
    for (int i = 0; i < 4096; ++i)
        named += "5;name=value\r\nhello\r\n";
    named += "0\r\n\r\n";
    const auto ext = serve(named);
    EXPECT_EQ(ext.dispatched, 1) << "short extensions were refused";
    EXPECT_EQ(ext.body, 4096u * 5);

    { // lines that straddle the reads: each read of 997 bytes ends inside a line, whose bytes count once
        std::string wire = head;
        for (int i = 0; i < 4096; ++i)
            wire += "10;name=0123456789abcdef\r\n" + std::string(16, 'q') + "\r\n";
        wire += "0\r\n\r\n";
        RefusingServerFakeIO                             io;
        qb::protocol::http::server<RefusingServerFakeIO> proto(io);
        for (std::size_t at = 0; at < wire.size(); at += 997) {
            feed(io, std::string_view(wire).substr(at, 997));
            while (step(proto, io) > 0) {
            }
        }
        EXPECT_EQ(io.request_count, 1) << "lines read across reads were counted twice";
        EXPECT_TRUE(io.refusals.empty());
    }

    std::string zeros = head + "0000000000000004\r\nabcd\r\n0\r\n\r\n"; // a size padded with zeros to 16 digits, the most a size has
    EXPECT_EQ(serve(zeros, true).dispatched, 1);

    std::string big = head + "100000\r\n" + std::string(1024 * 1024, 'b') + "\r\n0\r\n\r\n"; // plain chunked, one chunk of 1 MiB
    EXPECT_EQ(serve(big).dispatched, 1);

    std::string trailed = head + "3\r\nabc\r\n0\r\n"; // a trailer section near its own limits is not framing
    for (int i = 0; i < 90; ++i)
        trailed += "X-T" + std::to_string(i) + ": " + std::string(8000, 't') + "\r\n";
    trailed += "\r\n";
    const auto trailers = serve(trailed);
    EXPECT_EQ(trailers.dispatched, 1) << "a trailer section of 720 KB, inside its field limits, was refused";
    EXPECT_TRUE(trailers.refusals.empty());
}

// The count starts at the end of the header section (Huly QB-1280): llhttp marks a body chunked as soon as it reads the
// `Transfer-Encoding` field, and the fields after it -- 40 KiB of them here, fed in reads of 997 bytes, each read ending inside
// a field -- are the header section's, held by the field limits, not the body's framing.
TEST(Http1ProtocolFraming, AChunkedRequestsHeaderSectionIsNoFraming) {
    std::string wire = "POST /upload HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n";
    for (int i = 0; i < 40; ++i)
        wire += "X-F" + std::to_string(i) + ": " + std::string(1024, 'h') + "\r\n";
    wire += "\r\n5\r\nhello\r\n0\r\n\r\n";
    RefusingServerFakeIO                             io;
    qb::protocol::http::server<RefusingServerFakeIO> proto(io);
    for (std::size_t at = 0; at < wire.size(); at += 997) {
        feed(io, std::string_view(wire).substr(at, 997));
        while (step(proto, io) > 0) {
        }
    }
    EXPECT_EQ(io.request_count, 1) << "a chunked request's header section was counted as framing";
    EXPECT_TRUE(io.refusals.empty());
    ASSERT_TRUE(io.last_request.has_value());
    EXPECT_EQ(io.last_request->body().as<std::string>(), "hello");
}

TEST(Http1ProtocolFraming, AResponsePastTheFramingBudgetFails) {
    ClientFakeIO                             io;
    qb::protocol::http::client<ClientFakeIO> proto(io);
    std::string                              wire = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    for (int i = 0; i < 64; ++i) // each line under its limit, 64 KiB of them for 64 bytes
        wire += "1;a=" + std::string(1024, 'e') + "\r\nx\r\n";
    feed(io, wire + "0\r\n\r\n");
    EXPECT_EQ(step(proto, io), 0u);
    EXPECT_FALSE(proto.ok()) << "a response's framing past the budget was read";
    EXPECT_EQ(io.response_count, 0);

    ClientFakeIO                             long_line_io;
    qb::protocol::http::client<ClientFakeIO> long_line(long_line_io);
    feed(long_line_io, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;a=" + std::string(4096, 'e') + "\r\nx\r\n0\r\n\r\n");
    EXPECT_EQ(step(long_line, long_line_io), 0u);
    EXPECT_FALSE(long_line.ok()) << "a response's size line past its limit was read";
    EXPECT_EQ(long_line_io.response_count, 0);
}

// ===========================================================================
// Every rule is a function of the message's octets (Huly QB-1280): what a message is answered -- served or refused, with
// which status, with which body and trailer section -- does not depend on where the reads cut it, and the answer falls
// with the read that brings the octet that decides it. A size line is held to its own limits while it is read and
// settled where it ends, the last chunk's included; a chunk's credit is spent once, however its data arrives; a line's
// own verdict, 400, comes before any bound on its chunk -- the chunk limit, the body's bound: 413 -- wherever the reads
// cut; and a section is handed to the parser up to the raw octets its limits allow, no further.
// ===========================================================================
namespace http1_qb1280_framing_rules_test {
using http1_qb1280_chunk_framing_test::head;
constexpr std::size_t kLine   = 4096;             // the longest size line taken: its size, its extensions, its CRLF
constexpr std::size_t kBudget = 16 * 1024;        // the debt past the credits
constexpr std::size_t kNear   = 4 * (kLine - 18); // 16312: the debt of four chunks of one octet, each line at its longest
constexpr std::size_t kAfter  = kNear + 4 - 144;  // 16172: with a chunk of 64 octets behind them (its line brings 4, its credit pays 144)

/// A chunk of one octet whose size line is @p line octets, its CRLF included: a credit of 18.
[[nodiscard]] std::string
chunk_of_one(std::size_t line) {
    return "1;a=" + std::string(line - 6, 'e') + "\r\nx\r\n";
}

/// The last chunk, its size line of @p line octets, and the end of the body: a credit of 16.
[[nodiscard]] std::string
last_chunk(std::size_t line) {
    return "0;a=" + std::string(line - 6, 'e') + "\r\n\r\n";
}

/// Four chunks of one octet, each line at its longest: a debt of 16312, 72 under the budget.
[[nodiscard]] std::string
near_the_budget() {
    std::string wire = head;
    for (int i = 0; i < 4; ++i)
        wire += chunk_of_one(kLine);
    return wire;
}

/// Limits small enough to write a section at its bound by hand: a target of 64 octets, a field name and a field value
/// of 32 each, 4 fields. A header section may take 64 + 64 + 4 x 68 + 2 = 402 raw octets, a trailer section 274.
[[nodiscard]] qb::http::request_limits
small_sections() {
    qb::http::request_limits limits;
    limits.max_url_length          = 64;
    limits.max_header_name_length  = 32;
    limits.max_header_value_length = 32;
    limits.max_headers_count       = 4;
    return limits;
}
constexpr std::size_t kHeaderBound = 64 + 64 + 4 * (32 + 32 + 4) + 2, kTrailerBound = 4 * (32 + 32 + 4) + 2;

struct Verdict {
    int              dispatched = 0;
    std::vector<int> refusals;
    std::string      body;     ///< the body the request was served with
    std::string      trailers; ///< its trailer section: `name=value;` for each field, sorted
    std::size_t      fed = 0;  ///< the octets fed when the answer fell
};

/// The request @p wire under @p limits, fed in the pieces that end at @p cuts (ascending) and then its rest, a framing
/// step after each.
[[nodiscard]] Verdict
serve_cut(std::string const &wire, std::vector<std::size_t> const &cuts, qb::http::request_limits const &limits = {}) {
    RefusingServerFakeIO                             io;
    qb::protocol::http::server<RefusingServerFakeIO> proto(io);
    io.limits = limits;
    Verdict     verdict;
    std::size_t from  = 0;
    const auto  piece = [&](std::size_t to) {
        if (to <= from || to > wire.size())
            return;
        feed(io, std::string_view(wire).substr(from, to - from));
        from = to;
        while (step(proto, io) > 0) {
        }
        if (verdict.fed == 0 && (io.request_count != 0 || !io.refusals.empty()))
            verdict.fed = to;
    };
    for (const auto cut : cuts)
        piece(cut);
    piece(wire.size());
    verdict.dispatched = io.request_count;
    verdict.refusals   = io.refusals;
    if (io.last_request) {
        verdict.body = io.last_request->body().as<std::string>();
        std::vector<std::string> fields;
        if (io.last_request->has_trailers())
            for (auto const &[name, values] : io.last_request->trailers().headers())
                for (auto const &value : values)
                    fields.push_back(name + "=" + value + ";");
        std::sort(fields.begin(), fields.end());
        for (auto const &field : fields)
            verdict.trailers += field;
    }
    return verdict;
}

/// The cuts of a piece every @p stride octets.
[[nodiscard]] std::vector<std::size_t>
every(std::string const &wire, std::size_t stride) {
    std::vector<std::size_t> cuts;
    for (std::size_t at = stride; at < wire.size(); at += stride)
        cuts.push_back(at);
    return cuts;
}

struct Case {
    const char              *what;
    std::string              wire;
    int                      status; ///< 0: served
    qb::http::request_limits limits = {};
};

/// The messages at each rule's boundary.
[[nodiscard]] std::vector<Case>
boundary_cases() {
    const std::string one = head + "1\r\nx\r\n";
    // A chunk of 64 octets after the four lines: its line `40\r\n` brings 4, its credit pays 144: a debt of 16172.
    const std::string after_a_chunk = near_the_budget() + "40\r\n" + std::string(64, 'd') + "\r\n";
    std::vector<Case> cases{
        {"a plain body", head + "5\r\nhello\r\n3\r\nabc\r\n0\r\n\r\n", 0},
        {"a trailer section", head + "3\r\nabc\r\n0\r\nX-T: v\r\nX-U: w\r\n\r\n", 0},
        // a size line is 4096 octets at most: on the first chunk, on a later one, on the last
        {"a first line of 4096", head + chunk_of_one(kLine) + "0\r\n\r\n", 0},
        {"a first line of 4097", head + chunk_of_one(kLine + 1) + "0\r\n\r\n", 400},
        {"a later line of 4096", one + chunk_of_one(kLine) + "0\r\n\r\n", 0},
        {"a later line of 4097", one + chunk_of_one(kLine + 1) + "0\r\n\r\n", 400},
        {"a last line of 4096", one + last_chunk(kLine), 0},
        {"a last line of 4097", one + last_chunk(kLine + 1), 400},
        // a size has 16 hex digits at most, its leading zeros included
        {"a size of 16 digits", head + "0000000000000004\r\nabcd\r\n0\r\n\r\n", 0},
        {"a size of 17 digits", head + "00000000000000004\r\nabcd\r\n0\r\n\r\n", 400},
        {"a size of 16 digits and an extension", head + "000000000000000a;a=b\r\n0123456789\r\n0\r\n\r\n", 0},
        {"a size of 17 digits and an extension", head + "0000000000000000A;a=b\r\n0123456789\r\n0\r\n\r\n", 400},
        {"a later size of 16 digits", one + "0000000000000001\r\ny\r\n0\r\n\r\n", 0},
        {"a later size of 17 digits", one + "00000000000000001\r\ny\r\n0\r\n\r\n", 400},
        {"a last size of 16 digits", one + "0000000000000000\r\n\r\n", 0},
        {"a last size of 17 digits", one + "00000000000000000\r\n\r\n", 400},
        // the debt is 16 KiB at most: at a chunk, at the last one, behind a chunk whose credit paid some of it
        {"a debt of 16 KiB at a chunk", near_the_budget() + chunk_of_one(kBudget - kNear + 18) + "0\r\n\r\n", 0},
        {"a debt of 16 KiB and one at a chunk", near_the_budget() + chunk_of_one(kBudget - kNear + 19) + "0\r\n\r\n", 400},
        {"a debt of 16 KiB at the last chunk", near_the_budget() + last_chunk(kBudget - kNear + 16), 0},
        {"a debt of 16 KiB and one at the last chunk", near_the_budget() + last_chunk(kBudget - kNear + 17), 400},
        // a short line is judged by its debt too: the last chunk's, of 18 octets against a credit of 16, over a debt of 16 KiB
        {"a last line of 16 octets over a debt of 16 KiB", near_the_budget() + chunk_of_one(kBudget - kNear + 18) + last_chunk(16), 0},
        {"a last line of 18 octets over a debt of 16 KiB", near_the_budget() + chunk_of_one(kBudget - kNear + 18) + last_chunk(18), 400},
        {"a debt of 16 KiB behind a chunk of 64", after_a_chunk + chunk_of_one(kBudget - kAfter + 18) + "0\r\n\r\n", 0},
        {"a debt of 16 KiB and one behind a chunk of 64", after_a_chunk + chunk_of_one(kBudget - kAfter + 19) + "0\r\n\r\n", 400},
        // a chunk of 2^64-1 octets earns a credit no line can pass -- twice its size is held under 2^64 -- so its line is
        // sound and the chunk limit answers: counted modulo 2^64 the credit was 14, and this line passed the budget
        {"a size of 2^64-1 behind a debt", near_the_budget() + "ffffffffffffffff;a=" + std::string(200, 'e') + "\r\n", 413},
    };
    { // a line's own verdict comes before the chunk limit's
        qb::http::request_limits limits;
        limits.max_chunk_size  = 16;
        const std::string data = std::string(32, 'd') + "\r\n0\r\n\r\n"; // a chunk of 0x20 octets: past the limit, a credit of 80
        cases.push_back({"a chunk past the chunk limit", head + "20\r\n" + data, 413, limits});
        cases.push_back(
            {"a line of 4096 for a chunk past the chunk limit", head + "20;a=" + std::string(kLine - 7, 'e') + "\r\n" + data, 413, limits});
        cases.push_back(
            {"a line of 4097 for a chunk past the chunk limit", head + "20;a=" + std::string(kLine - 6, 'e') + "\r\n" + data, 400, limits});
        cases.push_back({"a size of 17 digits for a chunk past the chunk limit", head + "00000000000000020\r\n" + data, 400, limits});
        cases.push_back(
            {"a debt of 16 KiB at a chunk past the chunk limit",
             near_the_budget() + "20;a=" + std::string(kBudget - kNear + 80 - 7, 'e') + "\r\n" + data, 413, limits});
        cases.push_back(
            {"a debt of 16 KiB and one at a chunk past the chunk limit",
             near_the_budget() + "20;a=" + std::string(kBudget - kNear + 81 - 7, 'e') + "\r\n" + data, 400, limits});
    }
    { // and before the body's bound
        qb::http::request_limits limits;
        limits.max_body_size = 8;
        cases.push_back({"a body past its limit", head + "5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\n", 413, limits});
        cases.push_back(
            {"a line of 4097 for a chunk that passes the body limit",
             head + "5\r\nhello\r\n5;a=" + std::string(kLine - 5, 'e') + "\r\nworld\r\n0\r\n\r\n", 400, limits});
        cases.push_back(
            {"a size of 17 digits for a chunk that passes the body limit", head + "5\r\nhello\r\n00000000000000005\r\nworld\r\n0\r\n\r\n", 400,
             limits});
        limits.max_body_size = 4; // near_the_budget() brought 4 octets of body: one more passes it
        cases.push_back(
            {"a debt of 16 KiB at a chunk that passes the body limit", near_the_budget() + chunk_of_one(kBudget - kNear + 18) + "0\r\n\r\n",
             413, limits});
        cases.push_back(
            {"a debt of 16 KiB and one at a chunk that passes the body limit",
             near_the_budget() + chunk_of_one(kBudget - kNear + 19) + "0\r\n\r\n", 400, limits});
    }
    { // a header section is read up to the raw octets its limits allow: 402 here
        const auto        limits = small_sections();
        const std::string line   = "GET /" + std::string(63, 'p') + " HTTP/1.1\r\n"; // a target at its limit: 79 octets
        const std::string host   = "Host: h\r\n";
        const std::string field  = std::string(32, 'N') + ": " + std::string(32, 'v') + "\r\n"; // a field at its limits: 68 octets
        const auto        padded = [&](std::size_t section) { // the section brought to @p section octets by whitespace before a value
            return line + host + "X-A:" + std::string(section - line.size() - host.size() - 9, ' ') + "v\r\n\r\n";
        };
        cases.push_back({"a header section at its field limits", line + host + field + field + field + "\r\n", 0, limits});
        cases.push_back({"a header section of its raw bound", padded(kHeaderBound), 0, limits});
        cases.push_back({"a header section of its raw bound and one", padded(kHeaderBound + 1), 431, limits});
        cases.push_back({"whitespace with no end before a field value", line + host + "X-A:" + std::string(4096, ' '), 431, limits});
        cases.push_back({"empty lines with no end before the request line", std::string(4096, '\n') + line + host + "\r\n", 431, limits});
        cases.push_back({"a target past its limit", "GET /" + std::string(200, 'p') + " HTTP/1.1\r\n" + host + "\r\n", 414, limits});
        cases.push_back(
            {"a header section past its raw bound, malformed further on",
             line + host + "X-A:" + std::string(400, ' ') + "v\r\n\x01: bad\r\n\r\n", 431, limits});
        cases.push_back({"a malformed field inside the raw bound", line + host + "\x01: bad\r\n\r\n", 400, limits});
    }
    { // a trailer section is held to the raw octets its limits allow, from the end of the last chunk's line: 274 here
        const auto        limits = small_sections();
        const std::string body   = head + "1\r\nx\r\n0\r\n";
        const std::string field  = std::string(32, 'N') + ": " + std::string(32, 'v') + "\r\n";
        const auto        padded = [&](std::size_t section) {
            return body + "X-A:" + std::string(section - 9, ' ') + "v\r\n\r\n";
        };
        cases.push_back({"a trailer section at its field limits", body + field + field + field + field + "\r\n", 0, limits});
        cases.push_back({"a trailer section of its raw bound", padded(kTrailerBound), 0, limits});
        cases.push_back({"a trailer section of its raw bound and one", padded(kTrailerBound + 1), 431, limits});
        cases.push_back({"whitespace with no end before a trailer value", body + "X-A:" + std::string(4096, ' '), 431, limits});
        cases.push_back({"a field a trailer section must not carry", body + "Content-Length: 5\r\n\r\n", 400, limits});
        cases.push_back(
            {"a trailer section past its raw bound, with such a field further on",
             body + "X-A:" + std::string(300, ' ') + "v\r\nContent-Length: 5\r\n\r\n", 431, limits});
    }
    return cases;
}
} // namespace http1_qb1280_framing_rules_test

// Each rule at its boundary, the message whole in one read: what the bound allows is served, one octet or one digit
// more is refused, with the status of the rule that stands first in the message's octets.
TEST(Http1ProtocolFraming, EveryFramingRuleAnswersAtItsBoundary) {
    using namespace http1_qb1280_framing_rules_test;
    for (auto const &c : boundary_cases()) {
        const auto got = serve_cut(c.wire, {}, c.limits);
        EXPECT_EQ(got.dispatched, c.status == 0 ? 1 : 0) << c.what;
        EXPECT_EQ(got.refusals, c.status == 0 ? std::vector<int>{} : std::vector<int>{c.status}) << c.what;
    }
}

// The same octets, the same answer, wherever the reads cut them: an octet a read, every stride up to a line a read, and
// 64 random splits of each message (a fixed seed). The status, the body and the trailer section are the whole
// message's; and the answer falls with the read that brings the octet that decides it -- the one an octet a read finds
// -- never a read sooner, never one later.
TEST(Http1ProtocolFraming, AMessagesAnswerDoesNotDependOnWhereTheReadsCutIt) {
    using namespace http1_qb1280_framing_rules_test;
    std::mt19937 random(1280);
    for (auto const &c : boundary_cases()) {
        const auto whole = serve_cut(c.wire, {}, c.limits);
        ASSERT_EQ(whole.refusals, c.status == 0 ? std::vector<int>{} : std::vector<int>{c.status}) << c.what;
        ASSERT_EQ(whole.fed, c.wire.size()) << c.what;
        const auto decided = serve_cut(c.wire, every(c.wire, 1), c.limits).fed; // the octet that decides the answer
        ASSERT_NE(decided, 0u) << c.what;
        const auto same = [&](std::vector<std::size_t> const &cuts, std::string const &how) {
            const auto got = serve_cut(c.wire, cuts, c.limits);
            EXPECT_EQ(got.dispatched, whole.dispatched) << c.what << ", " << how;
            EXPECT_EQ(got.refusals, whole.refusals) << c.what << ", " << how;
            EXPECT_EQ(got.body, whole.body) << c.what << ", " << how;
            EXPECT_EQ(got.trailers, whole.trailers) << c.what << ", " << how;
            const auto due = std::lower_bound(cuts.begin(), cuts.end(), decided);
            EXPECT_EQ(got.fed, due == cuts.end() ? c.wire.size() : *due) << c.what << ", " << how << ": decided at octet " << decided;
        };
        for (const std::size_t stride : {1u, 2u, 7u, 997u, 4094u, 4095u, 4096u})
            same(every(c.wire, stride), "a read every " + std::to_string(stride));
        for (int round = 0; round < 64; ++round) {
            std::vector<std::size_t> cuts(1 + random() % 12);
            for (auto &cut : cuts)
                cut = 1 + random() % (c.wire.size() - 1);
            std::sort(cuts.begin(), cuts.end());
            same(cuts, "round " + std::to_string(round));
        }
    }
}

// A chunk's credit is spent once. A debt of 16312, then a chunk of 64 octets sent an octet a read: its line brings 4 and
// its credit pays 144 at its first octet -- 16172 -- and its 63 other pieces pay nothing. A line of 231 behind it passes
// the budget (16172 + 231 - 18 = 16385). Paid at each piece, the credit would bring the debt to 7100, and the line
// would be taken.
TEST(Http1ProtocolFraming, AChunksCreditIsSpentOnceHoweverItsDataArrives) {
    using namespace http1_qb1280_framing_rules_test;
    const std::string        before = near_the_budget() + "40\r\n";
    const std::string        wire   = before + std::string(64, 'd') + "\r\n" + chunk_of_one(kBudget - kAfter + 19) + "0\r\n\r\n";
    std::vector<std::size_t> cuts{before.size()};
    for (std::size_t octet = 1; octet <= 64; ++octet)
        cuts.push_back(before.size() + octet);
    const auto got = serve_cut(wire, cuts);
    EXPECT_EQ(got.dispatched, 0) << "a chunk sent an octet a read paid its credit at every octet";
    EXPECT_EQ(got.refusals, std::vector<int>{400});
    // The control: the line that brings the debt to 16 KiB exactly is taken, the chunk sent the same way.
    const std::string taken = before + std::string(64, 'd') + "\r\n" + chunk_of_one(kBudget - kAfter + 18) + "0\r\n\r\n";
    const auto        ok    = serve_cut(taken, cuts);
    EXPECT_EQ(ok.dispatched, 1);
    EXPECT_TRUE(ok.refusals.empty());
}

// A message's counts are its own: the debt, a size line's octets and the trailer section's raw octets start at 0 with
// each message of a connection. Two requests whose debts, or whose trailer sections, pass a bound only together are
// both served, and the second request's first size line is counted from its own first octet.
TEST(Http1ProtocolFraming, AMessagesCountsStartWithIt) {
    using namespace http1_qb1280_framing_rules_test;
    const auto served = [](std::string const &wire, qb::http::request_limits const &limits) {
        RefusingServerFakeIO                             io;
        qb::protocol::http::server<RefusingServerFakeIO> proto(io);
        io.limits = limits;
        feed(io, wire);
        while (step(proto, io) > 0) {
        }
        return std::pair<int, std::vector<int>>{io.request_count, io.refusals};
    };
    using Served = std::pair<int, std::vector<int>>;
    // Each request leaves a debt of 16312: carried over, the second would pass 16 KiB at its first chunk.
    const std::string indebted = near_the_budget() + "0\r\n\r\n";
    EXPECT_EQ(served(indebted + indebted, {}), (Served{2, {}})) << "a request's debt was carried to the next";
    // Each trailer section takes 200 of the 274 raw octets its limits allow.
    const std::string trailed = head + "1\r\nx\r\n0\r\nX-A:" + std::string(200 - 9, ' ') + "v\r\n\r\n";
    EXPECT_EQ(served(trailed + trailed, small_sections()), (Served{2, {}})) << "a trailer section's octets were carried to the next message";
    // A request ends with the CRLF behind its last chunk still to come for its line's count: the next one's first line is
    // counted from 0, so one of 4097 octets is refused and one of 4096 served.
    const std::string plain = head + "1\r\nx\r\n0\r\n\r\n";
    EXPECT_EQ(served(plain + head + chunk_of_one(kLine + 1) + "0\r\n\r\n", {}), (Served{1, {400}})) << "the first line of a second request";
    EXPECT_EQ(served(plain + head + chunk_of_one(kLine) + "0\r\n\r\n", {}), (Served{2, {}}));
}

// A size line with no end is refused by the read that brings its 4096th octet -- its end would be the 4097th at least --
// whatever the reads: in reads of 997 the fifth (4985 octets of it), in reads of 4094 and 4095 the second, in reads of
// 4096 and more the first. A size of zeros with no end is refused by the read that brings its 17th digit. A line's octets are
// added from read to read: counted read by read, one of 997 never reaches the limit.
TEST(Http1ProtocolFraming, ALineWithNoEndIsRefusedByTheReadThatBringsTheOctetThatDecides) {
    using namespace http1_qb1280_framing_rules_test;
    for (const char *start : {"1;a=", ""}) { // an extension, then leading zeros
        const std::string line    = start + std::string(64 * 1024, *start ? 'e' : '0');
        const std::size_t decides = *start ? kLine : 17;
        for (const std::size_t read : {5u, 997u, 4094u, 4095u, 4096u, 65536u}) {
            RefusingServerFakeIO                             io;
            qb::protocol::http::server<RefusingServerFakeIO> proto(io);
            feed(io, head);
            ASSERT_EQ(step(proto, io), 0u);
            std::size_t fed = 0;
            while (io.refusals.empty() && fed < line.size()) {
                feed(io, std::string_view(line).substr(fed, read));
                fed += std::min(read, line.size() - fed);
                ASSERT_EQ(step(proto, io), 0u);
            }
            EXPECT_EQ(io.refusals, std::vector<int>{400}) << '[' << start << "], reads of " << read;
            EXPECT_EQ(fed, (decides + read - 1) / read * read)
                << '[' << start << "], reads of " << read << ": refused by another read than the one that brought octet " << decides;
            EXPECT_EQ(io.request_count, 0);
        }
    }
}

// No octet of a trailer section is held in the input, nor of the header section before it (Huly QB-1280): llhttp keeps
// no pointer into what it read, and the parser holds the fields it stores. The read that ends a header section of 512 KB
// brings the last chunk and the start of the trailer section with it. The input holds what one read brought; the field
// limits and the section's raw bound (below) hold the trailer section. It is still read whole, and what follows the
// message is the next one.
TEST(Http1ProtocolFraming, NoOctetOfATrailerSectionNorOfTheHeaderSectionBeforeItIsHeld) {
    std::string head = "POST /up HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n";
    for (int field = 0; field < 64; ++field) // 64 fields of 8000 octets, inside the default limits
        head += "X-F" + std::to_string(field) + ": " + std::string(8000, 'v') + "\r\n";
    for (std::string const first : {"\r\n0\r\nX-Pad:", "\r\n3\r\nabc\r\n0\r\nX-Pad:"}) {
        RefusingServerFakeIO                             io;
        qb::protocol::http::server<RefusingServerFakeIO> proto(io);
        feed(io, head + first); // the header section, the last chunk and the start of the trailer section in one read
        ASSERT_EQ(step(proto, io), 0u);
        EXPECT_EQ(io.input.size(), 0u) << "the header section was held while the trailer section is read";
        for (int read = 0; read < 8; ++read) { // 512 KiB of whitespace before the value: under the 922002 octets the limits allow
            feed(io, std::string(64 * 1024, ' '));
            ASSERT_EQ(step(proto, io), 0u);
            EXPECT_EQ(io.input.size(), 0u) << "the trailer section was held";
        }
        EXPECT_TRUE(io.refusals.empty());
        feed(io, "v\r\n\r\nGET /next HTTP/1.1\r\nHost: h\r\n\r\n");
        EXPECT_GT(step(proto, io), 0u);
        ASSERT_EQ(io.request_count, 1);
        EXPECT_EQ(io.last_request->body().as<std::string>(), first.size() > 13 ? "abc" : "");
        EXPECT_EQ(io.last_request->header("X-Pad"), "v");
        EXPECT_EQ(io.last_request->header("X-F63"), std::string(8000, 'v'));
        EXPECT_GT(step(proto, io), 0u);
        ASSERT_EQ(io.request_count, 2) << "the request after the chunked one was lost";
        EXPECT_EQ(io.last_request->uri().path(), "/next");
    }
}

// The octets a request queued behind the one being answered holds (Huly QB-1280), which the session counts against the
// queue's bound: its object and its slot in the queue, its target, its body at what its buffer holds, each field's name and
// value -- a trailer field twice, the message keeping it in its trailers() and, for 3.x, in its header fields, and its name
// once more --, each cookie's name twice and its value, each query value and its key, and for every one of those entries the charge of its
// node and strings.
TEST(Http1ProtocolFraming, TheOctetsAQueuedRequestHoldsAreItsTargetItsBodyItsFieldsItsCookiesAndItsQuery) {
    using Server = qb::protocol::http::server<RefusingServerFakeIO>;
    RefusingServerFakeIO io;
    Server               proto(io);
    feed(io, "POST /queued?a=1&b=22&a=3&c HTTP/1.1\r\nHost: h\r\nCookie: k=v; long=val\r\nX-Some: field\r\n"
             "Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Trailer: tv\r\n\r\n");
    ASSERT_GT(step(proto, io), 0u);
    ASSERT_EQ(io.request_count, 1);
    ASSERT_EQ(io.last_request->cookies().size(), 2u);
    ASSERT_EQ(io.last_request->uri().queries().size(), 3u);
    ASSERT_EQ(io.last_request->body().raw().capacity(), 4096u) << "\"hello\" in a buffer of the pipe's first size";
    // The request's object and slot; the target and the buffer of "hello"; Host h, Cookie k=v; long=val, X-Some field,
    // Transfer-Encoding chunked, X-Trailer tv twice and its name once more: six entries; the cookies k=v and long=val: two; the query a=1, a=3,
    // b=22 and c, which qb::io::uri gives an empty value: four -- 320 octets an entry.
    EXPECT_EQ(Server::held_octets(*io.last_request), sizeof(qb::http::Request) + 320 + 22u + 4096 + (4 + 1) + (6 + 13) + (6 + 5) + (17 + 7)
                                                         + 2 * (9 + 2) + 9 + (2 * 1 + 1) + (2 * 4 + 3) + 2 * (1 + 1) + (1 + 2) + (1 + 0)
                                                         + 12 * 320);
    // A request of no body is counted at none for it: its body has no buffer.
    feed(io, "GET / HTTP/1.1\r\nHost: h\r\n\r\n");
    ASSERT_GT(step(proto, io), 0u);
    ASSERT_EQ(io.request_count, 2);
    EXPECT_EQ(Server::held_octets(*io.last_request), sizeof(qb::http::Request) + 320 + 1u + (4 + 1) + 320);
}

// The queue's bound is one body bound or one header section's raw bound, the wider (Huly QB-1280), and a section's raw
// bound is none where a field limit is none. The io holds no section past its read cap, nor a body: the section's term is
// held to it, and the queue's bound is the read cap at most.
TEST(Http1ProtocolFraming, TheQueuesBoundIsTheReadCapAtMostWhateverTheLimits) {
    constexpr std::size_t kCap = 4 * 1024 * 1024, kSection = 930258, kNone = std::numeric_limits<std::size_t>::max();
    const auto            bound = [](qb::http::request_limits limits, std::size_t cap) {
        http1_qb1280_framing_test::CappedServerFakeIO                             io;
        qb::protocol::http::server<http1_qb1280_framing_test::CappedServerFakeIO> proto(io);
        io.limits = limits;
        io.cap    = cap;
        feed(io, "GET / HTTP/1.1\r\nHost: h\r\n\r\n"); // the limits and the cap are read as a request begins
        EXPECT_GT(step(proto, io), 0u);
        EXPECT_TRUE(io.refusals.empty());
        return proto.queue_bound();
    };
    qb::http::request_limits limits;
    limits.max_body_size = 1024 * 1024;
    EXPECT_EQ(bound(limits, kCap), 1024u * 1024) << "the body bound, wider than the default limits' section";
    limits.max_body_size = 1024;
    EXPECT_EQ(bound(limits, kCap), kSection) << "the default limits' section, wider than the body bound";
    for (auto const field :
         {&qb::http::request_limits::max_header_value_length, &qb::http::request_limits::max_header_name_length,
          &qb::http::request_limits::max_headers_count, &qb::http::request_limits::max_url_length}) {
        auto none   = limits;
        none.*field = 0;
        EXPECT_EQ(bound(none, kCap), kCap) << "a field limit of none left the queue no bound";
    }
    limits.max_body_size = 0;
    EXPECT_EQ(bound(limits, kCap), kCap) << "under a body limit of none the read cap is the body's bound";
    EXPECT_EQ(bound(limits, kNone), kNone) << "a read cap of none bounds nothing";
}

// A section is held to the raw octets its limits allow (Huly QB-1280): for each field its name, its value and four
// octets, the CRLF that ends the section and, for a header section, its start line. llhttp skips the whitespace before
// a field value without a callback: no field limit counts it, this bound does. Under the
// default limits a header section may take 930258 octets and a trailer section 922002. Fed 2 MiB of whitespace, in
// reads of 64 KiB and an octet a read, each is refused 431 by the read that brings the first octet past its bound, and
// the input never holds more than the bound and that read. A section at the limit of every field is served.
TEST(Http1ProtocolFraming, ASectionIsHeldToTheRawOctetsItsLimitsAllow) {
    using namespace http1_qb1280_chunk_framing_test;
    constexpr std::size_t kFields = 100 * (1024 + 8192 + 4) + 2, kHeader = 8192 + 64 + kFields; // 922002 and 930258
    const std::string     pad(2 * 1024 * 1024, ' ');
    const std::string     trailed = head + "3\r\nabc\r\n0\r\n";
    struct Padded {
        const char *what;
        std::string before; ///< the octets before the section the whitespace is in
        std::string wire;
        std::size_t bound;
        std::size_t held; ///< the most the input holds: a header section is kept there until it ends, a trailer section is not
    };
    for (auto const &c :
         {Padded{"a header section", "", "GET / HTTP/1.1\r\nHost: h\r\nX-Pad:" + pad, kHeader, kHeader + kRead},
          Padded{"a trailer section", trailed, trailed + "X-Pad:" + pad, kFields, kRead}}) {
        const std::size_t decides = c.before.size() + c.bound + 1; // the first octet past the bound
        {
            RefusingServerFakeIO                             io;
            qb::protocol::http::server<RefusingServerFakeIO> proto(io);
            std::size_t                                      fed = 0, peak = 0;
            while (io.refusals.empty() && fed < c.wire.size()) {
                feed(io, std::string_view(c.wire).substr(fed, kRead));
                fed += std::min(kRead, c.wire.size() - fed);
                peak = std::max(peak, io.input.size());
                ASSERT_EQ(step(proto, io), 0u) << c.what;
            }
            EXPECT_EQ(io.refusals, std::vector<int>{431}) << c.what << ": 2 MiB of whitespace before a field value were read";
            EXPECT_EQ(fed, (decides + kRead - 1) / kRead * kRead) << c.what << ": refused by another read than the one that passed its bound";
            EXPECT_LE(peak, c.held) << c.what;
            EXPECT_EQ(io.request_count, 0);
        }
        { // an octet a read from a little before the bound: refused at the first octet past it, not one sooner
            RefusingServerFakeIO                             io;
            qb::protocol::http::server<RefusingServerFakeIO> proto(io);
            std::size_t                                      fed = decides - 64;
            feed(io, std::string_view(c.wire).substr(0, fed));
            ASSERT_EQ(step(proto, io), 0u) << c.what;
            for (; io.refusals.empty() && fed < c.wire.size(); ++fed) {
                feed(io, std::string_view(c.wire).substr(fed, 1));
                ASSERT_EQ(step(proto, io), 0u) << c.what;
            }
            EXPECT_EQ(io.refusals, std::vector<int>{431}) << c.what << ", an octet a read";
            EXPECT_EQ(fed, decides) << c.what << ", an octet a read";
        }
    }
    // The controls: a section at the limit of every field, 99 header fields beside Host and 100 trailer fields, is served.
    const std::string field = std::string(1024, 'N') + ": " + std::string(8192, 'v') + "\r\n";
    std::string       fields;
    for (int i = 0; i < 99; ++i)
        fields += field;
    for (std::string const &wire :
         {"GET /" + std::string(8191, 'p') + " HTTP/1.1\r\nHost: h\r\n" + fields + "\r\n", trailed + fields + field + "\r\n"}) {
        RefusingServerFakeIO                             io;
        qb::protocol::http::server<RefusingServerFakeIO> proto(io);
        static_cast<void>(held_after_each_read(proto, io, wire));
        EXPECT_EQ(io.request_count, 1) << "a section at the limit of every field was refused";
        EXPECT_TRUE(io.refusals.empty());
    }
    // With a field limit of none the fields bound nothing, and no raw bound is derived: the read cap is what is left.
    RefusingServerFakeIO                             io;
    qb::protocol::http::server<RefusingServerFakeIO> proto(io);
    io.limits.max_header_value_length = 0;
    static_cast<void>(held_after_each_read(proto, io, "GET / HTTP/1.1\r\nHost: h\r\nX-Pad:" + pad + "v\r\n\r\n"));
    EXPECT_EQ(io.request_count, 1) << "under a value limit of none a section was refused for its raw octets";
    // And a response's sections are held the same way: its connection fails, and a client's error names the section's bound.
    for (auto const &[wire, cut] :
         {std::pair{"HTTP/1.1 200 OK\r\nX-Pad:" + pad, "HTTP/1.1 response header section exceeds the 930258 octets its field limits allow"},
          std::pair{
              "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Pad:" + pad,
              "HTTP/1.1 response trailer section exceeds the 922002 octets its field limits allow"
          }}) {
        ClientFakeIO                             client_io;
        qb::protocol::http::client<ClientFakeIO> client(client_io);
        std::size_t                              peak = 0;
        for (std::size_t at = 0; at < wire.size() && client.ok(); at += kRead) {
            feed(client_io, std::string_view(wire).substr(at, kRead));
            peak = std::max(peak, client_io.input.size());
            static_cast<void>(step(client, client_io));
        }
        EXPECT_FALSE(client.ok()) << "2 MiB of whitespace before a response's field value were read";
        EXPECT_LE(peak, kHeader + kRead);
        EXPECT_EQ(client_io.response_count, 0);
        EXPECT_EQ(client.cut_by({}), cut);
    }
}

// The trailer section has the inactivity timeout once, from its last chunk, as the header section has it from its first
// byte (Huly QB-1280): a read of the body restarts the timeout, the read that brings the last chunk included; a read
// of the trailer section does not, so that a trailer section sent an octet at a time has the timeout as a whole.
TEST(Http1ProtocolFraming, ATrailerSectionHasTheInactivityTimeoutOnceFromItsLastChunk) {
    using http1_qb1280_chunk_framing_test::head;
    ProgressServerFakeIO                             io;
    qb::protocol::http::server<ProgressServerFakeIO> proto(io);
    feed(io, head + "3\r\nabc\r\n");
    ASSERT_EQ(step(proto, io), 0u);
    EXPECT_EQ(io.progress, 2) << "the request's first byte, then a read of its body";
    feed(io, "3\r\ndef\r\n0\r\nX-A:");
    ASSERT_EQ(step(proto, io), 0u);
    EXPECT_EQ(io.progress, 3) << "the read that brings the last chunk is a read of the body";
    for (int octet = 0; octet < 32; ++octet) {
        feed(io, " ");
        ASSERT_EQ(step(proto, io), 0u);
    }
    EXPECT_EQ(io.progress, 3) << "a read of the trailer section restarted the timeout";
    feed(io, "v\r\n\r\n");
    EXPECT_GT(step(proto, io), 0u);
    EXPECT_EQ(io.request_count, 1);
    EXPECT_EQ(io.progress, 3);
}

// ===========================================================================
// The body's bound is the body limit or, lower, the io's read cap (Huly QB-1280). A message of declared length is held
// whole in the io's input, so qb-io's read cap bounds it whatever the limit; a chunked body's input is released as it is
// read, and the same cap holds what it decodes to. The protocol reads its io's read cap as each message begins --
// `max_read_buffer_size()`, which qb-io's sessions tell (the largest size: none); an io that tells none has none -- and
// gives it to the parser as the body's ceiling: past it a request is answered 413, and a client's error names the cap. A
// declared length the cap cannot hold behind its header section is refused the same way, at the end of the header section.
// ===========================================================================
namespace http1_qb1280_read_cap_test {
using http1_qb1280_chunk_framing_test::head;
constexpr std::size_t kCap = 64 * 1024;

using http1_qb1280_framing_test::CappedClientFakeIO;
using http1_qb1280_framing_test::CappedServerFakeIO;

/// A chunked body of @p octets, in chunks of 4 KiB and a last one.
[[nodiscard]] std::string
chunked(std::size_t octets) {
    std::string body;
    for (std::size_t left = octets; left != 0;) {
        const auto n = std::min<std::size_t>(left, 4096);
        char       size[16];
        std::snprintf(size, sizeof(size), "%zx\r\n", n);
        body += size + std::string(n, 'b') + "\r\n";
        left -= n;
    }
    return body + "0\r\n\r\n";
}

/// Feeds @p wire in reads of 16 KiB -- the input stays under the cap, as qb-io keeps it.
template <typename Protocol, typename FakeIO>
void
read_all(Protocol &proto, FakeIO &io, std::string const &wire) {
    for (std::size_t at = 0; at < wire.size(); at += 16 * 1024) {
        feed(io, std::string_view(wire).substr(at, 16 * 1024));
        while (step(proto, io) > 0) {
        }
    }
}

[[nodiscard]] std::string
upload(std::size_t length) {
    return "POST /up HTTP/1.1\r\nHost: h\r\nContent-Length: " + std::to_string(length) + "\r\n\r\n";
}
} // namespace http1_qb1280_read_cap_test

TEST(Http1ProtocolFraming, UnderABodyLimitOfNoneAChunkedBodyIsHeldToTheReadCap) {
    using namespace http1_qb1280_read_cap_test;
    {
        CappedServerFakeIO                             io;
        qb::protocol::http::server<CappedServerFakeIO> proto(io);
        io.limits.max_body_size = 0;
        read_all(proto, io, head + chunked(kCap));
        EXPECT_EQ(io.request_count, 1) << "a body of the cap exactly was refused";
        EXPECT_TRUE(io.refusals.empty());
        ASSERT_TRUE(io.last_request.has_value());
        EXPECT_EQ(io.last_request->body().size(), kCap);
    }
    {
        CappedServerFakeIO                             io;
        qb::protocol::http::server<CappedServerFakeIO> proto(io);
        io.limits.max_body_size = 0;
        read_all(proto, io, head + chunked(kCap + 1));
        EXPECT_EQ(io.request_count, 0) << "under a limit of none a chunked body had no bound";
        EXPECT_EQ(io.refusals, std::vector<int>{413});
    }
    { // a limit past the cap is no higher a bound
        CappedServerFakeIO                             io;
        qb::protocol::http::server<CappedServerFakeIO> proto(io);
        io.limits.max_body_size = 1024 * 1024;
        read_all(proto, io, head + chunked(kCap + 1));
        EXPECT_EQ(io.refusals, std::vector<int>{413});
    }
}

// The cap is the io's, read as each message begins: lowered between two requests, the second is held to the new one;
// raised again, the third to that -- the bound is derived from the limit each time, never from the bound before.
TEST(Http1ProtocolFraming, TheReadCapIsReadAsEachMessageBegins) {
    using namespace http1_qb1280_read_cap_test;
    CappedServerFakeIO                             io;
    qb::protocol::http::server<CappedServerFakeIO> proto(io);
    io.limits.max_body_size = 0;
    io.cap                  = 1024 * 1024;
    read_all(proto, io, head + chunked(100 * 1024));
    ASSERT_EQ(io.request_count, 1);
    io.cap = 4 * 1024 * 1024; // raised, then lowered: neither stays
    read_all(proto, io, head + chunked(2 * 1024 * 1024));
    ASSERT_EQ(io.request_count, 2) << "a cap raised left the bound where it was";
    io.cap = kCap;
    read_all(proto, io, head + chunked(100 * 1024));
    EXPECT_EQ(io.request_count, 2) << "the cap was read once, not as the message began";
    EXPECT_EQ(io.refusals, std::vector<int>{413});
}

/// An io of qb-io's whose program lowered its bound on a message (set_max_message_size()), and left its read cap.
namespace http1_qb1380_message_bound_test {
struct BoundedServerFakeIO : http1_qb1280_framing_test::CappedServerFakeIO {
    using base_io_t   = BoundedServerFakeIO;
    std::size_t bound = 64 * 1024;

    [[nodiscard]] std::size_t
    max_message_size() const noexcept {
        return bound;
    }
};

/// A client's, its bound far below its read cap.
struct BoundedClientFakeIO {
    using base_io_t = BoundedClientFakeIO;
    qb::allocator::pipe<char> input;
    std::size_t               bound = 128;

    qb::allocator::pipe<char> &
    in() noexcept {
        return input;
    }
    [[nodiscard]] std::size_t
    max_message_size() const noexcept {
        return bound;
    }
    [[nodiscard]] std::size_t
    max_read_buffer_size() const noexcept {
        return 64 * 1024;
    }
    void
    on(qb::http::Response &&) {}
};
} // namespace http1_qb1380_message_bound_test

/**
 * @test A header section at the bound on a message, and not ended there, is answered 431
 * @brief Huly QB-1435: the parser waited for the rest of it. The connection ended without an answer when the rest came, on its
 *        full input buffer or on the size of the message. One that ends at the bound is served.
 */
TEST(Http1ProtocolFraming, AHeaderSectionThatReachesTheBoundOnAMessageUnendedIsRefused) {
    using http1_qb1380_message_bound_test::BoundedServerFakeIO;
    const std::string line = "GET / HTTP/1.1\r\nHost: h\r\nx-pad: ";
    for (const bool buffer : {false, true}) {
        SCOPED_TRACE(buffer ? "the read buffer's cap" : "the program's bound");
        for (const std::size_t past : {0u, 1u}) {
            SCOPED_TRACE(past);
            BoundedServerFakeIO                             io;
            qb::protocol::http::server<BoundedServerFakeIO> proto(io);
            io.bound               = buffer ? 4096 : 1024;
            io.cap                 = buffer ? 1024 : 2048;
            const std::string wire = line + std::string(1024 - 4 + past - line.size(), 'a') + "\r\n\r\n";
            ASSERT_EQ(wire.size(), 1024 + past);
            feed(io, std::string_view(wire).substr(0, 1023));
            EXPECT_EQ(step(proto, io), 0u);
            EXPECT_TRUE(io.refusals.empty()) << "it may end at the bound yet";
            feed(io, std::string_view(wire).substr(1023, 1));
            const auto size = step(proto, io);
            if (past != 0)
                EXPECT_EQ(io.refusals, std::vector<int>{431}) << "it waits for an octet its io will not take";
            else
                EXPECT_EQ(size, 1024u);
            EXPECT_EQ(io.request_count, past != 0 ? 0 : 1);
        }
    }
}

/**
 * @test A header section past the bound on a message is refused as one, wherever the reads cut it
 * @brief Huly QB-1435: read whole at once, it was judged by what it declares first -- 413 for a length past the body limit --;
 *        cut at the bound, 431.
 */
TEST(Http1ProtocolFraming, AHeaderSectionPastTheBoundOnAMessageIsJudgedAlikeInOneReadOrTwo) {
    using http1_qb1380_message_bound_test::BoundedServerFakeIO;
    std::string wire = "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 4096\r\nx-pad: ";
    wire += std::string(1100 - 4 - wire.size(), 'a') + "\r\n\r\n";
    for (const std::size_t first : {std::size_t{1100}, std::size_t{1024}, std::size_t{700}}) {
        SCOPED_TRACE(first);
        BoundedServerFakeIO                             io;
        qb::protocol::http::server<BoundedServerFakeIO> proto(io);
        io.bound                = 1024;
        io.limits.max_body_size = 1024;
        feed(io, std::string_view(wire).substr(0, first));
        EXPECT_EQ(step(proto, io), 0u);
        if (io.refusals.empty()) {
            feed(io, std::string_view(wire).substr(first));
            EXPECT_EQ(step(proto, io), 0u);
        }
        EXPECT_EQ(io.refusals, std::vector<int>{431});
        EXPECT_EQ(io.request_count, 0);
    }
}

/**
 * @test A bound lowered while a header section comes judges the rest of its message
 * @brief Huly QB-1435: the section was held to the bound it began under, and the io ended the connection at the lower one,
 *        without an answer. One raised changes nothing of a message begun.
 */
TEST(Http1ProtocolFraming, ABoundLoweredUnderAHeaderSectionRefusesIt) {
    using http1_qb1380_message_bound_test::BoundedServerFakeIO;
    const std::string line = "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 600\r\nx-pad: ";
    struct row {
        std::size_t      bound, section;
        std::vector<int> refusals;
    };
    for (auto const &[bound, section, refusals] :
         {row{512, 1000, {431}}, row{1024, 1000, {413}}, row{1600, 1000, {}}, row{8192, 1000, {}}, row{8192, 4097, {431}}}) {
        SCOPED_TRACE(std::to_string(bound) + ", a section of " + std::to_string(section));
        BoundedServerFakeIO                             io;
        qb::protocol::http::server<BoundedServerFakeIO> proto(io);
        io.bound               = 4096;
        const std::string wire = line + std::string(section - 4 - line.size(), 'a') + "\r\n\r\n";
        feed(io, std::string_view(wire).substr(0, 300));
        EXPECT_EQ(step(proto, io), 0u);
        EXPECT_TRUE(io.refusals.empty());
        io.bound = bound;
        feed(io, std::string_view(wire).substr(300, 400));
        static_cast<void>(step(proto, io));
        if (io.refusals.empty()) {
            feed(io, std::string_view(wire).substr(700));
            static_cast<void>(step(proto, io));
        }
        EXPECT_EQ(io.refusals, refusals);
    }
}

/**
 * @test A response's header section past the client's bound on a message fails with that bound
 * @brief Huly QB-1435: it was told as a trailer section past the limits of its fields, one that was never read.
 */
TEST(Http1ProtocolFraming, AResponsesHeaderSectionPastTheBoundOnAMessageFailsNamingIt) {
    using http1_qb1380_message_bound_test::BoundedClientFakeIO;
    const std::string head = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nx-pad: " + std::string(150, 'a');
    for (const bool ended : {true, false}) {
        SCOPED_TRACE(ended ? "ended" : "not ended");
        BoundedClientFakeIO                             io;
        qb::protocol::http::client<BoundedClientFakeIO> proto(io);
        feed(io, ended ? head + "\r\n\r\n" : head);
        EXPECT_EQ(proto.getMessageSize(), 0u);
        EXPECT_FALSE(proto.ok());
        io.bound = 4096; // changed since: the error names the one that refused the response
        qb::io::async::event::disconnected event;
        event.reason   = static_cast<int>(qb::io::async::event::disconnect_reason::protocol_error);
        const auto why = proto.cut_of(event);
        EXPECT_EQ(why.failure, qb::http::client_errc::read_cap) << why.text;
        EXPECT_NE(why.text.find("cap of 128 bytes"), std::string::npos) << why.text;
    }
}

/**
 * @test A bound lowered while a chunked body comes does not judge it by how its reads were cut
 * @brief Huly QB-1435: the framing loop judges each size it is told by the bound in force. The last read, whole, was told by
 *        its octets, framing counted: the connection ended without an answer, where two reads of them served the request.
 */
TEST(Http1ProtocolFraming, ABoundLoweredUnderAChunkedBodyDoesNotCountItsFraming) {
    using namespace http1_qb1280_read_cap_test;
    using http1_qb1380_message_bound_test::BoundedServerFakeIO;
    const std::string last = "7f\r\n" + std::string(127, 'x') + "\r\n0\r\n\r\n";
    for (const std::size_t cut : {std::size_t{0}, last.size() - 5}) {
        SCOPED_TRACE(cut);
        BoundedServerFakeIO                             io;
        qb::protocol::http::server<BoundedServerFakeIO> proto(io);
        io.bound = 2048;
        feed(io, head);
        ASSERT_EQ(step(proto, io), 0u);
        io.bound = 128;
        if (cut != 0) {
            feed(io, std::string_view(last).substr(0, cut));
            ASSERT_EQ(step(proto, io), 0u);
        }
        feed(io, std::string_view(last).substr(cut));
        const auto size = step(proto, io);
        EXPECT_GT(size, 0u);
        EXPECT_LE(size, io.bound) << "the framing loop ends the connection on this size";
        ASSERT_EQ(io.request_count, 1);
        EXPECT_EQ(io.last_request->body().size(), 127u);
        EXPECT_EQ(io.in().size(), 0u);
    }
}

/**
 * @test A program's bound on a message holds a chunked body as it does a declared one
 * @brief Huly QB-1380: a chunked body's input is released as it is read, so the size the framing loop judges is only what
 *        the last read brought, and a session whose program had lowered set_max_message_size() took it whole.
 */
TEST(Http1ProtocolFraming, AProgramsBoundOnAMessageHoldsAChunkedBody) {
    using namespace http1_qb1280_read_cap_test;
    using http1_qb1380_message_bound_test::BoundedServerFakeIO;
    for (const bool declared : {false, true}) {
        SCOPED_TRACE(declared ? "declared" : "chunked");
        BoundedServerFakeIO                             io;
        qb::protocol::http::server<BoundedServerFakeIO> proto(io);
        io.limits.max_body_size = 0;
        io.cap                  = 16 * 1024 * 1024; // the read cap is not what holds it
        read_all(proto, io, declared ? upload(kCap + 1) : head + chunked(kCap + 1));
        EXPECT_EQ(io.request_count, 0);
        EXPECT_EQ(io.refusals, std::vector<int>{413});
    }
    { // the control: under the bound, served
        BoundedServerFakeIO                             io;
        qb::protocol::http::server<BoundedServerFakeIO> proto(io);
        io.limits.max_body_size = 0;
        io.cap                  = 16 * 1024 * 1024;
        read_all(proto, io, head + chunked(kCap));
        EXPECT_EQ(io.request_count, 1);
        EXPECT_TRUE(io.refusals.empty());
    }
}

// The message bound counts the decoded body. Flushing the reported size leaves the next request intact.
TEST(Http1ProtocolFraming, AMessageBoundJudgesTheSameUploadAlikeInOneReadOrTwo) {
    using http1_qb1280_read_cap_test::head;
    using http1_qb1380_message_bound_test::BoundedServerFakeIO;
    const std::string body(1024, 'b');
    const std::string first = head + "400\r\n" + body + "\r\n";
    const std::string last  = "0\r\n\r\n";
    const std::string next  = "GET /next HTTP/1.1\r\nHost: h\r\n\r\n";
    for (const bool split : {false, true}) {
        SCOPED_TRACE(split ? "split before the last chunk" : "one read");
        BoundedServerFakeIO io;
        io.bound = body.size();
        qb::protocol::http::server<BoundedServerFakeIO> proto(io);
        if (split) {
            feed(io, first);
            ASSERT_EQ(proto.getMessageSize(), 0u);
            ASSERT_TRUE(proto.ok());
            ASSERT_TRUE(io.refusals.empty());
            ASSERT_EQ(io.request_count, 0);
            feed(io, last + next);
        } else {
            feed(io, first + last + next);
        }

        const auto size = proto.getMessageSize();
        ASSERT_GT(size, 0u);
        ASSERT_LE(size, io.max_message_size());
        ASSERT_LE(size, io.input.size());
        proto.onMessage(size);
        io.input.free_front(size);
        ASSERT_TRUE(proto.ok());
        ASSERT_EQ(io.request_count, 1);
        ASSERT_TRUE(io.last_request);
        EXPECT_EQ(io.last_request->body().as<std::string>(), body);
        ASSERT_EQ(std::string_view(io.input.begin(), io.input.size()), next);
        ASSERT_EQ(step(proto, io), next.size());
        ASSERT_EQ(io.request_count, 2);
        ASSERT_TRUE(io.last_request);
        EXPECT_EQ(io.last_request->method(), HTTP_GET);
        EXPECT_EQ(io.last_request->uri().path(), "/next");
        EXPECT_EQ(io.last_request->header("Host"), "h");
        EXPECT_EQ(io.input.size(), 0u);
        EXPECT_TRUE(io.refusals.empty());
        EXPECT_TRUE(proto.ok());
    }
}

// One octet over the bound is refused even before the last chunk arrives.
TEST(Http1ProtocolFraming, AChunkOverTheMessageBoundIsRefusedWithOrWithoutTheLastChunk) {
    using http1_qb1280_read_cap_test::head;
    using http1_qb1380_message_bound_test::BoundedServerFakeIO;
    for (const bool whole : {true, false}) {
        SCOPED_TRACE(whole);
        BoundedServerFakeIO io;
        io.bound = 1024;
        qb::protocol::http::server<BoundedServerFakeIO> proto(io);
        feed(io, head + "401\r\n" + std::string(1025, 'b') + "\r\n" + (whole ? "0\r\n\r\n" : ""));
        EXPECT_EQ(proto.getMessageSize(), 0u);
        EXPECT_EQ(io.request_count, 0);
        EXPECT_EQ(io.refusals, std::vector<int>{413});
    }
}

// The controls: a body limit under the cap is the bound, as before; an io whose cap is none (the largest size) leaves a
// limit of none without a bound, and so does one that tells no cap; a close-delimited response is held to the limit alone.
TEST(Http1ProtocolFraming, ABodyLimitUnderTheReadCapIsStillTheBound) {
    using namespace http1_qb1280_read_cap_test;
    {
        CappedServerFakeIO                             io;
        qb::protocol::http::server<CappedServerFakeIO> proto(io);
        io.limits.max_body_size = 1000;
        read_all(proto, io, head + chunked(1000));
        EXPECT_EQ(io.request_count, 1);
        read_all(proto, io, head + chunked(1001));
        EXPECT_EQ(io.request_count, 1);
        EXPECT_EQ(io.refusals, std::vector<int>{413});
    }
    {
        CappedServerFakeIO                             io;
        qb::protocol::http::server<CappedServerFakeIO> proto(io);
        io.limits.max_body_size = 0;
        io.cap                  = std::numeric_limits<std::size_t>::max();
        read_all(proto, io, head + chunked(4 * kCap));
        EXPECT_EQ(io.request_count, 1) << "a cap of none bounded the body";
        EXPECT_TRUE(io.refusals.empty());
    }
    {
        RefusingServerFakeIO                             io; // tells no cap: it has none
        qb::protocol::http::server<RefusingServerFakeIO> proto(io);
        io.limits.max_body_size = 0;
        read_all(proto, io, head + chunked(4 * kCap));
        EXPECT_EQ(io.request_count, 1);
        EXPECT_TRUE(io.refusals.empty());
    }
    {
        CappedClientFakeIO                             io;
        qb::protocol::http::client<CappedClientFakeIO> proto(io);
        io.limits.max_body_size = 1000;
        feed(io, "HTTP/1.1 200 OK\r\n\r\n" + std::string(1000, 'c'));
        EXPECT_EQ(step(proto, io), 0u);
        EXPECT_TRUE(proto.ok()) << "a close-delimited body of the limit exactly failed";
        feed(io, "c");
        EXPECT_EQ(step(proto, io), 0u);
        EXPECT_FALSE(proto.ok()) << "a close-delimited body past the limit was kept";
        EXPECT_EQ(proto.cut_by({}), "HTTP/1.1 response body exceeds the client's limit of 1000 bytes");
    }
}

// A declared length the read cap cannot hold behind its header section is refused where the header section ends, 413,
// before a byte of the body is read; one it can hold is waited for. Under a limit of none, and under a limit the length
// passes no more than the cap.
TEST(Http1ProtocolFraming, ADeclaredLengthTheReadCapCannotHoldIsRefusedAtItsHeaderSection) {
    using namespace http1_qb1280_read_cap_test;
    for (const std::size_t limit : {std::size_t{0}, std::size_t{100} * 1024 * 1024, kCap}) {
        const auto fits = kCap - upload(kCap).size(); // the length that ends at the cap exactly (5 digits either way)
        ASSERT_EQ(upload(fits).size(), upload(kCap).size());
        {
            CappedServerFakeIO                             io;
            qb::protocol::http::server<CappedServerFakeIO> proto(io);
            io.limits.max_body_size = limit;
            feed(io, upload(fits) + "abc");
            EXPECT_EQ(step(proto, io), 0u);
            EXPECT_TRUE(io.refusals.empty()) << "limit " << limit << ": a length the cap holds was refused";
            feed(io, std::string(fits - 3, 'b'));
            EXPECT_GT(step(proto, io), 0u);
            EXPECT_EQ(io.request_count, 1) << "limit " << limit;
        }
        {
            CappedServerFakeIO                             io;
            qb::protocol::http::server<CappedServerFakeIO> proto(io);
            io.limits.max_body_size = limit;
            feed(io, upload(fits + 1) + "abc");
            EXPECT_EQ(step(proto, io), 0u);
            EXPECT_EQ(io.refusals, std::vector<int>{413}) << "limit " << limit << ": a length the cap cannot hold was waited for";
            EXPECT_EQ(io.request_count, 0);
        }
    }
}

// A client's error names the bound the response met: the read cap, with the value the io tells, when the body passed it
// under a limit of none or of more, or declared a length it cannot hold; the limit when the limit is the lower. A limit
// of none is never named.
TEST(Http1ProtocolFraming, AClientsErrorNamesTheReadCapOrTheLimitWhicheverTheResponseMet) {
    using namespace http1_qb1280_read_cap_test;
    const std::string status = "HTTP/1.1 200 OK\r\n";
    const std::string capped = "HTTP/1.1 response exceeds the connection's read buffer cap of 65536 bytes"; // an io that tells its cap
    const auto        cut    = [&](std::size_t limit, std::string const &wire) {
        CappedClientFakeIO                             io;
        qb::protocol::http::client<CappedClientFakeIO> proto(io);
        io.limits.max_body_size = limit;
        read_all(proto, io, wire);
        EXPECT_FALSE(proto.ok()) << "limit " << limit;
        EXPECT_EQ(io.response_count, 0) << "limit " << limit;
        return proto.cut_by({});
    };
    const std::string chunked_past = status + "Transfer-Encoding: chunked\r\n\r\n" + chunked(kCap + 1);
    EXPECT_EQ(cut(0, chunked_past), capped);
    EXPECT_EQ(cut(1024 * 1024, chunked_past), capped);
    EXPECT_EQ(cut(1000, chunked_past), "HTTP/1.1 response body exceeds the client's limit of 1000 bytes");
    EXPECT_EQ(cut(0, status + "Content-Length: " + std::to_string(kCap + 1) + "\r\n\r\n"), capped);
    // A length under the limit and under the cap, which the cap cannot hold behind the header section: the cap's.
    EXPECT_EQ(cut(kCap, status + "Content-Length: " + std::to_string(kCap - 8) + "\r\n\r\n"), capped);
    // A cap of none, a limit of none, a length no buffer can follow: nothing to name.
    CappedClientFakeIO                             unbounded;
    qb::protocol::http::client<CappedClientFakeIO> proto(unbounded);
    unbounded.limits.max_body_size = 0;
    unbounded.cap                  = std::numeric_limits<std::size_t>::max();
    feed(unbounded, status + "Content-Length: 18446744073709551615\r\n\r\nabc");
    EXPECT_EQ(step(proto, unbounded), 0u);
    EXPECT_FALSE(proto.ok());
    EXPECT_EQ(proto.cut_by({}), "") << "a limit of none, or a cap of none, was named";
    // An io that tells the build's cap -- a session's, as long as it sets no other -- names the constant too.
    CappedClientFakeIO                             told;
    qb::protocol::http::client<CappedClientFakeIO> told_proto(told);
    told.limits.max_body_size = 0;
    told.cap                  = QB_MAX_READ_BUFFER_SIZE;
    feed(told, status + "Content-Length: " + std::to_string(QB_MAX_READ_BUFFER_SIZE) + "\r\n\r\nabc");
    EXPECT_EQ(step(told_proto, told), 0u);
    EXPECT_FALSE(told_proto.ok());
    EXPECT_EQ(told_proto.cut_by({}), "HTTP/1.1 response exceeds the connection's read buffer cap of " + std::to_string(QB_MAX_READ_BUFFER_SIZE)
                                         + " bytes (QB_MAX_READ_BUFFER_SIZE)");
}

// An io that tells no read cap has none: under a body limit of none a declared length past the build's cap is waited for,
// and a chunked body is held to nothing. The same length on an io that tells the build's cap is refused at the end of its
// header section.
TEST(Http1ProtocolFraming, AnIoThatTellsNoReadCapHoldsABodyToItsLimitAlone) {
    using namespace http1_qb1280_read_cap_test;
    {
        RefusingServerFakeIO                             io;
        qb::protocol::http::server<RefusingServerFakeIO> proto(io);
        io.limits.max_body_size = 0;
        feed(io, upload(std::size_t{QB_MAX_READ_BUFFER_SIZE} + 1) + "abc");
        EXPECT_EQ(step(proto, io), 0u);
        EXPECT_TRUE(io.refusals.empty()) << "a cap the io never told refused the body";
        EXPECT_TRUE(proto.ok());
    }
    {
        CappedServerFakeIO                             io;
        qb::protocol::http::server<CappedServerFakeIO> proto(io);
        io.limits.max_body_size = 0;
        io.cap                  = QB_MAX_READ_BUFFER_SIZE;
        feed(io, upload(std::size_t{QB_MAX_READ_BUFFER_SIZE} + 1) + "abc");
        EXPECT_EQ(step(proto, io), 0u);
        EXPECT_EQ(io.refusals, std::vector<int>{413});
    }
}

// A server's drain asks the protocol whether a message has begun (Huly QB-1280): a chunked body's chunks leave no byte
// in the input between two reads, so the input's size said a connection in the middle of an upload was idle. A header
// section being read is kept in the input, and says so by its bytes; once it has ended the parser says so.
TEST(Http1ProtocolFraming, AMessageBegunIsToldWhateverTheInputHolds) {
    using namespace http1_qb1280_read_cap_test;
    RefusingServerFakeIO                             io;
    qb::protocol::http::server<RefusingServerFakeIO> proto(io);
    EXPECT_FALSE(proto.message_begun());
    feed(io, "POST /up HTTP/1.1\r\nHo");
    EXPECT_TRUE(proto.message_begun()) << "bytes that wait in the input";
    EXPECT_EQ(step(proto, io), 0u);
    EXPECT_NE(io.input.size(), 0u) << "a header section being read is kept in the input";
    EXPECT_TRUE(proto.message_begun()) << "a header section begun";
    feed(io, "st: h\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n");
    EXPECT_EQ(step(proto, io), 0u);
    EXPECT_EQ(io.input.size(), 0u);
    EXPECT_TRUE(proto.message_begun()) << "a chunked body in progress, no byte of it in the input";
    feed(io, "0\r\n\r\n");
    EXPECT_GT(step(proto, io), 0u);
    ASSERT_EQ(io.request_count, 1);
    EXPECT_FALSE(proto.message_begun()) << "between two messages";
}

// ===========================================================================
// A handler that throws
// ===========================================================================

/// An io whose handler throws what the case gives it: a std::exception with a text, or an object that has none.
struct ThrowingFakeIO : ServerFakeIO {
    using base_io_t = ThrowingFakeIO;

    bool with_text = true;

    template <typename Message>
    void
    on(Message &&) {
        if (with_text)
            throw std::runtime_error("no such table");
        throw 42;
    }
};

// What the handler of an HTTP/1.1 message throws ends its connection. The program is told by nothing else, so the log names
// what was thrown, once (Huly QB-1284): the connection closed in silence.
template <typename Protocol>
void
a_throwing_handler_ends_the_connection_and_is_logged(std::string_view const message) {
    for (bool const with_text : {true, false}) {
        SCOPED_TRACE(with_text ? "a std::exception" : "an int");
        const auto run = [&] {
            ThrowingFakeIO io;
            io.with_text = with_text;
            Protocol proto(io);
            feed(io, message);
            EXPECT_EQ(step(proto, io), message.size());
            EXPECT_FALSE(proto.ok()) << "what the io asks before it reads more, and ends the connection on";
        };
#ifdef QB_WITH_LOGGING
        const auto log = log_of_test::log_of(run);
        EXPECT_EQ(log_of_test::occurrences(log, "HTTP/1.1 connection ended: the handler of its message threw"), 1u) << log;
        EXPECT_EQ(log_of_test::occurrences(log, with_text ? "threw: no such table" : "threw an unknown exception"), 1u) << log;
#else
        run();
#endif
    }
}

TEST(Http1ProtocolFraming, AServersHandlerThatThrowsEndsItsConnectionAndIsLogged) {
    a_throwing_handler_ends_the_connection_and_is_logged<qb::protocol::http::server<ThrowingFakeIO>>("GET / HTTP/1.1\r\nHost: h\r\n\r\n");
}

TEST(Http1ProtocolFraming, AClientsHandlerThatThrowsEndsItsConnectionAndIsLogged) {
    a_throwing_handler_ends_the_connection_and_is_logged<qb::protocol::http::client<ThrowingFakeIO>>(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
}
