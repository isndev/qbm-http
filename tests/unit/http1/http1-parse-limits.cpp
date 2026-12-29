/**
 * @file unit/http1/http1-parse-limits.cpp
 * @brief Inbound HTTP/1.1 Parser<> DoS limits, framing, and happy-path branches.
 *
 * Drives qb::http::Parser<Request>/Parser<Response> directly (no IO loop, no
 * socket) to verify:
 *   - inbound size caps (URL / header name / header value / header count /
 *     Content-Length / chunk size),
 *   - Transfer-Encoding vs Content-Length framing rules,
 *   - no-body status handling (204 / 304),
 *   - incremental / fragmented parsing correctness (URL + header reassembly,
 *     no double-counting of split header fields),
 *   - success branches: Content-Length body capture, repeated-header vectors,
 *     keep-alive / upgrade flag derivation, response status capture.
 *
 * Parser pause semantics confirmed against 1.1/protocol/base.h:
 *   - on_headers_complete() returns HPE_PAUSED (the parser pauses at
 *     end-of-headers); a body must be parsed in a second resume()+parse() pass.
 *   - error_pos points at the first unparsed (body) byte.
 *   - on_body accumulates into _chunked; on_message_complete moves it into
 *     msg.body() and returns 1 -> HPE_CB_MESSAGE_COMPLETE.
 *   - repeated field names are stored as a vector; header(name, index) indexes it.
 *   - keep_alive / upgrade are derived in on_headers_complete and live on the
 *     parsed message.
 *   - on_status keeps only the numeric status_code (reason phrase is not retained).
 *
 * qb - C++ Actor Framework
 * Copyright (C) 2011-2026 isndev (www.qbaf.io). All rights reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *         http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <cstddef>
#include <cstdio>
#include <gtest/gtest.h>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <qbm/http/1.1/protocol/base.h>
#include <qbm/http/http.h>

using namespace qb::http;

// ====================================================================
// Inbound parser limits
// ====================================================================

class IncomingParserLimitsTest : public ::testing::Test {};

TEST_F(IncomingParserLimitsTest, OversizedUrlIsRejectedWhileParsing) {
    qb::http::Parser<Request> parser;
    std::string               raw = "GET /" + std::string(protocol_limits::MAX_URL_LENGTH + 1, 'x') + " HTTP/1.1\r\n\r\n";

    EXPECT_EQ(parser.parse(raw.data(), raw.size()), HPE_USER);
}

TEST_F(IncomingParserLimitsTest, OversizedHeaderNameIsRejectedWhileParsing) {
    qb::http::Parser<Request> parser;
    std::string               raw =
        "GET / HTTP/1.1\r\nHost: example.test\r\n" + std::string(protocol_limits::MAX_HEADER_NAME_LENGTH + 1, 'H') + ": value\r\n\r\n";

    EXPECT_EQ(parser.parse(raw.data(), raw.size()), HPE_USER);
}

TEST_F(IncomingParserLimitsTest, OversizedHeaderValueIsRejectedWhileParsing) {
    qb::http::Parser<Request> parser;
    std::string               raw =
        "GET / HTTP/1.1\r\nHost: example.test\r\nX-Test: " + std::string(protocol_limits::MAX_HEADER_VALUE_LENGTH + 1, 'V') + "\r\n\r\n";

    EXPECT_EQ(parser.parse(raw.data(), raw.size()), HPE_USER);
}

TEST_F(IncomingParserLimitsTest, TooManyHeadersAreRejectedWhileParsing) {
    qb::http::Parser<Request> parser;
    std::string               raw = "GET / HTTP/1.1\r\nHost: example.test\r\n"; // the Host field is one of the MAX_HEADERS_COUNT + 1
    for (std::size_t i = 0; i < protocol_limits::MAX_HEADERS_COUNT; ++i) {
        raw += "X-Test-" + std::to_string(i) + ": value\r\n";
    }
    raw += "\r\n";

    EXPECT_EQ(parser.parse(raw.data(), raw.size()), HPE_USER);
}

TEST_F(IncomingParserLimitsTest, OversizedContentLengthIsRejectedBeforeBodyAllocation) {
    qb::http::Parser<Request> at_limit;
    std::string               allowed =
        "POST /upload HTTP/1.1\r\nHost: example.test\r\nContent-Length: " + std::to_string(protocol_limits::MAX_BODY_SIZE) + "\r\n\r\n";
    EXPECT_EQ(at_limit.parse(allowed.data(), allowed.size()), HPE_PAUSED);
    EXPECT_TRUE(at_limit.headers_completed());

    qb::http::Parser<Request> parser;
    std::string               raw =
        "POST /upload HTTP/1.1\r\nHost: example.test\r\nContent-Length: " + std::to_string(protocol_limits::MAX_BODY_SIZE + 1) + "\r\n\r\n";

    const auto result = parser.parse(raw.data(), raw.size());
    // llhttp maps qb's on_headers_complete refusal to this callback code and
    // replaces the custom reason with "User callback error". The paired
    // boundary control proves the one-byte excess triggered this refusal.
    EXPECT_EQ(result, HPE_CB_HEADERS_COMPLETE);
}

// The chunk limit's parse-path: a chunked-transfer chunk declaring more than the
// configured limit is refused by on_chunk_header at its chunk-size line, before
// on_body sees a byte of it (Huly QB-1248); llhttp reports a refusal from that
// callback as HPE_CB_CHUNK_HEADER. The 16MB that follow the line are not read.
TEST_F(IncomingParserLimitsTest, OversizedChunkIsRejectedWhileParsing) {
    qb::http::Parser<Request> parser;
    qb::http::request_limits  limits;
    limits.max_chunk_size = protocol_limits::MAX_CHUNK_SIZE; // none by default (Huly QB-1421)
    parser.set_request_limits(limits);

    const std::string headers = "POST /upload HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n";
    ASSERT_EQ(parser.parse(headers.data(), headers.size()), HPE_PAUSED);
    ASSERT_TRUE(parser.headers_completed());

    const std::size_t chunk_len = protocol_limits::MAX_CHUNK_SIZE + 1;
    std::string       chunk_size_line;
    {
        char buf[32];
        std::snprintf(buf, sizeof(buf), "%zx\r\n", chunk_len); // hex chunk-size
        chunk_size_line = buf;
    }
    std::string chunk = chunk_size_line + std::string(chunk_len, 'Z') + "\r\n0\r\n\r\n";

    parser.resume();
    EXPECT_EQ(parser.parse(chunk.data(), chunk.size()), HPE_CB_CHUNK_HEADER);
}

TEST_F(IncomingParserLimitsTest, HeaderOnlyRequestNormalizesUnknownLengthToZero) {
    qb::http::Parser<Request> parser;
    std::string               raw = "GET /health HTTP/1.1\r\nHost: example.test\r\n\r\n";

    EXPECT_EQ(parser.parse(raw.data(), raw.size()), HPE_PAUSED);
    EXPECT_TRUE(parser.headers_completed());
    EXPECT_EQ(parser.content_length, 0u);
}

// ====================================================================
// Transfer-Encoding / Content-Length framing
// ====================================================================

TEST_F(IncomingParserLimitsTest, ChunkedTransferEncodingIsAcceptedWhileParsing) {
    qb::http::Parser<Request> parser;
    std::string               raw = "POST /upload HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n";

    EXPECT_EQ(parser.parse(raw.data(), raw.size()), HPE_PAUSED);
    EXPECT_TRUE(parser.headers_completed());
}

TEST_F(IncomingParserLimitsTest, UnsupportedTransferEncodingIsRejectedWhileParsing) {
    qb::http::Parser<Request> parser;
    std::string               raw = "POST /upload HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: gzip, chunked\r\n\r\n";

    const auto err = parser.parse(raw.data(), raw.size());
    EXPECT_NE(err, HPE_OK);
    EXPECT_NE(err, HPE_PAUSED);
}

TEST_F(IncomingParserLimitsTest, TransferEncodingWithContentLengthIsRejectedWhileParsing) {
    qb::http::Parser<Request> parser;
    std::string               raw = "POST /upload HTTP/1.1\r\n"
                                    "Host: example.test\r\n"
                                    "Transfer-Encoding: chunked\r\n"
                                    "Content-Length: 3\r\n\r\n";

    EXPECT_NE(parser.parse(raw.data(), raw.size()), HPE_PAUSED);
}

TEST_F(IncomingParserLimitsTest, NoBodyResponseStatusIgnoresDeclaredContentLength) {
    qb::http::Parser<Response> parser;
    std::string                raw = "HTTP/1.1 304 Not Modified\r\n"
                                     "Content-Length: 4\r\n\r\n";

    EXPECT_EQ(parser.parse(raw.data(), raw.size()), HPE_PAUSED);
    EXPECT_TRUE(parser.headers_completed());
    EXPECT_EQ(parser.content_length, 0u);
}

TEST_F(IncomingParserLimitsTest, NoContentResponseIgnoresDeclaredContentLength) {
    qb::http::Parser<Response> parser;
    std::string                raw = "HTTP/1.1 204 No Content\r\n"
                                     "Content-Length: 4\r\n\r\n";

    EXPECT_EQ(parser.parse(raw.data(), raw.size()), HPE_PAUSED);
    EXPECT_TRUE(parser.headers_completed());
    EXPECT_EQ(parser.content_length, 0u);
}

// ====================================================================
// Incremental / fragmented parsing
// ====================================================================

TEST_F(IncomingParserLimitsTest, FragmentedHeaderFieldAndValueAreReassembledCorrectly) {
    qb::http::Parser<Request> parser;

    const std::string chunk1 = "GET / HTTP/1.1\r\nHost: example.test\r\nX-Cus";
    const std::string chunk2 = "tom-Hea";
    const std::string chunk3 = "der: value-";
    const std::string chunk4 = "part-1";
    const std::string chunk5 = "part-2\r\n\r\n";

    EXPECT_EQ(parser.parse(chunk1.data(), chunk1.size()), HPE_OK);
    EXPECT_EQ(parser.parse(chunk2.data(), chunk2.size()), HPE_OK);
    EXPECT_EQ(parser.parse(chunk3.data(), chunk3.size()), HPE_OK);
    EXPECT_EQ(parser.parse(chunk4.data(), chunk4.size()), HPE_OK);
    EXPECT_EQ(parser.parse(chunk5.data(), chunk5.size()), HPE_PAUSED);

    EXPECT_TRUE(parser.headers_completed());
    EXPECT_EQ(parser.get_parsed_message().header("X-Custom-Header"), "value-part-1part-2");
}

TEST_F(IncomingParserLimitsTest, IncrementalParsingDoesNotOvercountFragmentedHeaderFields) {
    qb::http::Parser<Request> parser;
    std::string               raw = "GET / HTTP/1.1\r\nHost: example.test\r\n"; // the Host field is one of the MAX_HEADERS_COUNT
    for (std::size_t i = 1; i < protocol_limits::MAX_HEADERS_COUNT; ++i) {
        raw += "X-H-" + std::to_string(i) + ": v\r\n";
    }
    raw += "\r\n";

    http_errno_t last_err = HPE_OK;
    for (char c : raw) {
        last_err = parser.parse(&c, 1);
        if (last_err != HPE_OK) {
            break;
        }
    }

    EXPECT_EQ(last_err, HPE_PAUSED);
    EXPECT_TRUE(parser.headers_completed());
}

TEST_F(IncomingParserLimitsTest, FragmentedUrlIsReassembledCorrectly) {
    qb::http::Parser<Request> parser;

    const std::string chunk1 = "GET /api/v1/";
    const std::string chunk2 = "users?name=ali";
    const std::string chunk3 = "ce HTTP/1.1\r\nHost: example.test\r\n\r\n";

    EXPECT_EQ(parser.parse(chunk1.data(), chunk1.size()), HPE_OK);
    EXPECT_EQ(parser.parse(chunk2.data(), chunk2.size()), HPE_OK);
    EXPECT_EQ(parser.parse(chunk3.data(), chunk3.size()), HPE_PAUSED);
    EXPECT_TRUE(parser.headers_completed());
    EXPECT_EQ(parser.get_parsed_message().uri().source(), "/api/v1/users?name=alice");
}

// The target is read by its form once it has ended, never piece by piece (Huly QB-1177): a `//` split over two
// pieces is still an origin-form path, a refused byte in the second piece is the refusal 400, and a `|` there, which
// a browser sends unencoded, is a path byte (Huly QB-1187).
TEST_F(IncomingParserLimitsTest, FragmentedTargetIsReadByItsFormOnceItHasEnded) {
    {
        qb::http::Parser<Request> parser;
        const std::string         chunk1 = "GET /";
        const std::string         chunk2 = "/evil.test/x?q=1 HTTP/1.1\r\nHost: example.test\r\n\r\n";
        EXPECT_EQ(parser.parse(chunk1.data(), chunk1.size()), HPE_OK);
        EXPECT_EQ(parser.parse(chunk2.data(), chunk2.size()), HPE_PAUSED);
        auto const &uri = parser.get_parsed_message().uri();
        EXPECT_TRUE(uri.host().empty());
        EXPECT_EQ(uri.path(), "//evil.test/x");
        EXPECT_EQ(uri.query("q"), "1");
    }
    {
        qb::http::Parser<Request> parser;
        const std::string         chunk1 = "GET /a";
        const std::string         chunk2 = "^b HTTP/1.1\r\nHost: example.test\r\n\r\n";
        EXPECT_EQ(parser.parse(chunk1.data(), chunk1.size()), HPE_OK);
        EXPECT_NE(parser.parse(chunk2.data(), chunk2.size()), HPE_PAUSED);
        EXPECT_EQ(parser.refusal_status(), HTTP_STATUS_BAD_REQUEST);
    }
    {
        qb::http::Parser<Request> parser;
        const std::string         chunk1 = "GET /a";
        const std::string         chunk2 = "|b[c] HTTP/1.1\r\nHost: example.test\r\n\r\n";
        EXPECT_EQ(parser.parse(chunk1.data(), chunk1.size()), HPE_OK);
        EXPECT_EQ(parser.parse(chunk2.data(), chunk2.size()), HPE_PAUSED);
        EXPECT_EQ(parser.get_parsed_message().uri().path(), "/a|b[c]");
    }
}

// The Host field is checked once the header section has ended (RFC 9112 §3.2, Huly QB-1186): an HTTP/1.1 request
// carries one, no request two field lines, and its value is empty or a host and an optional port -- otherwise the
// refusal is 400. A target that names its authority itself (absolute-form, CONNECT's authority-form) overrides the
// field, which then reads the target's authority as the client wrote it -- no port added, none dropped.
TEST_F(IncomingParserLimitsTest, TheHostFieldIsCheckedOnceTheHeaderSectionEnds) {
    auto const outcome = [](std::string const &raw) {
        qb::http::Parser<Request> parser;
        auto const                err = parser.parse(raw.data(), raw.size());
        return std::pair<int, int>{err, parser.refusal_status()};
    };
    for (std::string const raw :
         {"GET / HTTP/1.1\r\n\r\n", "GET / HTTP/1.1\r\nHost: a\r\nhost: a\r\n\r\n", "GET / HTTP/1.0\r\nHost: a\r\nHost: b\r\n\r\n",
          "GET / HTTP/1.1\r\nHost: a b\r\n\r\n", "GET / HTTP/1.1\r\nHost: u@a\r\n\r\n", "GET / HTTP/1.1\r\nHost: a:65536\r\n\r\n",
          "GET / HTTP/1.1\r\nHost: [fe80::1%25eth0]\r\n\r\n", "GET http://example.test/ HTTP/1.1\r\n\r\n",
          "CONNECT example.test:443 HTTP/1.1\r\n\r\n", "OPTIONS * HTTP/1.1\r\n\r\n"})
        EXPECT_EQ(outcome(raw), (std::pair<int, int>{HPE_CB_HEADERS_COMPLETE, HTTP_STATUS_BAD_REQUEST})) << raw;
    for (std::string const raw :
         {"GET / HTTP/1.0\r\n\r\n", "GET / HTTP/1.1\r\nHost:\r\n\r\n", "GET / HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n",
          "GET / HTTP/1.1\r\nHost: a:0\r\n\r\n", "GET / HTTP/1.1\r\nHost: xn--bcher-kva.example:65535\r\n\r\n"})
        EXPECT_EQ(outcome(raw), (std::pair<int, int>{HPE_PAUSED, 0})) << raw;

    auto const host_field = [](std::string const &raw) -> std::string {
        qb::http::Parser<Request> parser;
        if (parser.parse(raw.data(), raw.size()) != HPE_PAUSED)
            return "refused";
        return parser.get_parsed_message().header("Host");
    };
    EXPECT_EQ(host_field("GET /x HTTP/1.1\r\nHost: Example.Test:8080\r\n\r\n"), "Example.Test:8080") << "origin-form: the field, as sent";
    EXPECT_EQ(host_field("GET http://example.test:8080/x HTTP/1.1\r\nHost: evil.test\r\n\r\n"), "example.test:8080");
    EXPECT_EQ(host_field("GET https://example.test:443/x HTTP/1.1\r\nHost: evil.test\r\n\r\n"), "example.test:443");
    EXPECT_EQ(host_field("GET ftp://example.test/x HTTP/1.1\r\nHost: evil.test\r\n\r\n"), "example.test")
        << "not the default port the URI parser knows for the scheme";
    EXPECT_EQ(host_field("GET http://example.test?q=1 HTTP/1.1\r\nHost: evil.test\r\n\r\n"), "example.test");
    EXPECT_EQ(host_field("CONNECT [::1]:443 HTTP/1.1\r\nHost: evil.test\r\n\r\n"), "[::1]:443");
    EXPECT_EQ(host_field("OPTIONS * HTTP/1.1\r\nHost: example.test\r\n\r\n"), "example.test") << "asterisk-form: the field";
}

// reset() starts the next request's Host count afresh: a parser that refused a malformed or a doubled Host field,
// and one that accepted a request, judges the next request's field on its own.
TEST_F(IncomingParserLimitsTest, AResetParserJudgesTheNextRequestsHostAlone) {
    qb::http::Parser<Request> parser;
    std::string const         next = "GET / HTTP/1.1\r\nHost: a\r\n\r\n";
    for (std::string const &first :
         {std::string{"GET / HTTP/1.1\r\nHost: a b\r\n\r\n"}, std::string{"GET / HTTP/1.1\r\nHost: a\r\nHost: a\r\n\r\n"}, next}) {
        (void) parser.parse(first.data(), first.size());
        parser.reset();
        EXPECT_EQ(parser.parse(next.data(), next.size()), HPE_PAUSED) << "after " << first;
        EXPECT_EQ(parser.refusal_status(), 0) << "after " << first;
        parser.reset();
    }
}

TEST_F(IncomingParserLimitsTest, FragmentedUrlRespectsCumulativeLimit) {
    qb::http::Parser<Request> parser;

    const std::string part1 = "GET /" + std::string(protocol_limits::MAX_URL_LENGTH - 10, 'a');
    const std::string part2 = std::string(20, 'b') + " HTTP/1.1\r\nHost: example.test\r\n\r\n";

    EXPECT_EQ(parser.parse(part1.data(), part1.size()), HPE_OK);
    EXPECT_EQ(parser.parse(part2.data(), part2.size()), HPE_USER);
}

// ====================================================================
// Parser happy-path success branches
// ====================================================================

class IncomingParserHappyPathTest : public ::testing::Test {};

TEST_F(IncomingParserHappyPathTest, ContentLengthBodyIsCapturedAndMessageCompletes) {
    qb::http::Parser<Request> parser;
    const std::string         raw = "POST /x HTTP/1.1\r\nHost: example.test\r\nContent-Length: 5\r\n\r\nhello";

    EXPECT_EQ(parser.parse(raw.data(), raw.size()), HPE_PAUSED);
    EXPECT_TRUE(parser.headers_completed());
    EXPECT_EQ(parser.content_length, 5u);

    const std::size_t body_offset = static_cast<std::size_t>(parser.error_pos - raw.data());
    ASSERT_LT(body_offset, raw.size());

    parser.resume();
    EXPECT_EQ(parser.parse(raw.data() + body_offset, raw.size() - body_offset), HPE_CB_MESSAGE_COMPLETE);

    auto &msg = parser.get_parsed_message();
    EXPECT_EQ(msg.method(), HTTP_POST);
    EXPECT_EQ(msg.body().size(), 5u);
    EXPECT_EQ(msg.body().as<std::string>(), "hello");
    EXPECT_EQ(msg.body().as<std::string_view>(), std::string_view("hello"));
}

TEST_F(IncomingParserHappyPathTest, RepeatedHeaderFieldIsStoredAsMultipleValues) {
    qb::http::Parser<Request> parser;
    const std::string         raw = "GET / HTTP/1.1\r\n"
                                    "Host: example.test\r\n"
                                    "X-Multi: alpha\r\n"
                                    "X-Multi: beta\r\n\r\n";

    EXPECT_EQ(parser.parse(raw.data(), raw.size()), HPE_PAUSED);
    EXPECT_TRUE(parser.headers_completed());

    auto      &msg = parser.get_parsed_message();
    const auto it  = msg.headers().find("X-Multi");
    ASSERT_NE(it, msg.headers().end());
    ASSERT_EQ(it->second.size(), 2u);
    EXPECT_EQ(it->second[0], "alpha");
    EXPECT_EQ(it->second[1], "beta");
    EXPECT_EQ(msg.header("X-Multi", 0), "alpha");
    EXPECT_EQ(msg.header("X-Multi", 1), "beta");
}

TEST_F(IncomingParserHappyPathTest, KeepAliveDefaultsTrueForHttp11) {
    qb::http::Parser<Request> parser;
    const std::string         raw = "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n";

    EXPECT_EQ(parser.parse(raw.data(), raw.size()), HPE_PAUSED);
    ASSERT_TRUE(parser.headers_completed());

    auto &msg = parser.get_parsed_message();
    EXPECT_EQ(msg.major_version, 1u);
    EXPECT_EQ(msg.minor_version, 1u);
    EXPECT_TRUE(msg.keep_alive);
}

TEST_F(IncomingParserHappyPathTest, ConnectionCloseDisablesKeepAliveOnHttp11) {
    qb::http::Parser<Request> parser;
    const std::string         raw = "GET / HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n";

    EXPECT_EQ(parser.parse(raw.data(), raw.size()), HPE_PAUSED);
    ASSERT_TRUE(parser.headers_completed());
    EXPECT_FALSE(parser.get_parsed_message().keep_alive);
}

TEST_F(IncomingParserHappyPathTest, KeepAliveDefaultsFalseForHttp10) {
    qb::http::Parser<Request> parser;
    const std::string         raw = "GET / HTTP/1.0\r\nHost: example.test\r\n\r\n";

    EXPECT_EQ(parser.parse(raw.data(), raw.size()), HPE_PAUSED);
    ASSERT_TRUE(parser.headers_completed());

    auto &msg = parser.get_parsed_message();
    EXPECT_EQ(msg.major_version, 1u);
    EXPECT_EQ(msg.minor_version, 0u);
    EXPECT_FALSE(msg.keep_alive);
}

TEST_F(IncomingParserHappyPathTest, ConnectionKeepAliveEnablesKeepAliveOnHttp10) {
    qb::http::Parser<Request> parser;
    const std::string         raw = "GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n";

    EXPECT_EQ(parser.parse(raw.data(), raw.size()), HPE_PAUSED);
    ASSERT_TRUE(parser.headers_completed());
    EXPECT_TRUE(parser.get_parsed_message().keep_alive);
}

TEST_F(IncomingParserHappyPathTest, UpgradeFlagIsSetForConnectionUpgrade) {
    qb::http::Parser<Request> parser;
    const std::string         raw = "GET / HTTP/1.1\r\n"
                                    "Host: example.test\r\n"
                                    "Connection: Upgrade\r\n"
                                    "Upgrade: h2c\r\n\r\n";

    EXPECT_EQ(parser.parse(raw.data(), raw.size()), HPE_PAUSED);
    ASSERT_TRUE(parser.headers_completed());

    auto &msg = parser.get_parsed_message();
    EXPECT_TRUE(msg.upgrade);
    EXPECT_EQ(msg.header("Upgrade"), "h2c");
}

TEST_F(IncomingParserHappyPathTest, ResponseStatusCodeIsCaptured) {
    qb::http::Parser<Response> parser;
    const std::string          raw = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";

    EXPECT_EQ(parser.parse(raw.data(), raw.size()), HPE_PAUSED);
    ASSERT_TRUE(parser.headers_completed());

    auto &msg = parser.get_parsed_message();
    EXPECT_EQ(msg.status(), 404);
    EXPECT_EQ(parser.content_length, 0u);
}

// ====================================================================
// A copied or moved Parser parses into ITSELF (Huly QB-510)
//
// llhttp hands every callback the http_t* it is executing; the callbacks used to reach the
// C++ object through http_t::data, which reset() pointed at `this`. The implicit copy and
// move copied that pointer verbatim, so a copy kept writing into its SOURCE: what the copy
// parsed never reached its own message, and once the source was gone the callbacks wrote
// into a dead object. The callbacks now recover the Parser from the http_t* they are given,
// which is the object being executed — whatever it was copied or moved from. Parser<Response>
// keeps the URI semantics of a request (QB-351) out of the picture.
// ====================================================================

class ParserCopyMoveTest : public ::testing::Test {
protected:
    // Mid header block: X-First is parsed but not committed yet (a pair is committed on the next
    // field), so the continuation must commit it into the parser that executes it.
    const std::string head = "HTTP/1.1 200 OK\r\nX-First: 1\r\n";
    const std::string tail = "X-Second: 2\r\nContent-Length: 0\r\n\r\n";

    void
    expect_owns_its_parse(qb::http::Parser<Response> &parser, const char *what) {
        ASSERT_EQ(parser.parse(tail.data(), tail.size()), HPE_PAUSED) << what;
        EXPECT_TRUE(parser.headers_completed()) << what;
        auto &msg = parser.get_parsed_message();
        EXPECT_EQ(msg.status(), 200) << what;
        EXPECT_EQ(msg.header("X-First"), "1") << what << ": the pending pair was committed elsewhere";
        EXPECT_EQ(msg.header("X-Second"), "2") << what << ": the continuation was parsed into another object";
    }

    static void
    expect_untouched(qb::http::Parser<Response> &source, const char *what) {
        EXPECT_FALSE(source.headers_completed()) << what << ": the other parser's continuation completed THIS one";
        EXPECT_TRUE(source.get_parsed_message().headers().empty()) << what << ": the other parser's headers landed here";
    }
};

TEST_F(ParserCopyMoveTest, ACopyParsesIntoItselfAndLeavesItsSourceAlone) {
    qb::http::Parser<Response> source;
    ASSERT_EQ(source.parse(head.data(), head.size()), HPE_OK);

    qb::http::Parser<Response> copy(source);
    expect_owns_its_parse(copy, "copy-constructed");
    expect_untouched(source, "source of a copy");

    // The source still owns its own, different continuation.
    const std::string other = "X-Third: 3\r\nContent-Length: 0\r\n\r\n";
    ASSERT_EQ(source.parse(other.data(), other.size()), HPE_PAUSED);
    EXPECT_EQ(source.get_parsed_message().header("X-First"), "1");
    EXPECT_EQ(source.get_parsed_message().header("X-Third"), "3");
    EXPECT_FALSE(source.get_parsed_message().has_header("X-Second"));
    EXPECT_FALSE(copy.get_parsed_message().has_header("X-Third"));
}

TEST_F(ParserCopyMoveTest, AssignmentAndMoveTransferTheParse) {
    {
        qb::http::Parser<Response> source;
        ASSERT_EQ(source.parse(head.data(), head.size()), HPE_OK);
        qb::http::Parser<Response> target;
        target = source;
        expect_owns_its_parse(target, "copy-assigned");
        expect_untouched(source, "source of a copy assignment");
    }
    {
        qb::http::Parser<Response> source;
        ASSERT_EQ(source.parse(head.data(), head.size()), HPE_OK);
        qb::http::Parser<Response> moved(std::move(source));
        expect_owns_its_parse(moved, "move-constructed");
    }
    {
        qb::http::Parser<Response> source;
        ASSERT_EQ(source.parse(head.data(), head.size()), HPE_OK);
        qb::http::Parser<Response> target;
        target = std::move(source);
        expect_owns_its_parse(target, "move-assigned");
    }
}

// The lifetime half: the copy outlives its source. Under AddressSanitizer the old shape is a
// heap-use-after-free inside the header callback.
TEST_F(ParserCopyMoveTest, ACopyOutlivesItsSource) {
    auto source = std::make_unique<qb::http::Parser<Response>>();
    ASSERT_EQ(source->parse(head.data(), head.size()), HPE_OK);
    qb::http::Parser<Response> copy(*source);
    source.reset();
    expect_owns_its_parse(copy, "copy of a destroyed source");
}

// A copy taken inside a chunked body keeps the body bytes already seen and accumulates the
// rest into itself.
TEST_F(ParserCopyMoveTest, ACopyTakenMidBodyFinishesTheBodyItself) {
    qb::http::Parser<Response> source;
    const std::string          headers = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    ASSERT_EQ(source.parse(headers.data(), headers.size()), HPE_PAUSED);
    source.resume();
    const std::string first = "5\r\nhel";
    ASSERT_EQ(source.parse(first.data(), first.size()), HPE_OK);

    qb::http::Parser<Response> copy(source);
    const std::string          rest = "lo\r\n0\r\n\r\n";
    ASSERT_EQ(copy.parse(rest.data(), rest.size()), HPE_CB_MESSAGE_COMPLETE);
    EXPECT_EQ(copy.get_parsed_message().body().as<std::string>(), "hello");
    EXPECT_EQ(source.get_parsed_message().body().size(), 0u) << "the copy completed the SOURCE's message";
}

// ====================================================================
// The Transfer-Encoding check scans the field in place (Huly QB-1248): its verdict is the one of the split into a
// vector of strings it replaced, for every shape -- exactly one non-empty token across the field lines, `chunked` in
// any case, HTTP whitespace trimmed. The split is kept here as the oracle; a 200 carries the field, so no exemption of
// a bodyless response applies. A field line with no value, whitespace alone included, is refused before the check,
// whatever the others hold (Huly QB-1463); an empty element beside a comma is let go.
// ====================================================================

namespace http1_transfer_coding_scan_test {
[[nodiscard]] bool
split_verdict(std::vector<std::string> const &lines) {
    std::vector<std::string> tokens;
    for (auto const &value : lines) {
        if (qb::http::utility::trim_http_whitespace(value).empty())
            return false;
        for (auto token : qb::http::utility::split_string<std::string>(value, ",")) {
            token = std::string(qb::http::utility::trim_http_whitespace(token));
            if (!token.empty())
                tokens.emplace_back(std::move(token));
        }
    }
    return tokens.size() == 1 && qb::http::utility::iequals(tokens.front(), "chunked");
}

[[nodiscard]] bool
parser_accepts(std::vector<std::string> const &lines) {
    std::string wire = "HTTP/1.1 200 OK\r\n";
    for (auto const &value : lines)
        wire += "Transfer-Encoding: " + value + "\r\n";
    wire += "\r\n";
    qb::http::Parser<Response> parser;
    return parser.parse(wire.data(), wire.size()) == HPE_PAUSED && parser.headers_completed();
}
} // namespace http1_transfer_coding_scan_test

TEST(TransferCodingScan, EveryShapeGetsTheVerdictOfTheSplit) {
    using namespace http1_transfer_coding_scan_test;
    const std::vector<std::pair<std::vector<std::string>, bool>> table = {
        {{""}, false},
        {{" "}, false},
        {{","}, false},
        {{", ,"}, false},
        {{"chunked"}, true},
        {{"CHUNKED"}, true},
        {{" chunked "}, true},
        {{"chunked,"}, true},
        {{",chunked"}, true},
        {{"gzip, chunked"}, false},
        {{"chunked, chunked"}, false},
        {{"chunked", "chunked"}, false},
        {{"gzip", "chunked"}, false},
        {{",", "chunked"}, true},
        {{"chunked", ""}, false},
        {{"chunked", " "}, false},
        {{"chunked", "\t"}, false},
        {{"", "chunked"}, false},
        {{"chunked", " , "}, true},
        {{"\tchunked\t"}, true},
        {{"chunked\t,\t"}, true},
        {{"gzip"}, false},
        {{"chunk"}, false},
        {{"chunkeds"}, false},
        {{"ChUnKeD , "}, true},
    };
    for (auto const &[lines, expected] : table) {
        std::string shown;
        for (auto const &line : lines)
            shown += "[" + line + "]";
        EXPECT_EQ(split_verdict(lines), expected) << "the oracle disagrees with the table: " << shown;
        EXPECT_EQ(parser_accepts(lines), expected) << shown;
    }

    // Every join of one to three pieces (tokens, whitespace, nothing) on one field line, then a stride sample of pairs
    // of them on two.
    const std::vector<std::string> pieces = {"chunked", "CHUNKED", "gzip", " ", "\tchunked\t", ""};
    std::vector<std::string>       lines;
    for (std::size_t n = 1; n <= 3; ++n) {
        std::vector<std::size_t> at(n, 0);
        while (true) {
            std::string line;
            for (std::size_t i = 0; i < n; ++i)
                line += (i ? "," : "") + pieces[at[i]];
            lines.push_back(line);
            std::size_t i = 0;
            while (i < n && ++at[i] == pieces.size())
                at[i++] = 0;
            if (i == n)
                break;
        }
    }
    std::size_t checked = 0;
    for (auto const &line : lines) {
        EXPECT_EQ(parser_accepts({line}), split_verdict({line})) << "[" << line << "]";
        ++checked;
    }
    for (auto const &a : pieces) {
        for (auto const &b : pieces) {
            EXPECT_EQ(parser_accepts({a, b}), split_verdict({a, b})) << "[" << a << "][" << b << "]";
            ++checked;
        }
    }
    for (std::size_t a = 0; a < lines.size(); a += 7) {
        for (std::size_t b = 0; b < lines.size(); b += 11) {
            EXPECT_EQ(parser_accepts({lines[a], lines[b]}), split_verdict({lines[a], lines[b]})) << "[" << lines[a] << "][" << lines[b] << "]";
            ++checked;
        }
    }
    EXPECT_GT(checked, 1000u);
}

// A chunk is held to max_chunk_size by the size it declares, at the end of its chunk-size line, before a byte of it is
// read (Huly QB-1248). The limit was compared with each piece of the body the parser was handed: a reader hands the
// pieces it reads -- no larger than a read, 64 KiB on the server -- so a chunk of any size passed a limit of a read or
// more, and a Content-Length body handed in one piece larger than the chunk limit was refused as a chunk.
namespace http1_chunk_limit_test {
constexpr std::size_t kLimit = 64 * 1024;

struct Fed {
    bool         refused_at_size_line = false;
    http_errno_t err                  = HPE_OK;
    int          refusal              = 0;
    std::size_t  body                 = 0;
};

/// A chunked request of one chunk declaring @p declared bytes and holding them, handed in pieces of @p piece bytes, under
/// a chunk limit of 64 KiB and a body limit of @p body_limit (0: none); then the last chunk.
Fed
one_chunk(std::size_t declared, std::size_t piece, std::size_t body_limit = 0) {
    Parser<Request>          parser;
    qb::http::request_limits limits;
    limits.max_chunk_size = kLimit;
    limits.max_body_size  = body_limit;
    parser.set_request_limits(limits);
    const std::string head = "POST /up HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n";
    EXPECT_EQ(parser.parse(head.data(), head.size()), HPE_PAUSED);
    parser.resume();
    char line[32];
    std::snprintf(line, sizeof line, "%zx\r\n", declared);
    Fed out;
    out.err                  = parser.parse(line, std::strlen(line));
    out.refused_at_size_line = out.err != HPE_OK;
    const std::string data(piece, 'x');
    for (std::size_t fed = 0; out.err == HPE_OK && fed < declared; fed += piece)
        out.err = parser.parse(data.data(), std::min(piece, declared - fed));
    if (out.err == HPE_OK)
        out.err = parser.parse("\r\n0\r\n\r\n", 7);
    out.refusal = parser.refusal_status();
    out.body    = parser.get_parsed_message().body().size();
    return out;
}
} // namespace http1_chunk_limit_test

TEST(ChunkLimit, AChunkDeclaredPastTheLimitIsRefusedAtItsSizeLine) {
    using namespace http1_chunk_limit_test;
    for (const std::size_t declared : {kLimit + 1, 2 * kLimit, std::size_t{16} * 1024 * 1024 + 1}) {
        const auto fed = one_chunk(declared, 1024);
        EXPECT_TRUE(fed.refused_at_size_line) << declared << ": the chunk was read, in pieces under the limit";
        EXPECT_EQ(fed.refusal, 413) << declared;
        EXPECT_EQ(fed.body, 0u) << declared;
    }
}

TEST(ChunkLimit, AChunkAtTheLimitIsReadInPiecesOrWhole) {
    using namespace http1_chunk_limit_test;
    for (const std::size_t piece : {std::size_t{1024}, kLimit}) {
        const auto fed = one_chunk(kLimit, piece);
        EXPECT_EQ(fed.err, HPE_CB_MESSAGE_COMPLETE) << piece;
        EXPECT_EQ(fed.refusal, 0) << piece;
        EXPECT_EQ(fed.body, kLimit) << piece;
    }
}

TEST(ChunkLimit, TheBodyLimitStillHoldsAcrossChunks) {
    Parser<Request>          parser;
    qb::http::request_limits limits;
    limits.max_chunk_size = 64 * 1024;
    limits.max_body_size  = 100 * 1024;
    parser.set_request_limits(limits);
    const std::string head = "POST /up HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n";
    ASSERT_EQ(parser.parse(head.data(), head.size()), HPE_PAUSED);
    parser.resume();
    const std::string chunk = "f000\r\n" + std::string(0xf000, 'x') + "\r\n"; // 60 KiB, under the chunk limit
    EXPECT_EQ(parser.parse(chunk.data(), chunk.size()), HPE_OK);
    EXPECT_EQ(parser.parse(chunk.data(), 6), HPE_CB_CHUNK_HEADER) << "120 KiB passed a body limit of 100 KiB, or were read up to it";
    EXPECT_EQ(parser.refusal_status(), 413);
    EXPECT_STREQ(http_get_error_reason(static_cast<http_t *>(&parser)), "HTTP body exceeds configured size limit");
}

// By default a chunk has no limit of its own: it is held, by the size it declares, to what the body may still take (Huly
// QB-1421). Its default was 16 MiB, which 3.3.0 compared with each piece it read and so never refused: qb 3.3.0's client
// writes a chunked body as one chunk, and one of 20 MiB that a 3.3.0 server took was answered 413.
TEST(ChunkLimit, ByDefaultAChunkIsHeldToWhatTheBodyMayStillTake) {
    constexpr std::size_t kPiece = 64 * 1024;
    const std::string     head   = "POST /up HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n", piece(kPiece, 'x');
    const auto            line   = [](std::size_t size) {
        char text[32];
        std::snprintf(text, sizeof text, "%zx\r\n", size);
        return std::string(text);
    };
    const auto declare = [&](Parser<Request> &parser, std::size_t size) {
        EXPECT_EQ(parser.parse(head.data(), head.size()), HPE_PAUSED);
        parser.resume();
        const auto text = line(size);
        return parser.parse(text.data(), text.size());
    };
    { // the chunk of 3.3.0's client
        Parser<Request>       parser;
        constexpr std::size_t size = 20 * 1024 * 1024;
        ASSERT_EQ(declare(parser, size), HPE_OK) << "a chunk of 20 MiB was refused with the default limits";
        for (std::size_t fed = 0; fed < size; fed += kPiece)
            ASSERT_EQ(parser.parse(piece.data(), kPiece), HPE_OK) << fed;
        EXPECT_EQ(parser.parse("\r\n0\r\n\r\n", 7), HPE_CB_MESSAGE_COMPLETE);
        EXPECT_EQ(parser.get_parsed_message().body().size(), size);
    }
    { // the whole body's limit, and one past it: refused at its size line
        Parser<Request> at, past;
        EXPECT_EQ(declare(at, protocol_limits::MAX_BODY_SIZE), HPE_OK);
        EXPECT_EQ(declare(past, protocol_limits::MAX_BODY_SIZE + 1), HPE_CB_CHUNK_HEADER);
        EXPECT_EQ(past.refusal_status(), 413);
        EXPECT_STREQ(http_get_error_reason(static_cast<http_t *>(&past)), "HTTP body exceeds configured size limit");
    }
    { // a body limit the program raises, or sets to none, is the chunk's
        Parser<Request> raised, none;
        raised.set_max_body_size(3 * protocol_limits::MAX_BODY_SIZE);
        none.set_max_body_size(0);
        EXPECT_EQ(declare(raised, 3 * protocol_limits::MAX_BODY_SIZE), HPE_OK);
        EXPECT_EQ(declare(none, 40 * protocol_limits::MAX_BODY_SIZE), HPE_OK);
    }
    { // behind another chunk: to what is left, that and no more
        for (const std::size_t over : {std::size_t{0}, std::size_t{1}}) {
            Parser<Request> parser;
            parser.set_max_body_size(100);
            ASSERT_EQ(declare(parser, 60), HPE_OK);
            ASSERT_EQ(parser.parse(piece.data(), 60), HPE_OK);
            const auto next = "\r\n" + line(40 + over);
            EXPECT_EQ(parser.parse(next.data(), next.size()), over ? HPE_CB_CHUNK_HEADER : HPE_OK) << over;
        }
    }
    { // a chunk limit the program sets still holds, its reason its own
        Parser<Request>          parser;
        qb::http::request_limits limits;
        limits.max_chunk_size = kPiece;
        parser.set_request_limits(limits);
        EXPECT_EQ(declare(parser, kPiece + 1), HPE_CB_CHUNK_HEADER);
        EXPECT_STREQ(http_get_error_reason(static_cast<http_t *>(&parser)), "HTTP chunk exceeds configured chunk size limit");
    }
}

TEST(ChunkLimit, AContentLengthBodyIsNoChunk) {
    Parser<Request>          parser;
    qb::http::request_limits limits;
    limits.max_chunk_size = 1024;
    parser.set_request_limits(limits);
    const std::string head = "POST /up HTTP/1.1\r\nHost: h\r\nContent-Length: 4096\r\n\r\n";
    ASSERT_EQ(parser.parse(head.data(), head.size()), HPE_PAUSED);
    parser.resume();
    const std::string body(4096, 'x');
    EXPECT_EQ(parser.parse(body.data(), body.size()), HPE_CB_MESSAGE_COMPLETE) << "a body handed in one piece was refused as a chunk";
    EXPECT_EQ(parser.refusal_status(), 0);
    EXPECT_EQ(parser.get_parsed_message().body().size(), 4096u);
}

// Every refusal keeps the reason the parser gave it, read by http_get_error_reason() (Huly QB-1279). llhttp keeps the
// reason a span callback gives (the target, a field line, a body piece), but writes its own over the reason of a callback
// it checks itself -- `User callback error` after on_headers_complete, ``on_url_complete` callback error` and the like --
// so the version, Host, length, coding, target, trailer and chunk refusals all read as llhttp's. The status the peer is
// answered was right: only the reason read locally was lost.
namespace http1_failure_reason_test {
struct Case {
    const char              *label;
    std::string              wire;
    const char              *reason;
    qb::http::request_limits limits = {};
};

std::string
reason_after(Case const &c) {
    Parser<Request> parser;
    parser.set_request_limits(c.limits);
    auto err = parser.parse(c.wire.data(), c.wire.size());
    if (err == HPE_PAUSED) { // the header section passed: the body
        const auto at = static_cast<std::size_t>(parser.error_pos - c.wire.data());
        parser.resume();
        err = parser.parse(c.wire.data() + at, c.wire.size() - at);
    }
    EXPECT_NE(err, HPE_OK) << c.label;
    EXPECT_NE(err, HPE_CB_MESSAGE_COMPLETE) << c.label;
    const char *reason = http_get_error_reason(static_cast<http_t *>(&parser));
    return reason ? reason : "(none)";
}

qb::http::request_limits
limits_with(std::size_t qb::http::request_limits::*field, std::size_t value) {
    qb::http::request_limits limits;
    limits.*field = value;
    return limits;
}
} // namespace http1_failure_reason_test

TEST(FailureReason, EveryRefusalKeepsTheReasonItGave) {
    using namespace http1_failure_reason_test;
    using L                       = qb::http::request_limits;
    const std::string       chunk = "POST /u HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n";
    const std::vector<Case> cases = {
        // a callback llhttp checks itself: its reason was lost
        {"version", "GET / HTTP/2.0\r\nHost: h\r\n\r\n", "HTTP request version is not 1.x"},
        {"no Host", "GET / HTTP/1.1\r\n\r\n", "HTTP/1.1 request has no Host field"},
        {"two Host", "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", "HTTP request has more than one Host field"},
        {"Host", "GET / HTTP/1.1\r\nHost: a b\r\n\r\n", "HTTP Host field is not a host and an optional port"},
        {"length", "POST /u HTTP/1.1\r\nHost: h\r\nContent-Length: 9\r\n\r\n", "HTTP Content-Length exceeds configured body size limit",
         limits_with(&L::max_body_size, 4)},
        {"coding", "POST /u HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", "Unsupported HTTP Transfer-Encoding"},
        {"target", "GET * HTTP/1.1\r\nHost: h\r\n\r\n", "HTTP request target names no resource"},
        {"trailer field", chunk + "1\r\na\r\n0\r\nHost: b\r\n\r\n",
         "HTTP trailer section carries a field it must not (framing, connection, routing)"},
        {"trailer value", chunk + "1\r\na\r\n0\r\nX: 123456789\r\n\r\n", "HTTP header value exceeds configured size limit",
         limits_with(&L::max_header_value_length, 8)},
        {"chunk", chunk + "3\r\nabc\r\n", "HTTP chunk exceeds configured chunk size limit", limits_with(&L::max_chunk_size, 2)},
        // a span callback: its reason was kept (the controls)
        {"url", "GET /aaaaaaaaaaaaaaaaaaaa HTTP/1.1\r\nHost: h\r\n\r\n", "HTTP URL exceeds configured size limit",
         limits_with(&L::max_url_length, 8)},
        {"field name", "GET / HTTP/1.1\r\nHost: h\r\nXxxxxxxxxxx: 1\r\n\r\n", "HTTP header name exceeds configured size limit",
         limits_with(&L::max_header_name_length, 8)},
        {"body", chunk + "2\r\nab\r\n2\r\nab\r\n2\r\nab\r\n0\r\n\r\n", "HTTP body exceeds configured size limit",
         limits_with(&L::max_body_size, 4)},
    };
    for (auto const &c : cases)
        EXPECT_EQ(reason_after(c), c.reason) << c.label;
}

TEST(FailureReason, TheReasonOutlivesTheNextCallAndResetClearsIt) {
    Parser<Request>   parser;
    const std::string refused = "GET / HTTP/2.0\r\nHost: h\r\n\r\n";
    EXPECT_NE(parser.parse(refused.data(), refused.size()), HPE_OK);
    EXPECT_NE(parser.parse("x", 1), HPE_OK) << "a failed parser fails every call";
    EXPECT_STREQ(http_get_error_reason(static_cast<http_t *>(&parser)), "HTTP request version is not 1.x");
    parser.reset();
    const std::string good = "GET / HTTP/1.1\r\nHost: h\r\n\r\n";
    EXPECT_EQ(parser.parse(good.data(), good.size()), HPE_PAUSED);
    EXPECT_EQ(parser.refusal_status(), 0);
    const char *reason = http_get_error_reason(static_cast<http_t *>(&parser)); // llhttp's own, for the pause at the header section
    EXPECT_STRNE(reason ? reason : "", "HTTP request version is not 1.x") << "the last message's reason survived reset()";
}

// ====================================================================
// A declared length of 2^64-1 (Huly QB-1280). llhttp stores `Content-Length: 18446744073709551615` exactly, and it is a
// length like another: every declared length meets the body limit.
// ====================================================================

namespace http1_qb1280_parse_test {
constexpr std::string_view max_length = "18446744073709551615"; // 2^64-1

[[nodiscard]] std::string
request_declaring(std::string_view length, std::string_view after = "") {
    return "POST /upload HTTP/1.1\r\nHost: example.test\r\nContent-Length: " + std::string(length) + "\r\n\r\n" + std::string(after);
}

[[nodiscard]] std::string
response_declaring(std::string_view length, std::string_view after = "") {
    return "HTTP/1.1 200 OK\r\nContent-Length: " + std::string(length) + "\r\n\r\n" + std::string(after);
}
} // namespace http1_qb1280_parse_test

TEST(DeclaredLengthOf2To64Minus1, IsRefusedWith413LikeAnyLengthPastTheBodyLimit) {
    using namespace http1_qb1280_parse_test;
    qb::http::Parser<Request> request;
    const auto                req = request_declaring(max_length, "GET /next HTTP/1.1\r\nHost: example.test\r\n\r\n");
    EXPECT_NE(request.parse(req.data(), req.size()), HPE_PAUSED) << "the declared length was taken for no body";
    EXPECT_FALSE(request.headers_completed());
    EXPECT_EQ(request.refusal_status(), 413);

    qb::http::Parser<Response> response;
    const auto                 res = response_declaring(max_length, "abc");
    EXPECT_NE(response.parse(res.data(), res.size()), HPE_PAUSED) << "the declared length skipped the body limit";
    EXPECT_FALSE(response.headers_completed());
    EXPECT_EQ(response.refusal_status(), 413);

    // With the body limit disabled, the declared length passes the limit and is kept: it is no "unknown length" made 0.
    qb::http::Parser<Request> unlimited;
    unlimited.set_max_body_size(0); // none
    const auto declared = request_declaring(max_length);
    ASSERT_EQ(unlimited.parse(declared.data(), declared.size()), HPE_PAUSED);
    EXPECT_EQ(unlimited.content_length, std::numeric_limits<std::uint64_t>::max());
}

// Controls: no framing field is a length of 0 (llhttp starts every message at 0); a declared 0, an
// ordinary length and a chunked body frame as before; 2^64-2 is refused, as it was.
TEST(DeclaredLengthOf2To64Minus1, EveryOtherLengthFramesAsItDid) {
    using namespace http1_qb1280_parse_test;
    {
        qb::http::Parser<Request> parser;
        const std::string         raw = "GET /health HTTP/1.1\r\nHost: example.test\r\n\r\n";
        ASSERT_EQ(parser.parse(raw.data(), raw.size()), HPE_PAUSED);
        EXPECT_EQ(parser.content_length, 0u);
    }
    {
        qb::http::Parser<Request> parser;
        const auto                raw = request_declaring("0");
        ASSERT_EQ(parser.parse(raw.data(), raw.size()), HPE_PAUSED);
        EXPECT_EQ(parser.content_length, 0u);
    }
    {
        qb::http::Parser<Request> parser;
        const auto                raw = request_declaring("5", "hello");
        ASSERT_EQ(parser.parse(raw.data(), raw.size()), HPE_PAUSED);
        EXPECT_EQ(parser.content_length, 5u);
        const auto offset = static_cast<std::size_t>(parser.error_pos - raw.data());
        parser.resume();
        EXPECT_EQ(parser.parse(raw.data() + offset, raw.size() - offset), HPE_CB_MESSAGE_COMPLETE);
        EXPECT_EQ(parser.get_parsed_message().body().as<std::string>(), "hello");
    }
    {
        qb::http::Parser<Request> parser;
        const std::string raw = "POST /upload HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        ASSERT_EQ(parser.parse(raw.data(), raw.size()), HPE_PAUSED);
        const auto offset = static_cast<std::size_t>(parser.error_pos - raw.data());
        parser.resume();
        EXPECT_EQ(parser.parse(raw.data() + offset, raw.size() - offset), HPE_CB_MESSAGE_COMPLETE);
        EXPECT_EQ(parser.get_parsed_message().body().as<std::string>(), "hello");
    }
    {
        qb::http::Parser<Request> parser;
        const auto                raw = request_declaring("18446744073709551614");
        EXPECT_NE(parser.parse(raw.data(), raw.size()), HPE_PAUSED);
        EXPECT_EQ(parser.refusal_status(), 413);
    }
}
