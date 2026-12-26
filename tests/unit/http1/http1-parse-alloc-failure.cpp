/**
 * @file qbm/http/tests/unit/http1/http1-parse-alloc-failure.cpp
 * @brief An allocation that fails inside one of llhttp's callbacks refuses the message: nothing unwinds through llhttp.
 *
 * llhttp is C, and it calls the parser's callbacks from its own frames. An exception thrown in one -- an allocation
 * that stores a field line, the target, a chunk, a trailer field, the Host value an absolute-form target rewrites --
 * unwound through those frames, which is undefined behaviour, up to the protocol's noexcept getMessageSize(), which
 * terminated the process (Huly QB-1186). The callbacks are noexcept now, and the ones that allocate
 * refuse the message instead: 503 for an allocation failure.
 *
 * This binary replaces the global allocation functions -- every form, qb's qb_test_global_allocation.h -- with ones
 * that can be told to fail its N-th allocation from now, once,
 * and feeds a request (then a response) piece by piece. For each piece, every one of its allocations is made to fail
 * in turn, on a fresh parser fed the pieces before it normally: the parse must end with an error and the 503 refusal,
 * never with an exception, and every swept piece must allocate at least once, or the sweep proves nothing there.
 *
 * The piece that ends the request target is swept too: qb::io::uri's in-place readers, noexcept, report an allocation
 * failure -- the copy of the target, its query map -- as a failed read whose source() is empty, which
 * origin::request_target_uri() throws as std::bad_alloc: 503 (Huly QB-1248). They terminated the process before, and
 * the target was read as one that names no resource, 400.
 *
 * The body the h1 protocol copies out of its input buffer -- a declared one, or one the connection's close ends -- is no
 * callback's: its copy was refused in getMessageSize() and flush_eof(), noexcept, which ended the process (Huly QB-1284).
 * The message is refused as for the rest: 503 from a server, and a client's response is not delivered but failed, for memory.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <gtest/gtest.h>
#include <new>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <qb/system/allocator/pipe.h>

#include <qbm/http/1.1/protocol/base.h>
#include <qbm/http/1.1/protocol/client.h>

#include "qb_test_global_allocation.h" // qb's tests/shared: the twenty global allocation forms, replaced
#include <qbm/http/1.1/protocol/server.h>
#include <qbm/http/http.h>

namespace http1_parse_alloc_failure_test {

/// 0: every allocation succeeds. k > 0: the k-th allocation from now throws std::bad_alloc, and the next ones succeed.
std::size_t g_fail_in = 0;
/// The armed allocation was reached, and failed.
bool g_fired = false;

void
arm(std::size_t const nth) noexcept {
    g_fired   = false;
    g_fail_in = nth;
}

/// Disarms, and tells whether the armed allocation failed.
bool
disarm() noexcept {
    g_fail_in = 0;
    return g_fired;
}

/// Whether the allocation the program is about to make is made: false for the armed one.
bool
admits() noexcept {
    if (g_fail_in != 0 && --g_fail_in == 0) {
        g_fired = true;
        return false;
    }
    return true;
}

} // namespace http1_parse_alloc_failure_test

// Every allocation of the whole program, whichever of the twenty forms makes it -- the aligned ones included -- is shown
// to admits() first (qb_test_global_allocation.h, in qb's tests/shared).
bool
qb::test::global_allocation::admit(std::size_t) noexcept {
    return http1_parse_alloc_failure_test::admits();
}

namespace http1_parse_alloc_failure_test {

/// A piece of a message, its callbacks named, and what llhttp returns for it when nothing fails.
struct Piece {
    std::string_view bytes;
    bool             swept;  ///< every allocation it makes is made to fail in turn
    int              normal; ///< HPE_OK, HPE_PAUSED at the end of the header section, HPE_CB_MESSAGE_COMPLETE at the end
};

std::string const kChunk(5120, 'x'); // past the body pipe's first 4 KiB: on_body grows it

std::string const kChunkedBody = "1400\r\n" + kChunk + "\r\n";

// Names and values past the small-string buffer, and each trailer longer than every field before it: the parser's value
// buffer keeps its capacity from one field to the next, and only a longer value allocates; a name is given to the header map.
std::vector<Piece> const kRequest = {
    {"GET http://an-authority-longer-than-the-sso.example.test/a/path/longer/than/the/sso"
     "?a-query-key-longer-than-the-sso=a-query-value-longer-than-the-sso&k=v",
     true, HPE_OK},                  // on_url
    {" HTTP/1.1\r\n", true, HPE_OK}, // on_url_complete: the target read into the request's uri, its copy and query map
    {"Host: h\r\nTransfer-Encoding: chunked\r\nX-A-Field-Name-Longer-Than-The-Sso: a field value longer than the sso\r\n", true,
     HPE_OK},                     // on_header_field, which stores the field before it, and on_header_value
    {"\r\n", true, HPE_PAUSED},   // on_headers_complete: the last field stored, Transfer-Encoding read, Host rewritten
    {kChunkedBody, true, HPE_OK}, // on_body
    {"0\r\nX-A-Trailer-Field-Name-Longer-Than-Every-Field-Name-Before-It: a trailer value longer than every value before it\r\n\r\n", true,
     HPE_CB_MESSAGE_COMPLETE}, // a trailer field, on_value_end, on_message_complete
};

std::vector<Piece> const kResponse = {
    {"HTTP/1.1 200 OK\r\n", false, HPE_OK}, // on_status, which allocates nothing
    {"Transfer-Encoding: chunked\r\nX-A-Field-Name-Longer-Than-The-Sso: a field value longer than the sso\r\n", true, HPE_OK},
    {"\r\n", true, HPE_PAUSED},
    {kChunkedBody, true, HPE_OK},
    {"0\r\nX-A-Trailer-Field-Name-Longer-Than-Every-Field-Name-Before-It: a trailer value longer than every value before it\r\n\r\n", true,
     HPE_CB_MESSAGE_COMPLETE},
};

template <typename Message>
int
parse(qb::http::Parser<Message> &parser, std::string_view const bytes) {
    return parser.parse(bytes.data(), bytes.size());
}

/// Feeds the pieces before @p end as a connection does, resuming after the header section.
template <typename Message>
::testing::AssertionResult
feed_before(qb::http::Parser<Message> &parser, std::vector<Piece> const &pieces, std::size_t const end) {
    for (std::size_t i = 0; i < end; ++i) {
        if (int const result = parse(parser, pieces[i].bytes); result != pieces[i].normal)
            return ::testing::AssertionFailure() << "piece " << i << " parsed to " << result << ", not " << pieces[i].normal;
        if (pieces[i].normal == HPE_PAUSED)
            parser.resume();
    }
    return ::testing::AssertionSuccess();
}

/// For each swept piece of @p pieces, each of its allocations made to fail in turn: the parse ends with an error and
/// @p refusal, no exception leaves it. Returns the number of failures injected.
template <typename Message>
std::size_t
sweep(std::vector<Piece> const &pieces, int const refusal) {
    std::size_t injected = 0;
    for (std::size_t i = 0; i < pieces.size(); ++i) {
        if (!pieces[i].swept)
            continue;
        std::size_t failed_here = 0;
        for (std::size_t nth = 1;; ++nth) {
            qb::http::Parser<Message> parser;
            EXPECT_TRUE(feed_before(parser, pieces, i));
            int  result  = HPE_OK;
            bool escaped = false;
            arm(nth);
            try {
                result = parse(parser, pieces[i].bytes);
            } catch (...) {
                escaped = true;
            }
            if (!disarm()) { // the piece made fewer than nth allocations: its parse is the normal one
                EXPECT_FALSE(escaped) << "piece " << i;
                EXPECT_EQ(result, pieces[i].normal) << "piece " << i;
                break;
            }
            ++failed_here;
            EXPECT_FALSE(escaped) << "piece " << i << ", allocation " << nth << ": the exception unwound through llhttp";
            if (escaped)
                break;
            EXPECT_NE(result, HPE_OK) << "piece " << i << ", allocation " << nth;
            EXPECT_NE(result, pieces[i].normal) << "piece " << i << ", allocation " << nth;
            EXPECT_EQ(parser.refusal_status(), refusal) << "piece " << i << ", allocation " << nth;
        }
        EXPECT_GT(failed_here, 0u) << "piece " << i << " allocated nothing: the sweep proves nothing there";
        ::testing::Test::RecordProperty("piece_" + std::to_string(i) + "_allocations_failed", static_cast<int>(failed_here));
        injected += failed_here;
    }
    return injected;
}

/// MSVC's debug STL (`_ITERATOR_DEBUG_LEVEL` above 0) gives every container a `_Container_proxy` it allocates in
/// operations the standard makes noexcept -- a std::string's move among them --, so a failure injected into that
/// allocation terminates inside the library: the header map's insertion moves its key, and the Windows gate's debug,
/// dev-cxx23 and feature-gates builds aborted there, before any callback could refuse the message. What this binary
/// sweeps holds for a release STL only; MSVC's release and relwithdebinfo builds and every g++ and clang build run it.
constexpr bool kStlAllocatesInNoexcept =
#if defined(_ITERATOR_DEBUG_LEVEL) && _ITERATOR_DEBUG_LEVEL > 0
    true;
#else
    false;
#endif
constexpr char const *kStlAllocatesInNoexceptReason =
    "MSVC's debug STL allocates a container proxy in noexcept moves: an injected failure there terminates in the library";

TEST(Http1ParseAllocFailure, EveryAllocationOfARequestThatFailsRefusesItWith503) {
    if (kStlAllocatesInNoexcept)
        GTEST_SKIP() << kStlAllocatesInNoexceptReason;
    EXPECT_GE(sweep<qb::http::Request>(kRequest, HTTP_STATUS_SERVICE_UNAVAILABLE), 5u);
}

TEST(Http1ParseAllocFailure, EveryAllocationOfAResponseThatFailsFailsItsParse) {
    if (kStlAllocatesInNoexcept)
        GTEST_SKIP() << kStlAllocatesInNoexceptReason;
    EXPECT_GE(sweep<qb::http::Response>(kResponse, HTTP_STATUS_SERVICE_UNAVAILABLE), 4u);
}

// The parser keeps the Host it accepted, so that the next request of its connection is not read again (Huly QB-1284). That is
// an economy, and the copy is the one allocation of a request whose failure costs it nothing: it is served, no value is kept,
// and the requests after it are read as if it had been the connection's first. Every other failure is the 503 above.
TEST(Http1ParseAllocFailure, AHostThatCannotBeKeptIsServed) {
    if (kStlAllocatesInNoexcept)
        GTEST_SKIP() << kStlAllocatesInNoexceptReason;
    std::string const host(68, 'h'), get = "GET / HTTP/1.1\r\nHost: ", wire = get + host + "\r\nX-A: 1\r\n\r\n";
    std::size_t       served = 0, refused = 0;
    for (std::size_t nth = 1;; ++nth) {
        qb::http::Parser<qb::http::Request> parser;
        ASSERT_EQ(parse(parser, get + "h\r\nX-A: " + std::string(200, 'v') + "\r\n\r\n"), HPE_PAUSED); // the value buffer grown
        parser.reset();
        arm(nth);
        int const result = parse(parser, wire);
        if (!disarm()) {
            EXPECT_EQ(result, HPE_PAUSED);
            break;
        }
        (result == HPE_PAUSED ? served : refused) += 1;
        EXPECT_EQ(parser.refusal_status(), result == HPE_PAUSED ? 0 : HTTP_STATUS_SERVICE_UNAVAILABLE) << "allocation " << nth;
        if (result == HPE_PAUSED) {
            EXPECT_EQ(parser.get_parsed_message().header("Host"), host) << "allocation " << nth;
            EXPECT_EQ(parser.get_parsed_message().header("X-A"), "1") << "allocation " << nth;
        }
        for (auto const &[next, answer] : {std::pair{host + "/", 400}, std::pair{host, 0}, std::pair{std::string(), 0}, std::pair{host, 0}}) {
            parser.reset();
            EXPECT_EQ(parse(parser, get + next + "\r\n\r\n") == HPE_PAUSED, answer == 0) << "allocation " << nth << ", then " << next;
            EXPECT_EQ(parser.refusal_status(), answer) << "allocation " << nth << ", then " << next;
        }
    }
    EXPECT_EQ(served, 1u) << "the copy the parser keeps, and no other allocation";
    EXPECT_GT(refused, 0u);
}

/// The server session's refusal hook, observable (http1-protocol-framing.cpp's).
struct RefusingServerFakeIO {
    using base_io_t = RefusingServerFakeIO;

    qb::allocator::pipe<char> input;
    int                       request_count = 0;
    std::vector<int>          refusals;

    qb::allocator::pipe<char> &
    in() noexcept {
        return input;
    }

    void
    http1_refuse_request(qb::http::Status status) noexcept {
        refusals.push_back(status.code());
    }

    void
    on(qb::http::Request &&) {
        ++request_count;
    }
};

// The server's side: a request whose header section cannot be stored is handed to the session for its 503, and the
// protocol stays valid for that answer. On the base the exception reached getMessageSize(), noexcept: terminate.
TEST(Http1ParseAllocFailure, TheServerAnswersARequestItCannotStore503) {
    if (kStlAllocatesInNoexcept)
        GTEST_SKIP() << kStlAllocatesInNoexceptReason;
    RefusingServerFakeIO                             io;
    qb::protocol::http::server<RefusingServerFakeIO> proto(io);
    for (std::size_t i = 0; i < 3; ++i) {
        std::memcpy(io.input.allocate_back(kRequest[i].bytes.size()), kRequest[i].bytes.data(), kRequest[i].bytes.size());
        EXPECT_EQ(proto.getMessageSize(), 0u) << "piece " << i;
    }
    std::memcpy(io.input.allocate_back(kRequest[3].bytes.size()), kRequest[3].bytes.data(), kRequest[3].bytes.size());
    arm(1); // the last field line of the header section, stored when the section ends
    EXPECT_EQ(proto.getMessageSize(), 0u);
    EXPECT_TRUE(disarm());
    EXPECT_EQ(io.request_count, 0);
    EXPECT_EQ(io.refusals, std::vector<int>{HTTP_STATUS_SERVICE_UNAVAILABLE});
    EXPECT_TRUE(proto.ok()) << "the io answers before the connection ends";
}

/// Puts @p bytes in the input buffer of @p io, as a read does.
template <typename Io>
void
read(Io &io, std::string_view const bytes) {
    std::memcpy(io.input.allocate_back(bytes.size()), bytes.data(), bytes.size());
}

// A body its request declares is copied out of the input buffer once it is there: what that copy asks for, refused.
TEST(Http1ParseAllocFailure, TheServerAnswersADeclaredBodyItCannotKeep503) {
    if (kStlAllocatesInNoexcept)
        GTEST_SKIP() << kStlAllocatesInNoexceptReason;
    for (std::size_t nth = 1;; ++nth) {
        ASSERT_LT(nth, 20u);
        RefusingServerFakeIO                             io;
        qb::protocol::http::server<RefusingServerFakeIO> proto(io);
        read(io, "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 5120\r\n\r\n");
        ASSERT_EQ(proto.getMessageSize(), 0u);
        read(io, kChunk);
        arm(nth);
        const auto size = proto.getMessageSize();
        if (!disarm()) {
            EXPECT_GT(size, kChunk.size());
            EXPECT_GT(nth, 1u) << "the body asked for no memory: the case proves nothing";
            proto.onMessage(size);
            EXPECT_EQ(io.request_count, 1);
            break;
        }
        EXPECT_EQ(size, 0u) << "allocation " << nth;
        EXPECT_EQ(io.request_count, 0) << "allocation " << nth;
        EXPECT_EQ(io.refusals, std::vector<int>{HTTP_STATUS_SERVICE_UNAVAILABLE}) << "allocation " << nth;
        EXPECT_TRUE(proto.ok()) << "the io answers before the connection ends";
    }
}

/// A client's io: what it is handed.
struct ClientFakeIO {
    using base_io_t = ClientFakeIO;

    qb::allocator::pipe<char> input;
    int                       delivered = 0;
    qb::http::Response        last;

    qb::allocator::pipe<char> &
    in() noexcept {
        return input;
    }

    void
    on(qb::http::Response &&response) {
        ++delivered;
        last = std::move(response); // asks for no memory: what is refused here is the protocol's
    }
};

// The client's side, a body declared and one the connection's close ends: not delivered, whole or in part, and the response
// fails for memory -- not for the body limit, which a close-delimited one failed for alone.
TEST(Http1ParseAllocFailure, TheClientFailsAResponseItCannotKeep) {
    if (kStlAllocatesInNoexcept)
        GTEST_SKIP() << kStlAllocatesInNoexceptReason;
    for (bool const declared : {true, false}) {
        for (std::size_t nth = 1;; ++nth) {
            ASSERT_LT(nth, 20u);
            SCOPED_TRACE(std::string(declared ? "declared" : "close-delimited") + ", allocation " + std::to_string(nth));
            ClientFakeIO                             io;
            qb::protocol::http::client<ClientFakeIO> proto(io);
            read(io, declared ? "HTTP/1.1 200 OK\r\nContent-Length: 5120\r\n\r\n" : "HTTP/1.1 200 OK\r\n\r\n");
            ASSERT_EQ(proto.getMessageSize(), 0u);
            read(io, kChunk);
            std::size_t size = 0;
            if (declared) {
                arm(nth);
                size = proto.getMessageSize();
            } else {
                ASSERT_EQ(proto.getMessageSize(), 0u);
                arm(nth);
                proto.flush_eof();
            }
            if (!disarm()) {
                if (declared)
                    proto.onMessage(size);
                EXPECT_EQ(io.delivered, 1);
                EXPECT_EQ(io.last.body().as<std::string>(), kChunk);
                EXPECT_GT(nth, 1u) << "the body asked for no memory: the case proves nothing";
                break;
            }
            EXPECT_EQ(size, 0u);
            EXPECT_FALSE(proto.ok());
            proto.flush_eof(); // the connection's end that follows delivers nothing
            EXPECT_EQ(io.delivered, 0);
            const auto failed = proto.failed_response({});
            EXPECT_EQ(failed.status(), qb::http::status::BAD_GATEWAY);
            EXPECT_EQ(failed.failure, std::make_error_code(std::errc::not_enough_memory)) << failed.failure.message();
            EXPECT_EQ(failed.body().as<std::string>(), "HTTP/1.1 response refused: there is no memory to keep it");
        }
    }
}

} // namespace http1_parse_alloc_failure_test
