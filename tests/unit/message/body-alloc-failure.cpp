/**
 * @file qbm/http/tests/unit/message/body-alloc-failure.cpp
 * @brief An assignment to a body, or a header set, that is refused its memory throws, and leaves the message as it was.
 *
 * What is assigned to a `Body` is copied, or serialized, into the pipe the body owns, which asks for memory when it has no
 * room. Seven of those assignments were `noexcept`: refused, they ended the program (Huly QB-1284). Each one is made here on
 * a body with no pipe, on one whose pipe has room and on one whose pipe has none, and each allocation it makes is refused in
 * turn: `std::bad_alloc` comes out, the body reads what it read before, what was given away is still whole, and the same
 * assignment, made again, succeeds. A pipe given away is adopted: that one, and a body moved, ask for nothing.
 *
 * A header set, added or written from a cookie goes the same way: refused, no name is left without a value -- it would read
 * as a header that is there, and the serializer would leave its own out -- and no value that was there is lost.
 *
 * And what answers in the place of another -- the client for a server, the module for a handler that failed -- keeps its
 * status, and the charset of a type there is no memory for is not read as the default.
 *
 * The binary replaces the global allocation functions (qb's qb_test_global_allocation.h), so it shares itself with no other
 * test.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <cstddef>
#include <functional>
#include <gtest/gtest.h>
#include <map>
#include <new>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

#include <qb/json.h>
#include <qb/system/allocator/pipe.h>

#include "qb_test_global_allocation.h" // qb's tests/shared: the twenty global allocation forms, replaced
#include <qbm/http/http.h>

namespace body_alloc_failure_test {

/// 0: every allocation succeeds. k > 0: the k-th allocation from now is refused, and the next ones succeed.
std::size_t g_fail_in = 0;
bool        g_fired   = false; ///< the armed allocation was reached, and refused
std::size_t g_made    = 0;     ///< the allocations asked for since arm()

void
arm(std::size_t const nth) noexcept {
    g_fired   = false;
    g_made    = 0;
    g_fail_in = nth;
}

bool
disarm() noexcept {
    g_fail_in = 0;
    return g_fired;
}

} // namespace body_alloc_failure_test

bool
qb::test::global_allocation::admit([[maybe_unused]] std::size_t const bytes) noexcept {
    using namespace body_alloc_failure_test;
#if defined(_ITERATOR_DEBUG_LEVEL) && _ITERATOR_DEBUG_LEVEL > 0
    if (bytes <= sizeof(std::_Container_proxy)) // Microsoft's checked containers ask for one in moves that cannot throw
        return true;
#endif
    ++g_made;
    if (g_fail_in != 0 && --g_fail_in == 0) {
        g_fired = true;
        return false;
    }
    return true;
}

namespace body_alloc_failure_test {

using qb::http::Body;
using qb::http::Form;
using qb::http::Multipart;
using Pipe = qb::allocator::pipe<char>;

// What is copied may be refused; what is adopted cannot.
static_assert(!std::is_nothrow_assignable_v<Body &, std::string &&>);
static_assert(!std::is_nothrow_assignable_v<Body &, std::string const &>);
static_assert(!std::is_nothrow_assignable_v<Body &, std::string_view &&>);
static_assert(!std::is_nothrow_assignable_v<Body &, std::string_view const &>);
static_assert(!std::is_nothrow_assignable_v<Body &, std::vector<char> &&>);
static_assert(!std::is_nothrow_assignable_v<Body &, std::vector<char> const &>);
static_assert(!std::is_nothrow_assignable_v<Body &, char const (&)[6]>);
static_assert(!std::is_nothrow_assignable_v<Body &, char const *const &>);
static_assert(!std::is_nothrow_assignable_v<Body &, Form &&>);
static_assert(!std::is_nothrow_assignable_v<Body &, Form const &>);
static_assert(!std::is_nothrow_assignable_v<Body &, Multipart const &>);
static_assert(!std::is_nothrow_assignable_v<Body &, qb::json &&>);
static_assert(!std::is_nothrow_assignable_v<Body &, Body const &>);
static_assert(std::is_nothrow_assignable_v<Body &, Pipe &&>);
static_assert(std::is_nothrow_assignable_v<Body &, Body &&>);
static_assert(std::is_nothrow_move_constructible_v<Body>);

std::string
text(Body const &body) {
    return std::string(body.raw().view());
}

std::string const kSmall = "0123456789";
std::string const kLarge = [] {
    std::string large;
    for (int i = 0; large.size() < 9000; ++i)
        large += std::to_string(i) + ',';
    return large;
}();
char const kLiteral[5001] = {'l', 'i', 't'}; // past a pipe's first 4 KiB

/// The body before the assignment.
struct Before {
    char const                 *name;
    std::function<void(Body &)> make;
};

std::vector<Before> const kBefore = {
    {"no pipe", [](Body &) {}},
    {"a pipe with room", [](Body &body) { body = std::string_view("what it held"); }},
    {"a full pipe", [](Body &body) { body = std::string(4096, 'f'); }},
    {"a pipe read in part",
     [](Body &body) {
         body = std::string(4000, 'p') + "the end";
         body.raw().free_front(4000);
     }},
    {"an empty pipe", [](Body &body) { (void) body.raw(); }},
};

/// One way to assign, made anew for each allocation refused: `assign` does it, `whole` tells whether what it was given is
/// what it was, and `expected` what the body reads after it.
struct Assignment {
    std::function<void(Body &)> assign;
    std::function<bool()>       whole;
    std::string                 expected;
};

struct Way {
    char const                 *name;
    bool                        allocates_with_room; ///< it asks for memory of its own, whatever room the pipe has
    bool                        keeps;               ///< refused, the body stays as it was; empty otherwise
    std::function<Assignment()> make;
};

template <typename T>
Assignment
given(T value, std::string expected) {
    auto const held = std::make_shared<T>(std::move(value));
    auto const same = std::make_shared<T>(*held);
    return {[held](Body &body) { body = std::move(*held); }, [held, same] { return *held == *same; }, std::move(expected)};
}

template <typename T>
Assignment
named(T value, std::string expected) {
    auto const held = std::make_shared<T const>(std::move(value));
    return {[held](Body &body) { body = *held; }, [] { return true; }, std::move(expected)};
}

Form
form() {
    Form form;
    form.add("a", kLarge);
    form.add("a", "b&c");
    return form;
}

std::string const kForm = "a=" + qb::io::uri::encode(kLarge) + "&a=" + qb::io::uri::encode("b&c");

Multipart
multipart() {
    Multipart mp("a-boundary");
    auto     &part = mp.create_part();
    part.set_header("Content-Disposition", "form-data; name=\"field\"");
    part.body = kLarge;
    return mp;
}

std::string const kMultipart = [] {
    Pipe out;
    out << multipart();
    return out.str();
}();

std::vector<Way> const kWays = {
    {"a string given away", false, true, [] { return given(kLarge, kLarge); }},
    {"a string by name", false, true, [] { return named(kLarge, kLarge); }},
    {"a short string given away", false, true, [] { return given(kSmall, kSmall); }},
    {"a view given away", false, true, [] { return given(std::string_view(kLarge), kLarge); }},
    {"a view by name", false, true, [] { return named(std::string_view(kLarge), kLarge); }},
    {"a vector given away", false, true, [] { return given(std::vector<char>(kLarge.begin(), kLarge.end()), kLarge); }},
    {"a vector by name", false, true, [] { return named(std::vector<char>(kLarge.begin(), kLarge.end()), kLarge); }},
    {"a C string", false, true, [] { return named<char const *>(kLarge.c_str(), kLarge); }},
    {"a literal", false, true,
     [] { return Assignment{[](Body &body) { body = kLiteral; }, [] { return true; }, std::string(kLiteral, 5000)}; }},
    {"another body", false, true,
     [] {
         Body body;
         body = kLarge;
         return named(std::move(body), kLarge);
     }},
    {"a form given away", true, true,
     [] {
         auto const held = std::make_shared<Form>(form());
         return Assignment{[held](Body &body) { body = std::move(*held); }, [held] { return held->fields().size() == 1; }, kForm};
     }},
    {"a form by name", true, true, [] { return named(form(), kForm); }},
    {"a multipart", true, true, [] { return named(multipart(), kMultipart); }},
    {"a json", true, false, [] { return named(qb::json(kLarge), qb::json(kLarge).dump()); }},
    {"a json given away", true, false, [] {
         auto const held = std::make_shared<qb::json>(kLarge);
         return Assignment{[held](Body &body) { body = std::move(*held); }, [] { return true; }, held->dump()};
     }},
};

TEST(BodyAllocFailure, AnAssignmentRefusedItsMemoryLeavesTheBodyAsItWas) {
    if (!qb::test::global_allocation::replaced)
        GTEST_SKIP() << "the sanitizer's runtime defines every allocation function";
    for (auto const &way : kWays) {
        std::size_t refused = 0;
        for (auto const &before : kBefore) {
            SCOPED_TRACE(std::string(way.name) + ", on " + before.name);
            for (std::size_t nth = 1;; ++nth) {
                ASSERT_LT(nth, 200u);
                auto const assignment = way.make();
                Body       body;
                before.make(body);
                auto const held  = text(body);
                bool       threw = false;
                arm(nth);
                try {
                    assignment.assign(body);
                } catch (std::bad_alloc const &) {
                    threw = true;
                }
                if (!disarm()) { // fewer than nth allocations: the assignment is whole
                    EXPECT_FALSE(threw);
                    EXPECT_EQ(text(body), assignment.expected);
                    break;
                }
                ++refused;
                EXPECT_TRUE(threw) << "allocation " << nth;
                EXPECT_EQ(text(body), way.keeps ? held : std::string()) << "allocation " << nth;
                EXPECT_TRUE(assignment.whole()) << "allocation " << nth;
                assignment.assign(body);
                EXPECT_EQ(text(body), assignment.expected) << "allocation " << nth << ", then made again";
            }
        }
        EXPECT_GT(refused, 0u) << way.name << " asked for no memory: the sweep proves nothing there";
    }
}

// What fits the pipe a body has is written in place, and asks for nothing; an empty value gives an empty body, with or
// without a pipe.
TEST(BodyAllocFailure, WhatThePipeHasRoomForAsksForNothing) {
    if (!qb::test::global_allocation::replaced)
        GTEST_SKIP() << "the sanitizer's runtime defines every allocation function";
    for (auto const &way : kWays) {
        if (way.allocates_with_room)
            continue;
        SCOPED_TRACE(way.name);
        auto const assignment = way.make();
        Body       body;
        body = std::string(16384, 'r');
        arm(1);
        EXPECT_NO_THROW(assignment.assign(body));
        disarm();
        EXPECT_EQ(g_made, 0u);
        EXPECT_EQ(text(body), assignment.expected);
    }
    char const *const none = nullptr;
    for (bool const with_a_pipe : {false, true}) {
        Body body;
        if (with_a_pipe)
            body = kSmall;
        arm(1);
        body = std::string_view();
        EXPECT_TRUE(body.empty());
        body = "";
        body = std::string();
        body = std::vector<char>();
        body = none;
        body = Body();
        EXPECT_EQ(std::as_const(body).raw().size(), 0u); // what a body without a pipe reads is there since the program's load
        disarm();
        EXPECT_EQ(g_made, 0u);
        EXPECT_TRUE(body.empty());
    }
}

// The octets assigned may be the body's own: a view of a part of it, wherever that part lies in the pipe.
TEST(BodyAllocFailure, APartOfTheBodyBecomesTheBody) {
    for (std::size_t const gone : {std::size_t{0}, std::size_t{100}}) {
        for (std::size_t const from : {std::size_t{0}, std::size_t{1}, std::size_t{4000}}) {
            Body body;
            body = kLarge;
            body.raw().free_front(gone);
            auto const part = std::as_const(body).raw().view().substr(from, 4500);
            auto const want = std::string(part);
            body            = part;
            EXPECT_EQ(text(body), want) << gone << " octets gone, from " << from;
        }
    }
    Body body;
    body             = kLarge;
    Body const &self = body;
    body             = self;
    EXPECT_EQ(text(body), kLarge);
}

// A pipe given away is the body's from then on, and a body moved gives its own: neither asks for memory.
TEST(BodyAllocFailure, WhatIsAdoptedAsksForNothing) {
    Pipe pipe;
    pipe << kLarge;
    auto const *const octets = pipe.begin();
    Body              body, other;
    arm(1);
    body                      = std::move(pipe);
    bool const its_own_octets = std::as_const(body).raw().begin() == octets;
    other                     = std::move(body);
    Body const last(std::move(other));
    disarm();
    EXPECT_TRUE(its_own_octets);
    EXPECT_EQ(g_made, 0u);
    EXPECT_EQ(text(last), kLarge);
}

using Headers = std::map<std::string, std::vector<std::string>>;

Headers
headers_of(qb::http::Response const &response) {
    Headers all;
    for (auto const &[name, values] : response.headers())
        all[name] = values;
    return all;
}

TEST(BodyAllocFailure, AHeaderRefusedItsMemoryLeavesTheHeadersAsTheyWere) {
    using qb::http::Response;
    std::string const long_name  = "x-a-name-longer-than-a-short-string-holds";
    std::string const long_value = "a value that is longer than a short string holds, twice over";
    auto const        none       = [](Response &) {
    };
    auto const one = [&](Response &response) {
        response.set_header(long_name, "the first");
    };
    struct {
        char const                     *name;
        std::function<void(Response &)> before, change;
        Headers                         after;
    } const ways[] = {
        {"set, a new name", none, [&](Response &response) { response.set_header(long_name, long_value); }, {{long_name, {long_value}}}},
        {"add, a new name", none, [&](Response &response) { response.add_header(long_name, long_value); }, {{long_name, {long_value}}}},
        {"set, short", none, [&](Response &response) { response.set_header("ETag", "x"); }, {{"etag", {"x"}}}},
        {"add, short", none, [&](Response &response) { response.add_header("ETag", "x"); }, {{"etag", {"x"}}}},
        {"set, in the place of a value",
         one,
         [&](Response &response) { response.set_header(long_name, long_value); },
         {{long_name, {long_value}}}},
        {"add, beside a value",
         one,
         [&](Response &response) { response.add_header(long_name, long_value); },
         {{long_name, {"the first", long_value}}}},
        {"a cookie, in the place of its line",
         [](Response &response) {
             response.add_header("Set-Cookie", "theme=dark");
             response.cookies().add("session", "an identity of more octets than a short string");
             response.add_header("Set-Cookie", "session=before");
         },
         [](Response &response) { response.update_cookie_header("session"); },
         {{"set-cookie", {"theme=dark", "session=an identity of more octets than a short string; Path=/"}}}},
        {"every cookie, in the place of the lines there were",
         [](Response &response) {
             response.add_header("Set-Cookie", "theme=dark");
             response.cookies().add("session", "an identity of more octets than a short string");
         },
         [](Response &response) { response.update_cookie_headers(); },
         {{"set-cookie", {"session=an identity of more octets than a short string; Path=/"}}}},
    };
    for (auto const &way : ways) {
        SCOPED_TRACE(way.name);
        std::size_t refused = 0;
        for (std::size_t nth = 1;; ++nth) {
            Response response;
            way.before(response);
            auto const was    = headers_of(response);
            bool       thrown = false;
            arm(nth);
            try {
                way.change(response);
            } catch (std::bad_alloc const &) {
                thrown = true;
            }
            if (!disarm()) {
                EXPECT_EQ(headers_of(response), way.after);
                break;
            }
            ++refused;
            EXPECT_TRUE(thrown) << "allocation " << nth;
            ASSERT_EQ(headers_of(response), was) << "allocation " << nth;
            way.change(response);
            EXPECT_EQ(headers_of(response), way.after) << "made again after allocation " << nth;
        }
        EXPECT_GE(refused, 1u);
    }
}

// What answers in the place of a server, or of a handler that failed, keeps its status and its failure whatever is refused:
// they are what the program decides on. The text is for people, and is there whole or not at all.
TEST(BodyAllocFailure, AnAnswerMadeInAnothersPlaceKeepsWhatIsDecidedOn) {
    if (!qb::test::global_allocation::replaced)
        GTEST_SKIP() << "the sanitizer's runtime defines every allocation function";
    auto const timeout = make_error_code(qb::http::client_errc::timeout);
    for (std::size_t nth = 1;; ++nth) {
        ASSERT_LT(nth, 100u);
        qb::http::Response begun;
        begun.set_header("Content-Length", "9000");
        begun.set_header("Content-Encoding", "gzip");
        begun.body() = kLarge;
        arm(nth);
        auto const made         = qb::http::detail::made_by_the_client(qb::http::status::GATEWAY_TIMEOUT, "Request timeout", timeout);
        bool const refused_made = disarm();
        arm(nth);
        qb::http::detail::answer_afresh(begun, qb::http::status::INTERNAL_SERVER_ERROR, "Internal server error in this handler.");
        bool const refused_begun = disarm();
        EXPECT_EQ(made.status(), qb::http::status::GATEWAY_TIMEOUT) << "allocation " << nth;
        EXPECT_EQ(made.failure, timeout) << "allocation " << nth;
        EXPECT_TRUE(text(made.body()).empty() || text(made.body()) == "Request timeout") << "allocation " << nth;
        EXPECT_EQ(begun.status(), qb::http::status::INTERNAL_SERVER_ERROR) << "allocation " << nth;
        EXPECT_EQ(begun.header("Content-Length") + begun.header("Content-Encoding"), "") << "allocation " << nth;
        EXPECT_TRUE(text(begun.body()).empty() || text(begun.body()) == "Internal server error in this handler.") << "allocation " << nth;
        if (!refused_made && !refused_begun) {
            EXPECT_EQ(text(made.body()), "Request timeout");
            EXPECT_EQ(text(begun.body()), "Internal server error in this handler.");
            EXPECT_GT(nth, 2u);
            break;
        }
    }
    std::string const part(40, 'p');
    arm(1);
    auto const none = qb::http::detail::reason_text(part, " and more");
    EXPECT_TRUE(disarm());
    arm(2);
    auto const some = qb::http::detail::reason_text(part, part);
    EXPECT_TRUE(disarm());
    EXPECT_EQ(none, "");
    EXPECT_EQ(some, part);
}

// No memory for a charset is no malformed parameter list: the type is not read with the default in its place.
TEST(BodyAllocFailure, ACharsetThereIsNoMemoryForIsNotTheDefault) {
    if (!qb::test::global_allocation::replaced)
        GTEST_SKIP() << "the sanitizer's runtime defines every allocation function";
    std::string const charset(60, 'c');
    std::size_t       refused = 0;
    for (auto const &field : {"text/plain; charset=" + charset, "text/plain; a=\"b\"; charset=\"" + charset + '"'}) {
        for (std::size_t nth = 1;; ++nth) {
            ASSERT_LT(nth, 100u);
            bool        threw = false;
            std::string read;
            arm(nth);
            try {
                qb::http::Headers::ContentType const type(field);
                disarm();
                read = type.charset();
            } catch (std::bad_alloc const &) {
                threw = true;
            }
            disarm();
            EXPECT_EQ(threw, g_fired) << field << ", allocation " << nth;
            if (!threw) {
                EXPECT_EQ(read, charset) << field;
                break;
            }
            ++refused;
        }
    }
    EXPECT_GT(refused, 2u);
}

} // namespace body_alloc_failure_test
