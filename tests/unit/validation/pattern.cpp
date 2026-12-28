/**
 * @file qbm/http/tests/unit/validation/pattern.cpp
 * @brief The patterns a program gives the module, asked about text a peer sent: one answer on every standard library, on a
 *        stack and in a time the text does not set (Huly QB-1284).
 *
 * The validator's `pattern` and `CorsOptions::origin_patterns()` matched through `std::regex`: libstdc++ took 645 KiB of
 * stack for a value of 2048 octets, a plain pattern included, Microsoft's library gave up on a repeated group past some
 * hundreds of turns, libc++ on a pattern that goes back too often, and the three answered differently. The expected
 * answers are the ECMAScript standard's; where a library's `std::regex` gives another one, the line says so.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <gtest/gtest.h>
#include <memory>
#include <new>
#include <optional>
#include <regex>
#include <string>
#include <string_view>
#include <vector>
#if !defined(_WIN32)
#include <pthread.h>
#endif

#include <qb/json.h>

#include "qb_test_global_allocation.h" // qb's tests/shared: the twenty global allocation forms, replaced
#include <qbm/http/detail/pattern.h>
#include <qbm/http/middleware/cors.h>
#include <qbm/http/validation.h>

namespace pattern_test {
thread_local std::size_t t_made    = 0; ///< allocations asked for
thread_local std::size_t t_fail_in = 0; ///< k > 0: the k-th from now fails, once
} // namespace pattern_test

bool
qb::test::global_allocation::admit([[maybe_unused]] std::size_t size) noexcept {
#if defined(_ITERATOR_DEBUG_LEVEL) && _ITERATOR_DEBUG_LEVEL != 0
    if (size == sizeof(std::_Container_proxy)) // MSVC's debug library: one for each container it makes, the empty ones too
        return true;
#endif
    ++pattern_test::t_made;
    return pattern_test::t_fail_in == 0 || --pattern_test::t_fail_in != 0;
}

namespace pattern_test {

using qb::http::CorsOptions;
using qb::http::detail::pattern;
using qb::http::detail::pattern_answer;
using qb::http::validation::PatternRule;
using qb::http::validation::Result;
using qb::http::validation::SchemaValidator;

/// The longest value the validator and the CORS options ask a pattern about.
constexpr std::size_t longest = 2048;

constexpr auto no       = pattern_answer::no;
constexpr auto yes      = pattern_answer::yes;
constexpr auto given_up = pattern_answer::given_up;

struct asked {
    const char    *source;
    std::string    text;
    pattern_answer whole; ///< matches()
    pattern_answer part;  ///< found_in()
};

void
expect(std::vector<asked> const &table) {
    for (auto const &[source, text, whole, part] : table) {
        SCOPED_TRACE(std::string(source) + "  on  " + text);
        pattern const p{std::string(source)};
        EXPECT_EQ(p.matches(text), whole);
        EXPECT_EQ(p.found_in(text), part);
    }
}

std::string
reason_of(qb::http::validation::IRule const &rule, std::string const &value) {
    Result told;
    if (rule.validate(qb::json(value), "field", told))
        return "valid";
    return told.errors().size() == 1 ? told.errors().front().message : "not one error";
}

TEST(Pattern, LiteralsClassesAndRepeats) {
    expect({
        {"", "", yes, yes},
        {"", "a", no, yes},
        {"abc", "abc", yes, yes},
        {"abc", "xabcx", no, yes},
        {"abc", "ab", no, no},
        {"a|bc|", "bc", yes, yes},
        {"a|bc|", "b", no, yes},
        {"(a|ab)(c|bcd)(d*)", "abcd", yes, yes},
        {"(?:a|b)+c", "ababc", yes, yes},
        {"a*b?c+", "aaac", yes, yes},
        {"a*b?c+", "aabb", no, no},
        {"a{2,3}", "a", no, no},
        {"a{2,3}", "aaa", yes, yes},
        {"a{2,3}", "aaaa", no, yes},
        {"a{2}", "aa", yes, yes},
        {"a{2,}", "aaaaaa", yes, yes},
        {"a{0}", "", yes, yes},
        {"a{0}", "a", no, yes},
        {"a+?b*?c??", "aabbc", yes, yes}, // which way first changes nothing to whether there is one
        {"(?:(?:)*)*", "", yes, yes},
        {"(a*)+", "b", no, yes},
        {"(a|b*)*c", "abbc", yes, yes},
        {".", "\n", no, no},
        {".", "\r", no, no},
        {".", "\xE9", yes, yes},
        {"\\d\\D\\w\\W\\s\\S", "1a_- z", yes, yes},
        {"\\w", "\xE9", no, no}, // ASCII alone, whatever the locale
        {"[^\\w]", "\xE9", yes, yes},
        {"[a-c]+", "abcabc", yes, yes},
        {"[^a-c]", "b", no, no},
        {"[\\w.-]+@[\\w-]+\\.[a-z]{2,}", "a.b-c@example-1.org", yes, yes},
        {"[]", "a", no, no},
        {"[^]", "\n", yes, yes},
        {"[-a]", "-", yes, yes},
        {"[a-]", "-", yes, yes},
        {"[\\x80-\\xFF]", "\xE9", yes, yes},
        {"[[:alpha:][:digit:]]+", "aZ9", yes, yes},
        {"[^[:space:]]+", "a b", no, yes},
        {"[[.z.][=a=]]+", "zaz", yes, yes}, // a letter is named by itself in every library
        {"\\x41\\u0042\\t\\0", std::string("AB\t\0", 4), yes, yes},
        {"\\.\\/\\-\\\\\\[\\]\\(\\)\\{\\}", "./-\\[](){}", yes, yes},
        {"\\cJ", "\n", yes, yes}, // libstdc++ took it for the letter J
        {"\\cJ", "J", no, no},
    });
    // The names of collating elements are the standard library's: Microsoft's knows none, and refuses one, as in 3.3.0.
    if (std::string const hyphen = "hyphen"; std::regex_traits<char>().lookup_collatename(hyphen.begin(), hyphen.end()).size() == 1)
        expect({{"[[.hyphen.][=a=]]+", "-a-", yes, yes}});
    else
        EXPECT_THROW(static_cast<void>(pattern("[[.hyphen.]]")), std::regex_error);
}

TEST(Pattern, PlacesAndLookAheads) {
    expect({
        {"^a$", "a", yes, yes},
        {"^a", "\na", no, no}, // one line, whatever is in it
        {"a$", "a\n", no, no},
        {"^a|b", "xb", no, yes},
        {"^a|b", "xa", no, no},
        {"(^a)?b", "xb", no, yes},
        {"\\bfoo\\b", "foo", yes, yes},
        {"\\bfoo\\b", "a foo.", no, yes},
        {"\\bfoo\\b", "food", no, no},
        {"\\b", "", no, no},
        {"\\B", "", yes, yes},
        {"\\B", "a", no, no}, // libc++ found one at the end of the text
        {"a\\b", "a", yes, yes},
        {"(?=.*[0-9])(?=.*[a-z])[a-z0-9]{4,}", "ab12", yes, yes},
        {"(?=.*[0-9])(?=.*[a-z])[a-z0-9]{4,}", "abcd", no, no},
        {"(?!admin)[a-z]+", "adman", yes, yes},
        {"(?!admin)[a-z]+", "admin1", no, yes},
        {"(?:(?!aa)[ab])+", "abab", yes, yes},
        {"(?:(?!aa)[ab])+", "abaab", no, yes},
        {"a(?=b(?!c))b.", "abd", yes, yes},
        {"a(?=b(?!c))b.", "abc", no, no},
        {"a(?=^)", "a", no, no},             // libstdc++: yes, a look-ahead takes its own place for the text's start, as in the next lines
        {"foo(?=\\b)", "foo", yes, yes},     // both libraries: no
        {"foo(?=\\b)bar", "foobar", no, no}, // both libraries: yes
        {"foo(?=\\B)bar", "foobar", yes, yes},
        {"(?:(?=[ab])\\w){3}", "aba", yes, yes},
        {"(?=a{2}$)a+", "aa", yes, yes},
        {"x(?=a*b)[ab]+", "xaab", yes, yes},
    });
}

// A set that an unbounded repeat holds alone waits where it is for the next octet; what follows the repeat is entered at
// each place all the same, and may take the octets the set takes.
TEST(Pattern, ASetRepeatedAloneAndWhatFollowsIt) {
    expect({
        {"a*a", "aaa", yes, yes},
        {"a*a", "", no, no},
        {"a*ab", "aab", yes, yes},
        {"a*ab", "aaba", no, yes},
        {"a+?a", "a", no, no},
        {"a+?a", "aa", yes, yes},
        {"[ab]*b[ab]*", "aaba", yes, yes},
        {"[ab]*b[ab]*", "aaaa", no, no},
        {"[a-z]{2,}", "a", no, no},
        {"[a-z]{2,}", "ab", yes, yes},
        {".*\\.example\\.com", "a.b.example.com", yes, yes},
        {".*\\.example\\.com", "a.example.org", no, no},
        {"x[a-z]*y", "xax xbby", no, yes}, // a way starts at each place
        {"x[a-z]*y", "xa1y", no, no},
        {"([a-z])+1", "abc1", yes, yes}, // a group that holds the set alone
        {"(?:[ab]+c)*", "abcbc", yes, yes},
        {"(?:[ab]+c)*", "abcb", no, yes},
        {"(?=[a-z]*1)[a-z0-9]+", "abc1", yes, yes}, // a look-ahead is read from the text's end
        {"(?=[a-z]*1)[a-z0-9]+", "ab-1", no, yes},
        {"(?![a-z]*1)[a-z0-9]+", "abc1x", no, yes},
        {"[a-z]+", std::string(longest, 'a'), yes, yes},
        {"[a-z]+", std::string(longest - 1, 'a') + "A", no, yes},
        {"[a-z]+$", std::string(longest - 1, 'a') + "A", no, no},
    });
}

TEST(Pattern, BackReferences) {
    expect({
        {"(a|b)\\1", "aa", yes, yes},
        {"(a|b)\\1", "ab", no, no},
        {"(\\w+) \\1", "one one", yes, yes},
        {"(\\w+) \\1", "one two", no, no},
        {"(\\w+) \\1", "one oneself", no, yes},
        {"([ab])([cd])\\2\\1", "acca", yes, yes},
        {"([\"']).*\\1", "'a\"b'", yes, yes},
        {"([\"']).*\\1", "'a\"", no, no},
        {"(a)|b\\1", "b", no, no},          // a group that took no part matches nothing
        {"(?:(a)|b)*\\1", "aba", no, no},   // each turn of a loop starts with its groups empty; libstdc++: yes
        {"(?:(a)|(b))+\\1", "aba", no, no}, // the second turn put the first group's text out; libstdc++: yes
        {"(a*)\\1b", "aaaab", yes, yes},
        {"(a*)\\1b", "aaab", no, yes},
        {"()*\\1", "", yes, yes},
        {"(?=(a+))a*b\\1", "baaabac", no, yes},
        {"(?!(b))a\\1", "a", no, no},
        {"(a)\\1(?!b|c)", "aa", yes, yes},
        {"(a)\\1(?!b|c).?", "aac", no, no},
        {"(a)\\1(?!(b|bc))c*", "aacc", yes, yes},
        {"(?:(a)c|ab)\\1", "aba", no, no}, // the first way set the group, and gave it up
        {"^(a+)\\1$", std::string(longest, 'a'), yes, yes},
        {"^(a+)\\1$", std::string(longest - 1, 'a'), no, no},
        {"(\\w+)\\s+\\1", std::string(longest, 'a'), no, no}, // each place of the text is tried, and each end from there
    });
}

TEST(Pattern, WhatTheLibraryRefusesStaysRefused) {
    for (const char *source : {"[",  "[a",     "a{",     "a{2",   "a{3,2}",     "a{,3}",      "(",    "(a",     "a)",      "*",     "a|*",
                               "\\", "\\1(a)", "(a)\\2", "[b-a]", "[[:none:]]", "[[.none.]]", "\\x4", "\\u004", "(?<n>a)", "(?i)a", "\\p{L}"}) {
        SCOPED_TRACE(source);
        EXPECT_THROW(static_cast<void>(pattern(std::string(source))), std::regex_error);
        EXPECT_THROW(PatternRule{std::string(source)}, std::invalid_argument);
    }
    // libstdc++'s own bound on what an expression spells out, everywhere.
    EXPECT_THROW(static_cast<void>(pattern("(?:a{1000}){1000}")), std::regex_error);
    EXPECT_NO_THROW(static_cast<void>(pattern("^(?:[a-z0-9-]{1,63}\\.){1,126}[a-z]{2,63}$")));
}

/// Patterns that a matcher going back takes a time for that doubles with each octet: libstdc++ never came back from
/// them, libc++ gave up.
TEST(Pattern, APatternThatGoesBackOftenIsJudged) {
    std::string const a(longest, 'a');
    std::string const b = std::string(longest - 1, 'a') + 'b';
    expect({
        {"^(a|aa)+$", a, yes, yes},
        {"^(a|aa)+$", b, no, no},
        {"^(a+)+$", b, no, no},
        {"^(?:a*)*$", b, no, no},
        {"(?:a|a|a?)+c", b, no, no},
        {"(?:a+a+)+c", b, no, no},
        {"(?=(?:a|aa)+c)a", b, no, no},
    });
    EXPECT_EQ(reason_of(PatternRule("^(a|aa)+$"), a), "valid");
    EXPECT_EQ(reason_of(PatternRule("^(a|aa)+$"), b), "String does not match pattern: ^(a|aa)+$");
    CorsOptions cors;
    cors.origin_patterns({"^(a|aa)+$", "^(a|aa)+b$"});
    EXPECT_TRUE(cors.is_origin_allowed(b));
}

/// A back-reference alone cannot be read all ways at once: past its bound the value is told as not judged, and an Origin
/// is not allowed by that pattern -- the next one is asked.
TEST(Pattern, ABackReferenceIsGivenUpOnPastItsBound) {
    std::string const a(128, 'a');
    char const *const source = "^(a|aa)+\\1b$";
    EXPECT_EQ(pattern(source).matches("aaab"), yes);
    EXPECT_EQ(pattern(source).matches(a), given_up);
    EXPECT_EQ(pattern(source).found_in(a), given_up);
    EXPECT_EQ(reason_of(PatternRule(source), a), "Pattern could not be evaluated (regex complexity limit exceeded).");
    CorsOptions cors;
    cors.origin_patterns({source});
    EXPECT_FALSE(cors.is_origin_allowed(a));
    cors.origin_patterns({source, "a+"});
    EXPECT_TRUE(cors.is_origin_allowed(a));
}

/// What @p question answers, and how many allocations it alone asked for: nothing the test itself does is counted.
template <typename Question>
auto
counted(Question const &question, std::size_t &made) {
    std::size_t const before = t_made;
    auto const        answer = question();
    made                     = t_made - before;
    return answer;
}

/// What @p question answers with its @p nth allocation refused, or nothing when it says so. No refusal outlives the question.
template <typename Question>
auto
refused_one(Question const &question, std::size_t const nth) -> std::optional<decltype(question())> {
    struct Armed {
        explicit Armed(std::size_t const nth) noexcept {
            t_fail_in = nth;
        }
        ~Armed() {
            t_fail_in = 0;
        }
    } const armed{nth};
    try {
        return question();
    } catch (std::bad_alloc const &) {
        return std::nullopt;
    }
}

/// A question about a small pattern asks for no memory; one that needs some and is refused it says so, about an Origin too: a
/// "no" would be the answer to another question (Huly QB-1284).
TEST(Pattern, MemoryRefusedIsNoAnswer) {
    if (!qb::test::global_allocation::replaced)
        GTEST_SKIP() << "this sanitizer's runtime keeps the global allocation functions";
    pattern const     small("^[a-z0-9_.-]{3,16}$");
    pattern const     large("(?=.*[0-9])[a-z0-9]{3,200}");
    std::string const text = "user-name.01", other = "abc123";
    std::size_t       made = 0;
    EXPECT_EQ(counted([&] { return small.matches(text); }, made), yes);
    EXPECT_EQ(made, 0u);
    EXPECT_EQ(counted([&] { return small.found_in(text); }, made), yes);
    EXPECT_EQ(made, 0u);
    std::size_t needed = 0;
    EXPECT_EQ(counted([&] { return large.matches(other); }, needed), yes);
    ASSERT_GT(needed, 0u);
    CorsOptions cors;
    cors.origin_patterns({"(?=.*[0-9])[a-z0-9]{3,200}"});
    ASSERT_TRUE(cors.is_origin_allowed(other));
    for (std::size_t nth = 1; nth <= needed; ++nth) {
        SCOPED_TRACE(nth);
        EXPECT_FALSE(refused_one([&] { return large.matches(other); }, nth).has_value());
        EXPECT_FALSE(refused_one([&] { return cors.is_origin_allowed(other); }, nth).has_value());
        EXPECT_TRUE(cors.is_origin_allowed(other));
    }
}

TEST(Pattern, OnePatternIsAskedManyTimes) {
    pattern const p("(?=.*b)[ab]+");
    pattern const same = p; // the options and the rules are copied
    for (int i = 0; i < 3; ++i) {
        EXPECT_EQ(p.matches("aab"), yes);
        EXPECT_EQ(same.matches("aaa"), no);
        EXPECT_EQ(p.found_in("ccabc"), yes);
    }
}

#if !defined(_WIN32)

/// What @p f takes of the stack of a thread of its own, in octets.
std::size_t
stack_of(std::function<void()> f) {
    constexpr std::size_t size  = std::size_t{8} << 20;
    constexpr char        paint = 0x5A;
    void                 *place = nullptr;
    if (posix_memalign(&place, 65536, size) != 0)
        return 0;
    std::unique_ptr<void, void (*)(void *)> const owner(place, &std::free);
    std::memset(place, paint, size);
    pthread_attr_t attributes;
    pthread_attr_init(&attributes);
    pthread_attr_setstack(&attributes, place, size);
    pthread_t thread;
    int const failed = pthread_create(
        &thread, &attributes,
        [](void *p) -> void * {
            (*static_cast<std::function<void()> *>(p))();
            return nullptr;
        },
        &f);
    pthread_attr_destroy(&attributes);
    if (failed != 0)
        return 0;
    pthread_join(thread, nullptr);
    auto const *const stack = static_cast<char const *>(place);
    std::size_t       low   = 0;
    while (low < size && stack[low] == paint)
        ++low;
    return size - low;
}

#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#define QBM_HTTP_PATTERN_TEST_SANITIZED 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer) || __has_feature(memory_sanitizer)
#define QBM_HTTP_PATTERN_TEST_SANITIZED 1
#endif
#endif

/// The bound the module states for a match, whatever the text; a sanitizer's frames are several times larger.
#if defined(QBM_HTTP_PATTERN_TEST_SANITIZED)
constexpr std::size_t stack_bound = std::size_t{64} << 10;
#else
constexpr std::size_t stack_bound = std::size_t{16} << 10;
#endif

TEST(Pattern, AMatchTakesTheSameFewKibibytesOfStackWhateverTheLength) {
    std::size_t const idle = stack_of([] {});
    ASSERT_GT(idle, 0u);
    std::string const letters = "^(?:a|b|c|d|e|f|g|h|i|j|k|l|m|n|o|p|q|r|s|t|u|v|w|x|y|z)+$";
    for (std::string const &source :
         {std::string("^[a-z0-9_.-]+$"), std::string("^(?:[a-z]|[0-9])+$"), std::string("^([a-z]+-?)+$"), letters, std::string("(?=.*z)[a-z]+"),
          std::string("([a-z])+\\1")}) {
        SCOPED_TRACE(source);
        std::string const value = std::string(longest - 2, 'a') + "zz";
        PatternRule const rule(source);
        CorsOptions       cors;
        cors.origin_patterns({source});
        ASSERT_TRUE(cors.is_origin_allowed("zz")); // compiled at the first question, and not on the thread below
        Result   told;
        qb::json json  = value;
        bool     valid = false, allowed = false;
        EXPECT_LT(stack_of([&] { valid = rule.validate(json, "field", told); }), idle + stack_bound);
        EXPECT_LT(stack_of([&] { allowed = cors.is_origin_allowed(value); }), idle + stack_bound);
        EXPECT_TRUE(valid);
        EXPECT_TRUE(allowed);
    }
}

#endif

} // namespace pattern_test
