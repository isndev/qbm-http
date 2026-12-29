/**
 * @file qbm/http/tests/unit/http1/http1-message-delimiting.cpp
 * @brief The octets that delimit an HTTP/1.1 message, tried one by one on the parser (Huly QB-1463).
 *
 * Places of the grammar where the octet read decides what comes next: the value of a chunk extension between its quotes,
 * the two octets that end a status line, the end of a request line with no version -- each walked whole --, and the
 * whitespace around an `upgrade` option. What the server and the client then do is in `system/http1/http1-message-delimiting.cpp`.
 *
 * Each table holds its own controls: octets known to be taken, and octets known to be refused.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */

#include <cstddef>
#include <cstdio>
#include <string>
#include <string_view>
#include <type_traits>

#include <gtest/gtest.h>

#include <qbm/http/http.h>

namespace {

using qb::http::Request;
using qb::http::Response;

/// The body of the message @p head and @p body make, or "refused" when the parser refuses one of them.
template <typename Message>
[[nodiscard]] std::string
body_of(std::string const &head, std::string const &body) {
    const std::string         wire = head + body;
    qb::http::Parser<Message> parser;
    if (parser.parse(wire.data(), wire.size()) != HPE_PAUSED || !parser.headers_completed())
        return "refused";
    const auto at = static_cast<std::size_t>(parser.error_pos - wire.data());
    parser.resume();
    if (parser.parse(wire.data() + at, wire.size() - at) != HPE_CB_MESSAGE_COMPLETE)
        return "refused";
    return parser.get_parsed_message().body().template as<std::string>();
}

[[nodiscard]] std::string
hex(int const octet) {
    char text[8];
    std::snprintf(text, sizeof(text), "0x%02x", static_cast<unsigned>(octet));
    return text;
}

/// A quoted-string's text (RFC 9110 §5.6.4): HTAB, SP, the visible characters but DQUOTE and the backslash, obs-text.
[[nodiscard]] constexpr bool
is_qdtext(int const octet) {
    return octet == '\t' || (octet >= 0x20 && octet <= 0x7e && octet != '"' && octet != '\\') || octet >= 0x80;
}

/// What a backslash may stand before in a quoted-string (RFC 9110 §5.6.4): HTAB, SP, a visible character, obs-text.
[[nodiscard]] constexpr bool
is_quoted_pair(int const octet) {
    return octet == '\t' || (octet >= 0x20 && octet <= 0x7e) || octet >= 0x80;
}

/// Puts each of the 256 octets in the quoted value of a chunk extension of a @p Message, as itself then after a backslash.
template <typename Message>
void
every_octet_of_a_quoted_value() {
    const std::string head = std::is_same_v<Message, Request> ? "POST /up HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"
                                                              : "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    const auto        read = [&head](std::string const &value) {
        return body_of<Message>(head, "5;x=\"" + value + "\"\r\nhello\r\n0\r\n\r\n");
    };
    ASSERT_EQ(read("a b"), "hello");
    ASSERT_EQ(read("a\x01z"), "refused");

    for (int octet = 0; octet < 256; ++octet) {
        const char itself = static_cast<char>(octet);
        // After a backslash the octet that follows is `z`, a quoted pair of its own; a DQUOTE ends the value before it.
        const bool taken = is_qdtext(octet) || octet == '\\';
        EXPECT_EQ(read(std::string("a") + itself + "z"), taken ? "hello" : "refused") << hex(octet) << " in a quoted value";
        EXPECT_EQ(read(std::string("a\\") + itself + "z"), is_quoted_pair(octet) ? "hello" : "refused") << hex(octet) << " in a quoted pair";
    }
}

} // namespace

// The quoted value of a chunk extension is a quoted-string (RFC 9112 §7.1.1, RFC 9110 §5.6.4): DEL is not in it, as itself
// or after a backslash, no more than any other control but HTAB.
TEST(Http1MessageDelimiting, AQuotedChunkExtensionValueOfARequestHoldsAQuotedStringAndNothingElse) {
    every_octet_of_a_quoted_value<Request>();
}

TEST(Http1MessageDelimiting, AQuotedChunkExtensionValueOfAResponseHoldsAQuotedStringAndNothingElse) {
    every_octet_of_a_quoted_value<Response>();
}

// A status line ends at CR LF (RFC 9112 §4): of the 65536 pairs of octets that may stand between it and a field, that one
// pair makes a field of what follows. With any other the text is the reason phrase's, or the response is refused.
TEST(Http1MessageDelimiting, NoPairOfOctetsButCrLfEndsAStatusLine) {
    for (std::string_view const line : {"HTTP/1.1 200 OK", "HTTP/1.1 200 ", "HTTP/1.1 200"}) {
        std::string ending; // the pairs after which the field was read
        for (int pair = 0; pair < 0x10000; ++pair) {
            std::string wire(line);
            wire += static_cast<char>(pair >> 8);
            wire += static_cast<char>(pair & 0xff);
            wire += "Content-Length: 5\r\n\r\n";
            qb::http::Parser<Response> parser;
            if (parser.parse(wire.data(), wire.size()) == HPE_PAUSED && parser.get_parsed_message().has_header("Content-Length"))
                ending += hex(pair >> 8) + " " + hex(pair & 0xff) + "; ";
        }
        EXPECT_EQ(ending, "0x0d 0x0a; ") << "after `" << line << "`";
    }
}

// A request line with no version, ended by a LF alone, is refused at the octet behind that LF, whichever it is: no field is
// read after it. Ended by CR LF it is an HTTP/0.9 one, read to the end of its header section, which qbm-http then refuses.
TEST(Http1MessageDelimiting, ARequestLineWithNoVersionEndedByALoneLfIsRefusedAtTheOctetBehindIt) {
    const auto read = [](std::string const &wire) {
        qb::http::Parser<Request> parser;
        return static_cast<int>(parser.parse(wire.data(), wire.size()));
    };
    ASSERT_EQ(read("GET /now HTTP/1.1\r\nH"), HPE_OK); // read, the rest of the field expected
    ASSERT_EQ(read("GET /now\r\nH"), HPE_OK);
    ASSERT_NE(read("GET /now HTTP/1.1\nH"), HPE_OK); // refused at the line
    for (std::string const line : {"GET /now\n", "GET /\n", "GET /now?a=b\n", "POST /up\n"}) {
        std::string taken; // the octets behind the LF at which the parser goes on
        for (int octet = 0; octet < 256; ++octet)
            if (read(line + static_cast<char>(octet)) == HPE_OK)
                taken += hex(octet) + " ";
        EXPECT_EQ(taken, "") << line;
    }
}

// A request asks for another protocol when it has an `Upgrade` field and names the `upgrade` option (RFC 9110 §7.8). The
// option is read between HTAB as between SP; with another word behind that whitespace it is another option.
TEST(Http1MessageDelimiting, AnUpgradeOptionIsReadBetweenTabs) {
    const auto upgrades = [](std::string const &option) {
        const std::string         wire = "GET /now HTTP/1.1\r\nHost: a\r\nConnection: " + option + "\r\nUpgrade: other\r\n\r\n";
        qb::http::Parser<Request> parser;
        EXPECT_EQ(parser.parse(wire.data(), wire.size()), HPE_PAUSED) << option;
        return parser.upgrade != 0;
    };
    ASSERT_TRUE(upgrades("upgrade"));
    ASSERT_FALSE(upgrades("upgradex"));
    for (std::string const option : {"upgrade\t", "\tupgrade \t", "upgrade\t, te", "te,\tupgrade\t"})
        EXPECT_TRUE(upgrades(option)) << option;
    for (std::string const option : {"upgrade foo", "upgrade\tfoo"})
        EXPECT_FALSE(upgrades(option)) << option;
}
