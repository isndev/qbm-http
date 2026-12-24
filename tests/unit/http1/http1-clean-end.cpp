/**
 * @file qbm/http/tests/unit/http1/http1-clean-end.cpp
 * @brief What ends a close-delimited HTTP/1.1 response cleanly, judged from the disconnection event alone, without a
 *        socket (Huly QB-1284).
 *
 * `qb::protocol::http::client::ends_cleanly()` is the clients' gate: the peer's end (reason 0) with no error -- qb-io
 * tells, the protocol decides: over TLS it tells the close_notify as a clean end, a stream ended without it as
 * `qb::io::ssl::error::stream_truncated`, a TLS failure with OpenSSL's error. Each arm is driven here on its own, from an
 * event the test builds, behind a fake io. The opt-out (`ignore_tls_truncation`) tolerates the truncation alone.
 * `cut_by()` names what cut a body the head of which was read, `cut_of()` its failure.
 *
 * Two rules of the same issue with no socket either: the reason a server session tells for the close that follows its
 * last response (`qb::http::detail::closing_reason()`), every arm -- the one only the loop's kill reaches included, which
 * the system test can run in a Release build on POSIX alone --, and the error codes of `Response::failure`
 * (`qb::http::client_errc`).
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */

#include <cerrno>
#include <cstring>
#include <iterator>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <type_traits>
#include <utility>

#include <gtest/gtest.h>

#include <qb/io/async.h>
#include <qb/main.h>
#include <qbm/http/http.h>

#include <qb/io/tcp/ssl/error.h>

namespace http1_clean_end_test {

/// The protocol's io: its input buffer and the response sink; @p Transport is what `transport()` answers.
template <typename Transport>
struct FakeIO {
    using base_io_t = FakeIO;

    qb::allocator::pipe<char>         input;
    Transport                         socket;
    int                               response_count = 0;
    std::optional<qb::http::Response> last_response;

    qb::allocator::pipe<char> &
    in() noexcept {
        return input;
    }

    Transport &
    transport() noexcept {
        return socket;
    }

    [[nodiscard]] bool
    http1_response_body_forbidden() const noexcept {
        return false;
    }

    void
    on(qb::http::Response &&response) {
        ++response_count;
        last_response = std::move(response);
    }
};

/// A plain transport: no TLS session to ask.
struct PlainSocket {};

/// The head of a close-delimited response and part of its body, buffered as a client reads them before the end.
template <typename IO, typename Protocol>
void
read_a_close_delimited_head(IO &io, Protocol &protocol) {
    constexpr std::string_view bytes = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nfirst-half;";
    std::memcpy(io.input.allocate_back(bytes.size()), bytes.data(), bytes.size());
    ASSERT_EQ(protocol.getMessageSize(), 0u) << "a close-delimited body is buffered until the end";
    ASSERT_EQ(io.response_count, 0);
}

[[nodiscard]] inline qb::io::async::event::disconnected
peer_end(std::error_code error = {}) {
    qb::io::async::event::disconnected event;
    event.reason     = 0;
    event.error_code = error;
    return event;
}

[[nodiscard]] inline std::error_code
reset() {
    return {ECONNRESET, std::system_category()};
}

/// An error of OpenSSL's as qb-io tells a TLS failure ("qb.ssl"): its value is OpenSSL's packed code, any here.
[[nodiscard]] inline std::error_code
tls_failure() {
    return {0x0A000119, qb::io::ssl::openssl_category()};
}

// The truncation policy of a one-shot verb is its last argument, every argument before it given, and of its own type: a
// `bool` in that place does not compile, so it cannot be swapped with `verify_peer` beside it (Huly QB-1284).
using reply_callback = void (*)(qb::http::async::Reply &&);
template <typename Policy>
concept says_the_policy = requires(qb::http::Request request, reply_callback callback, Policy policy) {
    qb::http::REQUEST(request, callback, qb::duration::zero(), true, policy);
    qb::http::GET(request, callback, qb::duration::zero(), true, policy);
    qb::http::POST(request, callback, qb::duration::zero(), true, policy);
    qb::http::PUT(request, callback, qb::duration::zero(), true, policy);
    qb::http::DEL(request, callback, qb::duration::zero(), true, policy);
    qb::http::HEAD(request, callback, qb::duration::zero(), true, policy);
    qb::http::OPTIONS(request, callback, qb::duration::zero(), true, policy);
    qb::http::PATCH(request, callback, qb::duration::zero(), true, policy);
};
template <typename Policy>
concept awaits_with_the_policy = requires(qb::http::Request request, Policy policy) {
    qb::http::REQUEST(request, qb::duration::zero(), true, policy);
    qb::http::GET(request, qb::duration::zero(), true, policy);
    qb::http::POST(request, qb::duration::zero(), true, policy);
    qb::http::PUT(request, qb::duration::zero(), true, policy);
    qb::http::DEL(request, qb::duration::zero(), true, policy);
    qb::http::HEAD(request, qb::duration::zero(), true, policy);
    qb::http::OPTIONS(request, qb::duration::zero(), true, policy);
    qb::http::PATCH(request, qb::duration::zero(), true, policy);
};
template <typename Policy>
concept one_verb_says_it = requires(qb::http::Request request, reply_callback callback, Policy policy) {
    qb::http::GET(request, callback, qb::duration::zero(), true, policy);
} || requires(qb::http::Request request, Policy policy) { qb::http::GET(request, qb::duration::zero(), true, policy); };
static_assert(says_the_policy<qb::http::tls_truncation> && awaits_with_the_policy<qb::http::tls_truncation>);
static_assert(!one_verb_says_it<bool>, "a bool takes the policy's place");

} // namespace http1_clean_end_test

using http1_clean_end_test::FakeIO;
using http1_clean_end_test::peer_end;
using http1_clean_end_test::PlainSocket;
using http1_clean_end_test::reset;

TEST(Http1CleanEnd, OverPlainTcpThePeersEndWithNoErrorIsCleanAndAnErrorIsACut) {
    FakeIO<PlainSocket>                             io;
    qb::protocol::http::client<FakeIO<PlainSocket>> protocol(io);
    http1_clean_end_test::read_a_close_delimited_head(io, protocol);
    EXPECT_TRUE(protocol.ends_cleanly(peer_end()));
    EXPECT_FALSE(protocol.ends_cleanly(peer_end(reset())));
    EXPECT_FALSE(protocol.ends_cleanly(peer_end(reset()), true)) << "the opt-out gives up the TLS arm alone";
    qb::io::async::event::disconnected own;
    own.reason = 1;
    EXPECT_FALSE(protocol.ends_cleanly(own)) << "this side's own end, a reason of its own, is no peer's end";
    EXPECT_EQ(protocol.cut_by(peer_end()), "");
    EXPECT_EQ(protocol.cut_by(peer_end(reset())), "HTTP/1.1 response cut by a connection error: " + reset().message());
}

// The rule is the event's alone (Huly QB-1284): qb-io tells, the protocol decides. The peer's end with no
// error is clean -- over TLS qb-io tells the close_notify so, and nothing else --; any error cuts the body: a TLS end
// without close_notify (`stream_truncated`), a TLS failure (OpenSSL's, "qb.ssl"), a reset. The opt-out tolerates the
// truncation alone, and only for the body the close delimits.
TEST(Http1CleanEnd, TheRuleIsTheEndsReasonAndErrorAloneAndTheOptOutToleratesTheTruncationAlone) {
    FakeIO<PlainSocket>                             io;
    qb::protocol::http::client<FakeIO<PlainSocket>> protocol(io);
    http1_clean_end_test::read_a_close_delimited_head(io, protocol);
    const auto truncation = peer_end(qb::io::ssl::error::stream_truncated);
    const auto failure    = peer_end(http1_clean_end_test::tls_failure());
    EXPECT_TRUE(protocol.ends_cleanly(peer_end(), true));
    EXPECT_FALSE(protocol.ends_cleanly(truncation)) << "a TLS end without close_notify was taken for a clean one";
    EXPECT_TRUE(protocol.ends_cleanly(truncation, true)) << "the opt-out does not tolerate the truncation";
    EXPECT_FALSE(protocol.ends_cleanly(failure)) << "a TLS failure was taken for a clean end";
    EXPECT_FALSE(protocol.ends_cleanly(failure, true)) << "the opt-out tolerated a TLS failure";
    EXPECT_EQ(protocol.cut_by(truncation), "HTTP/1.1 response cut: the TLS connection ended without the server's close_notify");
    EXPECT_EQ(protocol.cut_of(truncation).failure, qb::io::ssl::error::stream_truncated);
    EXPECT_EQ(protocol.cut_by(truncation, true), "") << "the opt-out names no cut for the missing alert";
    const auto named = "HTTP/1.1 response cut by a connection error: " + http1_clean_end_test::tls_failure().message();
    EXPECT_EQ(protocol.cut_by(failure), named);
    EXPECT_EQ(protocol.cut_by(failure, true), named) << "the opt-out tolerates no other error";
    EXPECT_EQ(protocol.cut_of(failure).failure, http1_clean_end_test::tls_failure());
    // qb-io's other two errors of a TLS stream that are no clean end (qb::io::ssl::error, "qb.ssl.stream"): an answer
    // of OpenSSL's qb does not handle, and a stream its peer ended properly before the handshake completed. Errors both,
    // and neither is the truncation the opt-out gives up: cut either way, named, the failure that error (Huly QB-1284).
    for (const auto other : {qb::io::ssl::error::unexpected_result, qb::io::ssl::error::handshake_not_completed}) {
        const auto end = peer_end(other);
        SCOPED_TRACE(end.error_code.message());
        EXPECT_FALSE(protocol.ends_cleanly(end)) << "taken for a clean end";
        EXPECT_FALSE(protocol.ends_cleanly(end, true)) << "the opt-out tolerated it";
        EXPECT_EQ(protocol.cut_by(end), "HTTP/1.1 response cut by a connection error: " + end.error_code.message());
        EXPECT_EQ(protocol.cut_by(end, true), protocol.cut_by(end)) << "the opt-out changed what is named";
        EXPECT_EQ(protocol.cut_of(end, true).failure, other);
    }
    protocol.flush_eof();
    ASSERT_EQ(io.response_count, 1);
    EXPECT_EQ(io.last_response->body().as<std::string>(), "first-half;");
}

// A reason of the io's own -- a protocol error, the application's disconnect() -- is the end's cause even when the loop's
// kill adds an error to it (qb-io: "a kill under a reason: refused all the same"): cut_by() names no cut, and the failure is
// that error. The clients name the error in their bodies all the same -- the one-shot verbs `Connection lost: ` and its
// message (failed_response()), the persistent client `Connection closed: ` and it -- (Huly QB-1284).
TEST(Http1CleanEnd, AReasonOfTheIosOwnNamesNoConnectionErrorEvenWithAnError) {
    FakeIO<PlainSocket>                             io;
    qb::protocol::http::client<FakeIO<PlainSocket>> protocol(io);
    http1_clean_end_test::read_a_close_delimited_head(io, protocol);
    for (const int reason :
         {static_cast<int>(qb::io::async::event::disconnect_reason::protocol_error),
          static_cast<int>(qb::io::async::event::disconnect_reason::user_initiated)}) {
        qb::io::async::event::disconnected killed;
        killed.reason     = reason;
        killed.error_code = std::error_code(EBADF, std::system_category());
        EXPECT_FALSE(protocol.ends_cleanly(killed, true)) << reason;
        EXPECT_EQ(protocol.cut_by(killed), "") << reason << ": a reason of the io's own was named as a connection error";
        EXPECT_EQ(protocol.cut_of(killed).failure, killed.error_code) << reason;
    }
}

// The module forwards what qb-io tells whole (Huly QB-1284): the one conversion every site uses -- the HTTP/1.1
// session's event, both listeners' -- keeps the reason, the error and the message, each different from a default here.
TEST(Http1CleanEnd, TheModulesEventIsWhatQbIoToldWhole) {
    qb::io::async::event::disconnected told;
    told.reason                                   = static_cast<int>(qb::io::async::event::disconnect_reason::protocol_error);
    told.error_code                               = std::error_code(EBADF, std::system_category());
    told.message                                  = "the end, in the test's own words";
    const qb::http::event::disconnected forwarded = qb::http::detail::forwarded_disconnection(told);
    EXPECT_EQ(forwarded.reason, static_cast<int>(qb::io::async::event::disconnect_reason::protocol_error));
    EXPECT_EQ(forwarded.error_code, std::error_code(EBADF, std::system_category()));
    EXPECT_EQ(forwarded.message, "the end, in the test's own words");
}

// The message is a fixed inline string (Huly QB-1284): one longer than its capacity is truncated to
// it, a prefix of what qb-io told, and the conversion does not throw.
TEST(Http1CleanEnd, TheModulesEventTruncatesAMessagePastItsCapacity) {
    qb::io::async::event::disconnected told;
    told.reason     = 0;
    told.error_code = std::error_code(EBADF, std::system_category());
    for (std::size_t i = 0; told.message.size() < 400; ++i)
        told.message += "reason" + std::to_string(i) + ' ';
    const qb::http::event::disconnected forwarded = qb::http::detail::forwarded_disconnection(told);
    const std::size_t                   capacity  = forwarded.message.max_size();
    EXPECT_GE(capacity, 140u) << "the longest message measured, OpenSSL 4.1.0: a reason of 69, \": \", a verification of 69";
    ASSERT_EQ(forwarded.message.size(), capacity);
    EXPECT_EQ(std::string_view(forwarded.message), std::string_view(told.message).substr(0, capacity));
    static_assert(noexcept(qb::http::detail::forwarded_disconnection(told)));
}

namespace http1_clean_end_test {

/// An application's own event that carries the module's: a QoS-0 event, the kind qb requires trivially destructible
/// (qb drops one undisposed on back-pressure), sent with send(), which hands it over as it is.
struct EndTold : qb::EventQOS0 {
    qb::http::event::disconnected told;

    explicit EndTold(qb::http::event::disconnected const &event) noexcept
        : told(event) {}
};

inline std::optional<qb::http::event::disconnected> heard; ///< what the hearer received

class Hearer : public qb::Actor {
public:
    qb::io::async::task<bool>
    onInit() final {
        registerEvent<EndTold>(*this);
        co_return true;
    }

    void
    on(EndTold const &event) {
        heard = event.told;
        kill();
    }
};

class Teller : public qb::Actor {
    qb::ActorId _hearer;

public:
    explicit Teller(qb::ActorId hearer) noexcept
        : _hearer(hearer) {}

    qb::io::async::task<bool>
    onInit() final {
        qb::io::async::event::disconnected told;
        told.reason     = 0;
        told.error_code = std::error_code(ECONNRESET, std::system_category());
        told.message    = "told across actors";
        send<EndTold>(_hearer, qb::http::detail::forwarded_disconnection(told));
        kill();
        co_return true;
    }
};

} // namespace http1_clean_end_test

// The module's event stays an event (Huly QB-1284): trivially copyable and trivially destructible as
// in 3.3.0, so an application event that carries it is one qb takes where it requires that -- a QoS-0 event, sent from
// one actor to another, whose three fields arrive as they left.
TEST(Http1CleanEnd, AnApplicationEventCarriesTheModulesEventWhereQbRequiresATrivialOne) {
    static_assert(std::is_trivially_copyable_v<qb::http::event::disconnected>);
    static_assert(std::is_trivially_destructible_v<qb::http::event::disconnected>);
    static_assert(std::is_trivially_destructible_v<http1_clean_end_test::EndTold>);
    http1_clean_end_test::heard.reset();
    qb::Main   main;
    const auto hearer = main.addActor<http1_clean_end_test::Hearer>(0);
    main.addActor<http1_clean_end_test::Teller>(0, hearer);
    main.start(false);
    main.join();
    ASSERT_FALSE(main.hasError());
    ASSERT_TRUE(http1_clean_end_test::heard.has_value()) << "the application's event never arrived";
    EXPECT_EQ(http1_clean_end_test::heard->reason, 0);
    EXPECT_EQ(http1_clean_end_test::heard->error_code, std::error_code(ECONNRESET, std::system_category()));
    EXPECT_EQ(http1_clean_end_test::heard->message, "told across actors");
}

// qb-io's message travels with its error: the failure names both when the message says more than the code's.
TEST(Http1CleanEnd, AFailureNamesQbIosMessageWhenItSaysMore) {
    using qb::http::detail::error_text;
    const auto failure = http1_clean_end_test::tls_failure();
    EXPECT_EQ(error_text(failure, ""), failure.message());
    EXPECT_EQ(error_text(failure, failure.message()), failure.message());
    EXPECT_EQ(error_text(failure, failure.message() + ": self-signed certificate"), failure.message() + ": self-signed certificate");
    EXPECT_EQ(error_text(failure, "at the handshake"), failure.message() + " (at the handshake)");
}

// The close that follows the last response (Huly QB-1284): `ResponseTransmitted` -- the whole response written to the
// socket -- for the peer's end with no error, and with one once nothing was left to write; the peer's end, 0, for an
// error while the response was still being written; the drain's own close told as such; any other end kept.
TEST(Http1CleanEnd, TheClosingRuleTellsAResponseWrittenToTheSocketAndNothingElse) {
    using qb::http::detail::closing_reason;
    using R = qb::http::DisconnectedReason;
    EXPECT_EQ(closing_reason(true, false, 0, false, 0), R::ResponseTransmitted);
    EXPECT_EQ(closing_reason(true, false, 0, false, 4096), R::ResponseTransmitted) << "no error: the io's own close";
    EXPECT_EQ(closing_reason(true, false, 0, true, 0), R::ResponseTransmitted) << "the loop's kill after the last octet";
    EXPECT_EQ(closing_reason(true, false, 0, true, 4096), 0) << "a reset under the delivery is the peer's end";
    EXPECT_EQ(closing_reason(true, true, 0, false, 0), R::ServerDraining);
    EXPECT_EQ(closing_reason(true, true, 0, true, 0), R::ServerDraining);
    EXPECT_EQ(closing_reason(true, true, 0, true, 1), 0);
    EXPECT_EQ(closing_reason(false, false, 0, false, 0), 0) << "no last response: the peer's end";
    EXPECT_EQ(closing_reason(false, false, 0, true, 0), 0);
    EXPECT_EQ(closing_reason(true, false, 1, false, 0), 1) << "a reason of the io's own is kept";
    EXPECT_EQ(closing_reason(true, false, -3, true, 0), -3);
}

// `Response::failure` (Huly QB-1284): empty for a response, a `client_errc` -- category "qb.http.client" -- or the
// system's error otherwise; `reset()` clears it.
TEST(Http1CleanEnd, AFailureIsAValueOfItsOwnCategoryThatAResetClears) {
    qb::http::Response response;
    EXPECT_FALSE(response.failure);
    response.failure = qb::http::client_errc::timeout;
    EXPECT_TRUE(response.failure);
    EXPECT_EQ(response.failure, qb::http::client_errc::timeout);
    EXPECT_NE(response.failure, qb::http::client_errc::unavailable);
    EXPECT_STREQ(response.failure.category().name(), "qb.http.client");
    EXPECT_EQ(response.failure.message(), "request timed out");
    for (int value = 1; value <= static_cast<int>(qb::http::client_errc::cancelled); ++value)
        EXPECT_NE(qb::http::client_category().message(value), "unknown HTTP client error") << value;
    // Appended, never renumbered: an application may store or compare the number (Huly QB-1284). Every value is pinned
    // with its message -- a swap of two values, or of two messages, goes red.
    using qb::http::client_errc;
    static constexpr std::pair<client_errc, std::string_view> pinned[] = {
        {client_errc::refused, "request refused by the client"},
        {client_errc::unavailable, "request could not be sent"},
        {client_errc::timeout, "request timed out"},
        {client_errc::body_limit, "response body exceeds the client's limit"},
        {client_errc::read_cap, "response exceeds the connection's read buffer cap"},
        {client_errc::connection_closed, "connection closed before the response completed"},
        {client_errc::protocol, "response refused by the client"},
        {client_errc::not_processed, "request not processed by the server"},
        {client_errc::stream_reset, "request's stream reset by the server"},
        {client_errc::cancelled, "request cancelled"},
    };
    static_assert(std::size(pinned) == static_cast<std::size_t>(client_errc::cancelled), "a value with no pin");
    for (std::size_t i = 0; i != std::size(pinned); ++i) {
        EXPECT_EQ(static_cast<int>(pinned[i].first), static_cast<int>(i) + 1) << pinned[i].second;
        EXPECT_EQ(qb::http::client_category().message(static_cast<int>(i) + 1), pinned[i].second) << i + 1;
        EXPECT_EQ(make_error_code(pinned[i].first).message(), pinned[i].second) << i + 1;
    }
    EXPECT_EQ(qb::http::client_category().message(0), "unknown HTTP client error");
    EXPECT_EQ(qb::http::client_category().message(static_cast<int>(std::size(pinned)) + 1), "unknown HTTP client error");
    qb::http::Response copy = response;
    EXPECT_EQ(copy.failure, qb::http::client_errc::timeout) << "a copy keeps it";
    response.reset();
    EXPECT_FALSE(response.failure) << "reset() keeps the failure";
}

namespace http1_clean_end_test {
// This test's OWN answer for every value of `client_errc`, by name and with no default (Huly QB-1284): a value appended
// to the enumeration refuses to build HERE until its answer is written -- the switch's missing value is an error in
// this file whatever the target's flags: GCC and Clang by the diagnostic pragma (-Wswitch), MSVC by C4062, both made
// errors around this one function. The module's headers are a system include for the tests, where a warning of the
// predicate's own switch is never shown, and -Werror is on only where QB_TESTS_WERROR is (CI's default): neither
// held an appended value. The MSVC arm is compiled by the Windows gate alone. No value: a number no name carries.
#if defined(_MSC_VER) && !defined(__clang__)
#pragma warning(push)
#pragma warning(1 : 4062) // off by default: a level turns it on
#pragma warning(error : 4062)
#else
#pragma GCC diagnostic push
#pragma GCC diagnostic error "-Wswitch"
#endif
[[nodiscard]] constexpr std::optional<bool>
safe_to_send_again_by_name(qb::http::client_errc const value) noexcept {
    switch (value) {
        case qb::http::client_errc::unavailable:
        case qb::http::client_errc::not_processed:
            return true;
        case qb::http::client_errc::refused:
        case qb::http::client_errc::timeout:
        case qb::http::client_errc::body_limit:
        case qb::http::client_errc::read_cap:
        case qb::http::client_errc::connection_closed:
        case qb::http::client_errc::protocol:
        case qb::http::client_errc::stream_reset:
        case qb::http::client_errc::cancelled:
            return false;
    }
    return std::nullopt;
}
#if defined(_MSC_VER) && !defined(__clang__)
#pragma warning(pop)
#else
#pragma GCC diagnostic pop
#endif

/// The first and the last value of `client_errc`, by name: the test below reads every value between them. A value
/// appended after `last_value` has its answer written above (or the file does not build), and then refuses to build
/// here until `last_value` names it: the bound moves with the enumeration, and no value is left out of the comparison.
constexpr auto first_value = qb::http::client_errc::refused;
constexpr auto last_value  = qb::http::client_errc::cancelled;
[[nodiscard]] constexpr qb::http::client_errc
value_at(int const number) noexcept {
    return static_cast<qb::http::client_errc>(number);
}
static_assert(!safe_to_send_again_by_name(value_at(static_cast<int>(first_value) - 1)), "a value before first_value: move the bound");
static_assert(!safe_to_send_again_by_name(value_at(static_cast<int>(last_value) + 1)), "a value after last_value: move the bound");
} // namespace http1_clean_end_test

// The one rule of the values, read by one function (Huly QB-1284): for every value from the first to the last, the
// header's safe_to_send_again() answers what this test's own switch answers by name (safe_to_send_again_by_name():
// an appended value refuses to build until its answer is written there and the bound names it) -- true for
// `unavailable` and `not_processed` alone today --; a code of another category carrying the same number, false (a
// connection error qb-io told is not the client's answer); no failure, false; a number no value carries, false.
TEST(Http1CleanEnd, SafeToSendAgainIsTheRuleOfTheValues) {
    using http1_clean_end_test::first_value;
    using http1_clean_end_test::last_value;
    using http1_clean_end_test::value_at;
    int compared = 0;
    for (int number = static_cast<int>(first_value); number <= static_cast<int>(last_value); ++number) {
        const auto value = value_at(number);
        const auto named = http1_clean_end_test::safe_to_send_again_by_name(value);
        ASSERT_TRUE(named.has_value()) << number << ": a number between the first and the last value that no value carries";
        EXPECT_EQ(qb::http::safe_to_send_again(make_error_code(value)), *named) << make_error_code(value).message();
        // the same number in another category: not the client's answer
        EXPECT_FALSE(qb::http::safe_to_send_again(std::error_code(number, std::generic_category()))) << number;
        EXPECT_FALSE(qb::http::safe_to_send_again(std::error_code(number, std::system_category()))) << number;
        ++compared;
    }
    EXPECT_EQ(compared, static_cast<int>(last_value) - static_cast<int>(first_value) + 1);
    EXPECT_TRUE(qb::http::safe_to_send_again(make_error_code(qb::http::client_errc::unavailable)));
    EXPECT_TRUE(qb::http::safe_to_send_again(make_error_code(qb::http::client_errc::not_processed)));
    EXPECT_FALSE(qb::http::safe_to_send_again(std::error_code{})) << "no failure";
    EXPECT_FALSE(qb::http::safe_to_send_again(std::error_code(static_cast<int>(first_value) - 1, qb::http::client_category())));
    EXPECT_FALSE(qb::http::safe_to_send_again(std::error_code(static_cast<int>(last_value) + 1, qb::http::client_category())));
    qb::http::Response response;
    EXPECT_FALSE(qb::http::safe_to_send_again(response.failure)) << "a response a server sent";
}
