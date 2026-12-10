/**
 * @file qbm/http/tests/unit/http1/http1-clean-end.cpp
 * @brief What ends a close-delimited HTTP/1.1 response cleanly, judged from the disconnection event and the TLS session
 *        alone, without a socket (Huly QB-1284).
 *
 * `qb::protocol::http::client::ends_cleanly()` is the clients' gate: the peer's end (reason 0), no error, and over TLS
 * the server's close_notify read (`SSL_RECEIVED_SHUTDOWN`). It must hold whichever way qb-io tells a TLS close without
 * close_notify -- with no error, as it does at this release, or with one --, so each arm is driven here on its own: an
 * event the test builds, and an `SSL` object whose shutdown state the test sets (`SSL_set_shutdown()`), behind a fake io
 * whose transport answers `ssl_handle()` as a TLS socket does. A plain io has no TLS arm. The opt-out
 * (`ignore_tls_truncation`) gives up the TLS arm alone. `cut_by()` names what cut a body the head of which was read.
 *
 * Two rules of the same lot with no socket either: the reason a server session tells for the close that follows its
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
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>

#include <gtest/gtest.h>

#include <qb/io/async.h>
#include <qbm/http/http.h>

#if QB_HAS_SSL
#include <openssl/ssl.h>
#endif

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

#if QB_HAS_SSL
/// A TLS socket as the protocol sees it: `ssl_handle()`, the session whose shutdown state the case sets.
struct TlsSocket {
    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> context{SSL_CTX_new(TLS_client_method()), SSL_CTX_free};
    std::unique_ptr<SSL, decltype(&SSL_free)>         session{context ? SSL_new(context.get()) : nullptr, SSL_free};

    [[nodiscard]] SSL *
    ssl_handle() const noexcept {
        return session.get();
    }

    /// The server's close_notify read, or not: what OpenSSL records when it processes the alert.
    void
    alert_read(bool read) noexcept {
        SSL_set_shutdown(session.get(), read ? SSL_RECEIVED_SHUTDOWN : 0);
    }
};
#endif

/// The category qb-io's QB-1284 lot gives the error of a TLS stream its peer closed without close_notify
/// (`qb::io::ssl::error::stream_truncated`, "qb.ssl.stream"): stood in for here, by its name, until the tree has it.
class StreamCategory final : public std::error_category {
public:
    [[nodiscard]] const char *
    name() const noexcept override {
        return "qb.ssl.stream";
    }
    [[nodiscard]] std::string
    message(int) const override {
        return "unexpected eof while reading";
    }
};

[[nodiscard]] inline std::error_code
truncated() {
    static const StreamCategory category;
    return {1, category};
}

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

#if QB_HAS_SSL
using http1_clean_end_test::TlsSocket;

// qb-io tells a TLS close without close_notify as reason 0 and no error at this release; the TLS session is the judge.
TEST(Http1CleanEnd, OverTlsTheAlertReadWithNoErrorIsTheOnlyCleanEnd) {
    FakeIO<TlsSocket>                             io;
    qb::protocol::http::client<FakeIO<TlsSocket>> protocol(io);
    ASSERT_NE(io.socket.ssl_handle(), nullptr);
    http1_clean_end_test::read_a_close_delimited_head(io, protocol);
    io.socket.alert_read(true);
    EXPECT_TRUE(protocol.ends_cleanly(peer_end()));
    EXPECT_EQ(protocol.cut_by(peer_end()), "");
    io.socket.alert_read(false);
    EXPECT_FALSE(protocol.ends_cleanly(peer_end())) << "a TLS end with no close_notify and no error was taken for a clean one";
    EXPECT_EQ(protocol.cut_by(peer_end()), "HTTP/1.1 response cut: the TLS connection ended without the server's close_notify");
}

// Whichever way the qb-io lot tells that end: an error on the event cuts the body even where the TLS session says the
// alert was read -- the error is the connection's own word.
TEST(Http1CleanEnd, OverTlsAnErrorCutsTheBodyWhateverTheSessionSays) {
    FakeIO<TlsSocket>                             io;
    qb::protocol::http::client<FakeIO<TlsSocket>> protocol(io);
    ASSERT_NE(io.socket.ssl_handle(), nullptr);
    http1_clean_end_test::read_a_close_delimited_head(io, protocol);
    for (const bool read : {true, false}) {
        io.socket.alert_read(read);
        EXPECT_FALSE(protocol.ends_cleanly(peer_end(reset()))) << "alert read: " << read;
        EXPECT_FALSE(protocol.ends_cleanly(peer_end(reset()), true)) << "alert read: " << read << ", the opt-out on";
        EXPECT_EQ(protocol.cut_by(peer_end(reset())), "HTTP/1.1 response cut by a connection error: " + reset().message());
    }
}

// The opt-out gives up the TLS arm alone: a TLS end with no close_notify and no error ends the body as a FIN does.
TEST(Http1CleanEnd, TheOptOutAcceptsATlsEndWithoutTheAlertAndNothingElse) {
    FakeIO<TlsSocket>                             io;
    qb::protocol::http::client<FakeIO<TlsSocket>> protocol(io);
    ASSERT_NE(io.socket.ssl_handle(), nullptr);
    http1_clean_end_test::read_a_close_delimited_head(io, protocol);
    io.socket.alert_read(false);
    EXPECT_FALSE(protocol.ends_cleanly(peer_end(), false));
    EXPECT_TRUE(protocol.ends_cleanly(peer_end(), true));
    EXPECT_EQ(protocol.cut_by(peer_end(), true), "") << "the opt-out names no cut for the missing alert";
    qb::io::async::event::disconnected own;
    own.reason = 1;
    EXPECT_FALSE(protocol.ends_cleanly(own, true)) << "this side's own end is no peer's end, the opt-out on or not";
    protocol.flush_eof();
    ASSERT_EQ(io.response_count, 1);
    EXPECT_EQ(io.last_response->body().as<std::string>(), "first-half;");
}

// Once qb-io tells that end with its own error (the qb-io lot of Huly QB-1284), the rule holds the same: the truncation
// cuts the body by default, and the opt-out tolerates that one error -- no other.
TEST(Http1CleanEnd, ATruncationQbIoTellsAsAnErrorIsACutThatTheOptOutAloneTolerates) {
    FakeIO<TlsSocket>                             io;
    qb::protocol::http::client<FakeIO<TlsSocket>> protocol(io);
    ASSERT_NE(io.socket.ssl_handle(), nullptr);
    http1_clean_end_test::read_a_close_delimited_head(io, protocol);
    io.socket.alert_read(false);
    const auto truncation = peer_end(http1_clean_end_test::truncated());
    EXPECT_FALSE(protocol.ends_cleanly(truncation));
    EXPECT_EQ(protocol.cut_by(truncation), "HTTP/1.1 response cut: the TLS connection ended without the server's close_notify");
    EXPECT_TRUE(protocol.ends_cleanly(truncation, true)) << "the opt-out does not tolerate the truncation qb-io tells as an error";
    EXPECT_EQ(protocol.cut_by(truncation, true), "");
    EXPECT_FALSE(protocol.ends_cleanly(peer_end(reset()), true)) << "the opt-out tolerated an error that is no truncation";
}
#endif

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
    for (int value = 1; value <= static_cast<int>(qb::http::client_errc::protocol); ++value)
        EXPECT_NE(qb::http::client_category().message(value), "unknown HTTP client error") << value;
    qb::http::Response copy = response;
    EXPECT_EQ(copy.failure, qb::http::client_errc::timeout) << "a copy keeps it";
    response.reset();
    EXPECT_FALSE(response.failure) << "reset() keeps the failure";
}
