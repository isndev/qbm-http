/**
 * @file qbm/http/tests/system/http2/http2-client-failure.cpp
 * @brief What `Response::failure` says on each response the HTTP/2 client makes itself, read site by site (Huly QB-1284).
 *
 * A response the client makes -- instead of receiving it from a server -- carries the failure it was made for, as on
 * HTTP/1.1: the error qb-io told for the connection, or a `qb::http::client_errc`. HTTP/2 adds what a stream or a GOAWAY
 * says: the server's RST_STREAM(REFUSED_STREAM) and a stream above a GOAWAY's last identifier are `not_processed` --
 * safe to send again --, any other reset of the server's `stream_reset`; the client's own reset of a response it refuses
 * is `body_limit` or `protocol`. Statuses are the client's as they were.
 *
 * A TLS peer on its own thread (ALPN h2) answers the client's preface with an empty SETTINGS, reads what the client
 * writes -- its HEADERS and its acknowledgement of that SETTINGS, before anything that ends a stream or the connection --
 * and runs the case's script; the test's thread drives the client's loop until it answers.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <vector>

#include <gtest/gtest.h>

#include <qb/io/async.h>
#include <qb/io/async/coroutine.h>
#include <qb/io/system/sys__socket.h>
#include <qb/io/tcp/listener.h>
#include <qb/io/tcp/ssl/error.h>
#include <qb/io/tcp/ssl/listener.h>
#include <qb/io/tcp/socket.h>
#include <qb/io/tcp/ssl/socket.h>
#include <qbm/http/http.h>

#include "../../shared/closure_end.h"
#include "../../shared/closure_end_places.h"
#include "../../shared/loopback_server.h"
#include "../../shared/ssl_test_resource.h"
#include "../../shared/tls_closing_peer.h"

#if !defined(_WIN32)
#include <sys/socket.h>
#endif

using namespace std::chrono_literals;

namespace http2_client_failure_test {

/// The system's resolver keeps a descriptor of its own from its first use (macOS: its connection to mDNSResponder): made
/// at the binary's start, so that no case's census meets it as a descriptor the case left (Huly QB-1284).
inline const bool resolver_used_once = [] {
    static_cast<void>(qb::io::tcp::resolve_endpoints(AF_INET, std::string(70, 'b') + ".com", 443));
    return true;
}();

using steady = std::chrono::steady_clock;

/// Pumps the thread's loop until @p done holds, for @p budget at most -- which only a hang reaches -- and for twenty turns
/// at least: a thread held off its CPU past the budget still runs them.
template <typename Pred>
[[nodiscard]] bool
pump_until(Pred &&done, std::chrono::milliseconds const budget = 30s) {
    const auto deadline = steady::now() + budget;
    for (int turns = 0; !done(); ++turns) {
        if (turns >= 20 && steady::now() >= deadline)
            return false;
        qb::io::async::run(EVRUN_NOWAIT);
    }
    return true;
}

/// What the client handed the application.
struct Outcome {
    int             count  = 0;
    int             status = 0;
    std::string     body;
    std::error_code failure; ///< `Response::failure`

    void
    take(qb::http::Response &&answer) {
        ++count;
        status  = answer.status().code();
        body    = answer.body().template as<std::string>();
        failure = answer.failure;
    }

    [[nodiscard]] std::string
    text() const {
        return std::to_string(count) + " answer(s), status " + std::to_string(status) + ", body \"" + body.substr(0, 200) + "\", failure "
               + (failure ? std::string(failure.category().name()) + ":" + std::to_string(failure.value()) : std::string("none"));
    }
};

/// One frame the client wrote.
struct Frame {
    std::uint8_t  type   = 0;
    std::uint8_t  flags  = 0;
    std::uint32_t stream = 0;
};

constexpr std::uint8_t HEADERS = 0x1, RST_STREAM = 0x3, SETTINGS = 0x4, PING = 0x6, GOAWAY = 0x7, DATA = 0x0;
constexpr std::uint8_t END_STREAM = 0x1, END_HEADERS = 0x4, ACK = 0x1;

/// The peer's side of one connection, as a script sees it.
class Conn {
public:
    Conn(qb::io::tcp::ssl::socket &socket, std::atomic<bool> &release, steady::time_point deadline, std::atomic<bool> *acked_signal = nullptr)
        : _socket(socket)
        , _release(release)
        , _deadline(deadline)
        , _acked_signal(acked_signal) {}

    /// Reads what the client writes until its acknowledgement of the peer's SETTINGS has arrived: from then on the client
    /// has applied them -- the frame is acknowledged once applied whole --, which the test reads as Peer::acked.
    bool
    until_acked() {
        while (!acked() && !_release && steady::now() < _deadline) {
            if (!read_some())
                std::this_thread::sleep_for(1ms);
        }
        return acked();
    }

    /// Reads what the client writes until it has acknowledged @p count SETTINGS frames of the peer's: the last one applied.
    bool
    until_acks(std::size_t const count) {
        while (acks() < count && !_release && steady::now() < _deadline) {
            if (!read_some())
                std::this_thread::sleep_for(1ms);
        }
        return acks() >= count;
    }

    /// Reads what the client writes until it has written @p count HEADERS frames, its acknowledgement or not.
    bool
    until_only_headers(std::size_t const count) {
        while (headers() < count && !_release && steady::now() < _deadline) {
            if (!read_some())
                std::this_thread::sleep_for(1ms);
        }
        return headers() >= count;
    }

    /// Reads what the client wrote until @p count HEADERS frames and its acknowledgement of the peer's SETTINGS have
    /// arrived: everything it writes before an answer, read: the client's write never meets the peer's end.
    bool
    until_headers(std::size_t const count = 1) {
        while (!(headers() >= count && acked()) && !_release && steady::now() < _deadline) {
            if (!read_some())
                std::this_thread::sleep_for(1ms);
        }
        return headers() >= count && acked();
    }

    /// Reads what the client writes until a DATA frame of its has arrived whole.
    bool
    until_data() {
        while (count(DATA) == 0 && !_release && steady::now() < _deadline) {
            if (!read_some())
                std::this_thread::sleep_for(1ms);
        }
        return count(DATA) > 0;
    }

    /// Reads what the client writes until it has opened @p streams, for 30 seconds at most.
    bool
    until_opened(std::size_t const streams) {
        for (const auto until = steady::now() + 30s; opened().size() < streams && !_release && steady::now() < until;) {
            if (!read_some())
                std::this_thread::sleep_for(1ms);
        }
        return opened().size() >= streams;
    }

    /// The HEADERS frames the client wrote on @p stream: its head, then its trailer block if one left.
    [[nodiscard]] std::size_t
    blocks_of(std::uint32_t const stream) const {
        std::size_t n = 0;
        for (auto const &frame : _frames)
            n += frame.type == HEADERS && frame.stream == stream ? 1 : 0;
        return n;
    }

    /// The streams the client opened so far: the distinct streams of its HEADERS frames (a trailer block is a HEADERS
    /// frame of a stream already open).
    [[nodiscard]] std::vector<std::uint32_t>
    opened() const {
        std::vector<std::uint32_t> streams;
        for (auto const &frame : _frames)
            if (frame.type == HEADERS && std::find(streams.begin(), streams.end(), frame.stream) == streams.end())
                streams.push_back(frame.stream);
        return streams;
    }

    /// The stream of the @p index-th HEADERS frame the client wrote.
    [[nodiscard]] std::uint32_t
    stream(std::size_t const index = 0) const {
        std::size_t seen = 0;
        for (auto const &frame : _frames)
            if (frame.type == HEADERS && seen++ == index)
                return frame.stream;
        return 0;
    }

    void
    frame(std::uint8_t const type, std::uint8_t const flags, std::uint32_t const stream, std::string_view const payload) {
        std::string bytes;
        bytes.push_back(static_cast<char>((payload.size() >> 16) & 0xFF));
        bytes.push_back(static_cast<char>((payload.size() >> 8) & 0xFF));
        bytes.push_back(static_cast<char>(payload.size() & 0xFF));
        bytes.push_back(static_cast<char>(type));
        bytes.push_back(static_cast<char>(flags));
        bytes += be32(stream & 0x7FFFFFFFu);
        bytes += payload;
        write(bytes);
    }

    void
    rst_stream(std::uint32_t const stream, std::uint32_t const code) {
        frame(RST_STREAM, 0, stream, be32(code));
    }

    void
    goaway(std::uint32_t const last_stream, std::uint32_t const code) {
        frame(GOAWAY, 0, 0, be32(last_stream) + be32(code) + "bye");
    }

    /// The response head `:status: 200` (HPACK static table, index 8).
    void
    ok_head(std::uint32_t const stream, bool const end_stream = false) {
        frame(HEADERS, static_cast<std::uint8_t>(END_HEADERS | (end_stream ? END_STREAM : 0)), stream, std::string_view("\x88", 1));
    }

    /// Ends the TCP connection with a reset.
    void
    reset() {
        struct linger hard{};
        hard.l_onoff  = 1;
        hard.l_linger = 0;
        static_cast<void>(_socket.set_optval(SOL_SOCKET, SO_LINGER, hard));
        _socket.close(QB_SD_NONE);
    }

    /// Ends the TLS stream with no close_notify, then the TCP connection with a FIN.
    void
    truncate() {
        _socket.quiet_shutdown();
        static_cast<void>(_socket.disconnect());
    }

    /// Ends the connection cleanly: the TLS close_notify, then the FIN -- an end qb-io tells with no error.
    void
    end() {
        static_cast<void>(_socket.close_notify());
        static_cast<void>(_socket.disconnect());
    }

    /// Reads what the client writes until it ends the connection.
    void
    hold() {
        while (!_release && steady::now() < _deadline) {
            char       buffer[4096];
            const auto n = ::recv(_socket.native_handle(), buffer, static_cast<int>(sizeof(buffer)), 0);
            if (n == 0)
                return;
            if (n < 0) {
                if (!qb::io::socket::not_recv_error(qb::io::socket::get_last_errno()))
                    return;
                std::this_thread::sleep_for(1ms);
            }
        }
    }

    /// Reads what the client writes for @p span -- a while for a frame that must not come --, then says how many
    /// HEADERS frames it has written.
    std::size_t
    read_for(std::chrono::milliseconds const span) {
        const auto end = steady::now() + span;
        while (steady::now() < end && !_release) {
            if (!read_some())
                std::this_thread::sleep_for(1ms);
        }
        return headers();
    }

    /// read_for(@p span), then a PING, and what the client writes until it has answered it: a HEADERS frame of a turn the
    /// client took before is counted, however late its thread ran. The peer's SETTINGS have been sent.
    std::size_t
    read_past_a_ping(std::chrono::milliseconds const span) {
        static_cast<void>(read_for(span));
        frame(PING, 0, 0, "a-while.");
        ++_pings;
        while (answered_pings() < _pings && !_release && steady::now() < _deadline) {
            if (!read_some())
                std::this_thread::sleep_for(1ms);
        }
        return headers();
    }

    /// The frames of @p type the client has written so far.
    [[nodiscard]] std::size_t
    count(std::uint8_t const type) const {
        std::size_t n = 0;
        for (auto const &frame : _frames)
            n += frame.type == type ? 1 : 0;
        return n;
    }

    /// The payload of a SETTINGS frame that sets SETTINGS_MAX_CONCURRENT_STREAMS to @p limit.
    [[nodiscard]] static std::string
    stream_limit(std::uint32_t const limit) {
        return std::string("\x00\x03", 2) + be32(limit);
    }

private:
    [[nodiscard]] static std::string
    be32(std::uint32_t const value) {
        std::string bytes;
        for (int shift = 24; shift >= 0; shift -= 8)
            bytes.push_back(static_cast<char>((value >> shift) & 0xFF));
        return bytes;
    }

    [[nodiscard]] std::size_t
    headers() const {
        std::size_t count = 0;
        for (auto const &frame : _frames)
            count += frame.type == HEADERS ? 1 : 0;
        return count;
    }

    [[nodiscard]] std::size_t
    answered_pings() const {
        std::size_t n = 0;
        for (auto const &frame : _frames)
            n += frame.type == PING && (frame.flags & ACK) != 0 ? 1 : 0;
        return n;
    }

    [[nodiscard]] bool
    acked() const {
        return acks() > 0;
    }

    [[nodiscard]] std::size_t
    acks() const {
        std::size_t n = 0;
        for (auto const &frame : _frames)
            n += frame.type == SETTINGS && (frame.flags & ACK) != 0 ? 1 : 0;
        return n;
    }

    bool
    read_some() {
        char      buffer[4096];
        const int n = _socket.read(buffer, sizeof(buffer));
        if (n <= 0)
            return false;
        _input.append(buffer, static_cast<std::size_t>(n));
        constexpr std::size_t preface = 24;
        while (_input.size() >= preface + _parsed + 9) {
            const std::size_t at     = preface + _parsed;
            const auto        length = (std::size_t{static_cast<unsigned char>(_input[at])} << 16)
                                       | (std::size_t{static_cast<unsigned char>(_input[at + 1])} << 8)
                                       | std::size_t{static_cast<unsigned char>(_input[at + 2])};
            if (_input.size() < at + 9 + length)
                break;
            Frame frame;
            frame.type   = static_cast<std::uint8_t>(_input[at + 3]);
            frame.flags  = static_cast<std::uint8_t>(_input[at + 4]);
            frame.stream = (std::uint32_t{static_cast<unsigned char>(_input[at + 5])} << 24 & 0x7F000000u)
                           | (std::uint32_t{static_cast<unsigned char>(_input[at + 6])} << 16)
                           | (std::uint32_t{static_cast<unsigned char>(_input[at + 7])} << 8)
                           | std::uint32_t{static_cast<unsigned char>(_input[at + 8])};
            _frames.push_back(frame);
            _parsed += 9 + length;
            if (_acked_signal && frame.type == SETTINGS && (frame.flags & ACK) != 0)
                *_acked_signal = true;
        }
        return true;
    }

    void
    write(std::string_view const bytes) {
        for (std::size_t sent = 0; sent < bytes.size() && !_release && steady::now() < _deadline;) {
            const int n = _socket.write(bytes.data() + sent, bytes.size() - sent);
            if (n > 0)
                sent += static_cast<std::size_t>(n);
            else
                std::this_thread::sleep_for(1ms);
        }
    }

    qb::io::tcp::ssl::socket &_socket;
    std::atomic<bool>        &_release;
    steady::time_point        _deadline;
    std::string               _input;
    std::size_t               _parsed = 0;
    std::vector<Frame>        _frames;
    std::size_t               _pings        = 0;
    std::atomic<bool>        *_acked_signal = nullptr; ///< set once the client acknowledged the peer's SETTINGS
};

/// A TLS peer, ALPN h2, on its own thread: one connection, the client's preface answered with an empty SETTINGS, then
/// @p script -- or one connection per script, in turn.
class Peer {
public:
    using Script = std::function<void(Conn &conn)>;

    /// @p settings: the payload of the peer's first SETTINGS (empty by default), or none: the script sends its own, when
    /// it chooses -- what the client does before it has them is what the script reads; @p alpn: what its TLS handshake
    /// offers.
    explicit Peer(Script script, std::optional<std::string> settings = std::string{}, std::vector<std::string> alpn = {"h2"})
        : Peer(std::vector<Script>{std::move(script)}, std::move(settings), std::move(alpn)) {}

    explicit Peer(std::vector<Script> scripts, std::optional<std::string> settings = std::string{}, std::vector<std::string> alpn = {"h2"})
        : _scripts(std::move(scripts))
        , _settings(std::move(settings)) {
        _listener.init(qb::io::ssl::Context::server(qb::http::test::ssl_cert_path(), qb::http::test::ssl_key_path()).alpn(std::move(alpn)));
        if (_listener.listen_v4(0, "127.0.0.1") != 0 || _listener.set_nonblocking(true) != 0)
            return;
        port    = _listener.local_endpoint().port();
        _thread = std::thread([this] { serve(); });
    }

    ~Peer() {
        release = true;
        if (_thread.joinable())
            _thread.join();
    }

    Peer(Peer const &)            = delete;
    Peer &operator=(Peer const &) = delete;

    [[nodiscard]] std::string
    url(std::string const &path = "/f") const {
        return "https://127.0.0.1:" + std::to_string(port) + path;
    }

    std::uint16_t     port = 0;
    std::atomic<bool> release{false};
    std::atomic<bool> answered{false}; ///< the last script ran to its end
    std::atomic<bool> acked{false};    ///< the client acknowledged the peer's SETTINGS: it has applied them (Huly QB-1284)

private:
    void
    serve() {
        const auto deadline = steady::now() + 90s;
        for (std::size_t next = 0; next < _scripts.size() && !release && steady::now() < deadline;) {
            qb::io::tcp::ssl::socket socket;
            if (_listener.accept(socket) != 0 || !socket.is_open()) {
                std::this_thread::sleep_for(1ms);
                continue;
            }
            static_cast<void>(socket.set_nonblocking(true));
            while (!socket.handshake_complete() && !release && steady::now() < deadline) {
                if (socket.do_handshake() < 0)
                    return;
                if (!socket.handshake_complete())
                    std::this_thread::sleep_for(1ms);
            }
            acked = false;
            Conn conn{socket, release, deadline, &acked};
            if (_settings)
                conn.frame(SETTINGS, 0, 0, *_settings);
            _scripts[next++](conn);
            answered = next == _scripts.size();
        }
    }

    std::vector<Script>        _scripts;
    std::optional<std::string> _settings;
    qb::io::tcp::ssl::listener _listener;
    std::thread                _thread; // last: started once every member it reads is built
};

/// One request to @p peer on a client @p prepare configures; the client's destructor ends the connection.
inline Outcome
fetch(Peer &peer, std::function<void(qb::http2::Client &)> const &prepare = {}) {
    Outcome outcome;
    {
        auto client = qb::http2::make_client(peer.url());
        client->set_verify_peer(false); // the test's self-signed identity
        client->set_request_timeout(30s);
        if (prepare)
            prepare(*client);
        EXPECT_TRUE(client->push_request(qb::http::Request{qb::io::uri{peer.url()}},
                                         [&outcome](qb::http::Response response) { outcome.take(std::move(response)); }));
        EXPECT_TRUE(pump_until([&] { return outcome.count > 0; })) << "the client never answered";
    }
    static_cast<void>(pump_until([] { return false; }, 30ms));
    return outcome;
}

/// Two requests on a client of one stream at a time: the first in flight, the second queued behind it.
struct Two {
    Outcome first, second;
};

/// A port nothing listens on: 1 (tcpmux), refused at once on the loopback. One a listener gave back may be another
/// process's by the time it is used.
[[nodiscard]] constexpr std::uint16_t
closed_port() {
    return 1;
}

} // namespace http2_client_failure_test

using http2_client_failure_test::Conn;
using http2_client_failure_test::Peer;
using qb::http::client_errc;

class Http2ClientFailure : public ::testing::Test {
protected:
    void
    SetUp() override {
        ASSERT_TRUE(qb::http::test::certs_available());
        qb::io::async::init();
    }
};

// ------------------------------------------------------------------------------------------------- what a stream says
// The server's RST_STREAM(REFUSED_STREAM): it processed none of the request (RFC 9113 §8.7) -- `not_processed`, 502.
TEST_F(Http2ClientFailure, AStreamTheServerRefusedFailsNotProcessed) {
    Peer       peer{[](Conn &conn) {
        if (conn.until_headers())
            conn.rst_stream(conn.stream(), 0x7);
        conn.hold();
    }};
    const auto outcome = http2_client_failure_test::fetch(peer);
    EXPECT_EQ(outcome.status, 502) << outcome.text();
    EXPECT_EQ(outcome.failure, client_errc::not_processed) << outcome.text();
    EXPECT_NE(outcome.body.find("REFUSED_STREAM"), std::string::npos) << "the code is not named: " << outcome.text();
}

// RST_STREAM(REFUSED_STREAM) on a stream on which a response had begun -- a final head, alone or with part of a body,
// or an interim one --: the server contradicts itself, and the client claims nothing about processing --
// `stream_reset`, 502, the code named, not safe to send again. `not_processed` is for a stream on which nothing of a
// response arrived (above).
TEST_F(Http2ClientFailure, AStreamRefusedAfterItsResponseBeganFailsStreamResetNamingTheCode) {
    for (const int shape : {0, 1, 2}) {
        SCOPED_TRACE(shape == 0   ? "HEADERS(200) and DATA, then REFUSED_STREAM"
                     : shape == 1 ? "HEADERS(200) alone, then REFUSED_STREAM"
                                  : "HEADERS(100), an interim head, then REFUSED_STREAM");
        Peer       peer{[shape](Conn &conn) {
            if (conn.until_headers()) {
                if (shape == 2) // :status 100 -- a literal without indexing, name index 8 (:status), value "100"
                    conn.frame(http2_client_failure_test::HEADERS, http2_client_failure_test::END_HEADERS, conn.stream(),
                               std::string_view("\x08\x03"
                                                "100",
                                                5));
                else
                    conn.ok_head(conn.stream()); // HEADERS(:status 200), no END_STREAM
                if (shape == 0)
                    conn.frame(http2_client_failure_test::DATA, 0, conn.stream(), "half"); // part of a body, no END_STREAM
                conn.rst_stream(conn.stream(), 0x7);                                       // REFUSED_STREAM
            }
            conn.hold();
        }};
        const auto outcome = http2_client_failure_test::fetch(peer, [](qb::http2::Client &client) { client.set_auto_reconnect(false); });
        EXPECT_EQ(outcome.count, 1) << outcome.text();
        EXPECT_EQ(outcome.status, 502) << outcome.text();
        EXPECT_EQ(outcome.failure, client_errc::stream_reset) << outcome.text();
        EXPECT_FALSE(qb::http::safe_to_send_again(outcome.failure)) << outcome.text();
        EXPECT_NE(outcome.body.find("REFUSED_STREAM"), std::string::npos) << "the code is not named: " << outcome.text();
    }
}

// The server's RST_STREAM with any other code: the request may have been processed -- `stream_reset`, 502, the code named.
TEST_F(Http2ClientFailure, AStreamTheServerResetFailsStreamResetNamingTheCode) {
    Peer       peer{[](Conn &conn) {
        if (conn.until_headers())
            conn.rst_stream(conn.stream(), 0x2);
        conn.hold();
    }};
    const auto outcome = http2_client_failure_test::fetch(peer);
    EXPECT_EQ(outcome.status, 502) << outcome.text();
    EXPECT_EQ(outcome.failure, client_errc::stream_reset) << outcome.text();
    EXPECT_NE(outcome.body.find("INTERNAL_ERROR"), std::string::npos) << "the code is not named: " << outcome.text();
}

// A response head the client refuses -- a request pseudo-header in a response -- is the client's own reset: `protocol`, 502.
TEST_F(Http2ClientFailure, AResponseHeadTheClientRefusesFailsProtocol) {
    Peer       peer{[](Conn &conn) {
        if (conn.until_headers())
            conn.frame(http2_client_failure_test::HEADERS, http2_client_failure_test::END_HEADERS | http2_client_failure_test::END_STREAM,
                       conn.stream(), std::string_view("\x84", 1)); // `:path: /`
        conn.hold();
    }};
    const auto outcome = http2_client_failure_test::fetch(peer);
    EXPECT_EQ(outcome.status, 502) << outcome.text();
    EXPECT_EQ(outcome.failure, client_errc::protocol) << outcome.text();
}

// A body past the client's limit is the client's own reset: `body_limit`, 502.
TEST_F(Http2ClientFailure, ABodyPastTheClientsLimitFailsBodyLimit) {
    Peer       peer{[](Conn &conn) {
        if (conn.until_headers()) {
            conn.ok_head(conn.stream());
            conn.frame(http2_client_failure_test::DATA, 0, conn.stream(), std::string(64, 'b'));
        }
        conn.hold();
    }};
    const auto outcome = http2_client_failure_test::fetch(peer, [](qb::http2::Client &client) { client.set_max_body_size(16); });
    EXPECT_EQ(outcome.status, 502) << outcome.text();
    EXPECT_EQ(outcome.failure, client_errc::body_limit) << outcome.text();
}

// A complete response is delivered whatever happens to its stream afterwards: RST_STREAM(NO_ERROR) after END_STREAM
// (RFC 9113 §8.1) leaves it a 200 the server sent, with no failure (a pin: what was delivered whole stays so).
TEST_F(Http2ClientFailure, ACompleteResponseIsDeliveredWhateverResetsItsStreamAfterwards) {
    Peer       peer{[](Conn &conn) {
        if (conn.until_headers()) {
            conn.ok_head(conn.stream());
            conn.frame(http2_client_failure_test::DATA, http2_client_failure_test::END_STREAM, conn.stream(), "ok");
            conn.rst_stream(conn.stream(), 0x0);
        }
        conn.hold();
    }};
    const auto outcome = http2_client_failure_test::fetch(peer);
    EXPECT_EQ(outcome.status, 200) << outcome.text();
    EXPECT_EQ(outcome.body, "ok") << outcome.text();
    EXPECT_FALSE(outcome.failure) << outcome.text();
}

// ------------------------------------------------------------------------------------------------ what a GOAWAY says
// A GOAWAY(NO_ERROR) whose last stream identifier is below the request's: the server processed none of it (RFC 9113
// §6.8) -- `not_processed`, 503.
TEST_F(Http2ClientFailure, AStreamAboveAGracefulGoawaysLastIdentifierFailsNotProcessed) {
    Peer       peer{[](Conn &conn) {
        if (conn.until_headers())
            conn.goaway(0, 0x0);
        conn.hold();
    }};
    const auto outcome = http2_client_failure_test::fetch(peer, [](qb::http2::Client &client) { client.set_auto_reconnect(false); });
    EXPECT_EQ(outcome.status, 503) << outcome.text();
    EXPECT_EQ(outcome.failure, client_errc::not_processed) << outcome.text();
}

// A GOAWAY carrying an error: a stream above its last identifier was not processed (`not_processed`); one at or below
// may have been, and ends with the connection -- `connection_closed`, 503, the GOAWAY's code named (Huly QB-1284).
TEST_F(Http2ClientFailure, AGoawayCarryingAnErrorFailsWhatItDidNotProcessNotProcessedAndTheRestConnectionClosed) {
    for (const std::uint32_t last : {0u, 1u}) {
        Peer       peer{[last](Conn &conn) {
            if (conn.until_headers())
                conn.goaway(last == 0 ? 0 : conn.stream(), 0x1);
            conn.hold();
        }};
        const auto outcome = http2_client_failure_test::fetch(peer, [](qb::http2::Client &client) { client.set_auto_reconnect(false); });
        EXPECT_EQ(outcome.status, 503) << "last " << last << ": " << outcome.text();
        EXPECT_EQ(outcome.failure, last == 0 ? client_errc::not_processed : client_errc::connection_closed)
            << "last " << last << ": " << outcome.text();
        EXPECT_NE(outcome.body.find("PROTOCOL_ERROR"), std::string::npos) << "last " << last << ", the code is not named: " << outcome.text();
    }
}

// A response BEGUN on a stream -- HEADERS, part of a body, no END_STREAM -- that a GOAWAY then places above its last
// identifier is never delivered as complete: 3.3.0 handed it over as a 200 with the octets so far and no failure. The
// server contradicts itself (it began answering what it says it did not process): the client claims nothing --
// `connection_closed`, 503, the text naming the GOAWAY and that a response had begun. For NO_ERROR and for an error,
// and the twin whose response declares a content-length its octets fall short of (Huly QB-1284).
TEST_F(Http2ClientFailure, AResponseBegunOnAStreamAGoawayPlacesAboveItsIdentifierFailsConnectionClosed) {
    for (const bool declared : {false, true}) {
        for (const std::uint32_t code : {0x0u, 0x2u}) {
            SCOPED_TRACE(std::string(declared ? "content-length 10" : "no length") + ", GOAWAY code " + std::to_string(code));
            Peer       peer{[code, declared](Conn &conn) {
                if (conn.until_headers()) {
                    if (declared) // :status 200 (static index 8), content-length (static index 28, literal, indexed): 10
                        conn.frame(http2_client_failure_test::HEADERS, http2_client_failure_test::END_HEADERS, conn.stream(),
                                   std::string("\x88\x5c\x02"
                                               "10",
                                               5));
                    else
                        conn.ok_head(conn.stream());                                       // no END_STREAM
                    conn.frame(http2_client_failure_test::DATA, 0, conn.stream(), "half"); // part of a body, no END_STREAM
                    conn.goaway(0, code);                                                  // "I processed no stream above 0"
                }
                conn.hold();
            }};
            const auto outcome = http2_client_failure_test::fetch(peer, [](qb::http2::Client &client) { client.set_auto_reconnect(false); });
            EXPECT_EQ(outcome.count, 1) << outcome.text();
            EXPECT_EQ(outcome.status, 503) << outcome.text();
            EXPECT_EQ(outcome.failure, client_errc::connection_closed) << outcome.text();
            EXPECT_NE(outcome.body.find("GOAWAY"), std::string::npos) << outcome.text();
            EXPECT_NE(outcome.body.find("a response had begun"), std::string::npos) << outcome.text();
        }
    }
}

// A connection error of the server's the client finds -- a DATA frame on stream 0 (RFC 9113 §6.1) -- ends the
// connection with the client's own GOAWAY: what was in flight fails `protocol`, 503.
TEST_F(Http2ClientFailure, AConnectionTheClientEndsForAnErrorOfTheServersFailsProtocol) {
    Peer       peer{[](Conn &conn) {
        if (conn.until_headers())
            conn.frame(http2_client_failure_test::DATA, 0, 0, "x");
        conn.hold();
    }};
    const auto outcome = http2_client_failure_test::fetch(peer, [](qb::http2::Client &client) { client.set_auto_reconnect(false); });
    EXPECT_EQ(outcome.status, 503) << outcome.text();
    EXPECT_EQ(outcome.failure, client_errc::protocol) << outcome.text();
}

// ------------------------------------------------------------------------------------- what the connection's end says
// A connection the server reset under a request in flight: the system's error, 503; one it ended without close_notify:
// `stream_truncated`.
TEST_F(Http2ClientFailure, ARequestInFlightFailsWithTheErrorItsConnectionEndedWith) {
    for (const bool reset : {true, false}) {
        Peer       peer{[reset](Conn &conn) {
            if (conn.until_headers()) {
                if (reset)
                    conn.reset();
                else
                    conn.truncate();
            }
        }};
        const auto outcome = http2_client_failure_test::fetch(peer, [](qb::http2::Client &client) { client.set_auto_reconnect(false); });
        EXPECT_EQ(outcome.status, 503) << outcome.text();
        if (reset) {
            EXPECT_EQ(outcome.failure, std::errc::connection_reset) << outcome.text();
        } else {
            EXPECT_EQ(outcome.failure, qb::io::ssl::error::stream_truncated) << outcome.text();
        }
    }
}

// The application's disconnect(): the request in flight fails `connection_closed`, the one queued behind it -- never
// written -- `unavailable`, both 503; a batch answers each member with its own (Huly QB-1284).
TEST_F(Http2ClientFailure, TheApplicationsDisconnectFailsInFlightConnectionClosedAndQueuedUnavailable) {
    std::atomic<bool>                  read{false};
    Peer                               peer{[&read](Conn &conn) {
        read = conn.until_headers();
        conn.hold();
    }};
    http2_client_failure_test::Outcome in_flight, queued;
    {
        auto client = qb::http2::make_client(peer.url());
        client->set_verify_peer(false);
        client->set_max_concurrent_streams(1); // the second request waits behind the first
        client->set_auto_reconnect(false);
        EXPECT_TRUE(client->push_request(qb::http::Request{qb::io::uri{peer.url("/first")}},
                                         [&in_flight](qb::http::Response response) { in_flight.take(std::move(response)); }));
        EXPECT_TRUE(client->push_request(qb::http::Request{qb::io::uri{peer.url("/second")}},
                                         [&queued](qb::http::Response response) { queued.take(std::move(response)); }));
        ASSERT_TRUE(http2_client_failure_test::pump_until([&] { return read.load(); })) << "the peer never read the first request";
        client->disconnect();
        EXPECT_TRUE(http2_client_failure_test::pump_until([&] { return in_flight.count > 0 && queued.count > 0; }));
    }
    static_cast<void>(http2_client_failure_test::pump_until([] { return false; }, 30ms));
    EXPECT_EQ(in_flight.status, 503) << in_flight.text();
    EXPECT_EQ(in_flight.failure, client_errc::connection_closed) << "in flight: " << in_flight.text();
    EXPECT_EQ(queued.status, 503) << queued.text();
    EXPECT_EQ(queued.failure, client_errc::unavailable) << "queued: " << queued.text();
}

TEST_F(Http2ClientFailure, ABatchTheConnectionsEndCutAnswersEachMemberWithItsOwnFailure) {
    Peer                            peer{[](Conn &conn) {
        if (conn.until_headers())
            conn.reset();
    }};
    std::vector<qb::http::Response> responses;
    bool                            heard = false;
    {
        auto client = qb::http2::make_client(peer.url());
        client->set_verify_peer(false);
        client->set_max_concurrent_streams(1); // the second member waits behind the first
        client->set_auto_reconnect(false);
        std::vector<qb::http::Request> requests;
        requests.emplace_back(qb::io::uri{peer.url("/first")});
        requests.emplace_back(qb::io::uri{peer.url("/second")});
        EXPECT_TRUE(client->push_requests(std::move(requests), [&](std::vector<qb::http::Response> answers) {
            responses = std::move(answers);
            heard     = true;
        }));
        EXPECT_TRUE(http2_client_failure_test::pump_until([&] { return heard; })) << "the batch was never answered";
    }
    static_cast<void>(http2_client_failure_test::pump_until([] { return false; }, 30ms));
    ASSERT_EQ(responses.size(), 2u);
    EXPECT_EQ(responses[0].status().code(), 503);
    EXPECT_EQ(responses[0].failure, std::errc::connection_reset) << "the member in flight";
    EXPECT_EQ(responses[1].status().code(), 503);
    EXPECT_EQ(responses[1].failure, client_errc::unavailable) << "the member never written";
}

// ----------------------------------------------------------------------------------------------- the client's own
// A request's deadline in flight and in the queue: `timeout`, 408 both.
TEST_F(Http2ClientFailure, ADeadlineFailsTimeoutInFlightAndQueued) {
    Peer                               peer{[](Conn &conn) {
        static_cast<void>(conn.until_headers());
        conn.hold();
    }};
    http2_client_failure_test::Outcome in_flight, queued;
    {
        auto client = qb::http2::make_client(peer.url());
        client->set_verify_peer(false);
        client->set_max_concurrent_streams(1);
        bool up = false;
        EXPECT_TRUE(client->connect([&up](bool ok, std::string const &) { up = ok; }));
        ASSERT_TRUE(http2_client_failure_test::pump_until([&] { return up; })) << "the client never connected";
        client->set_request_timeout(300ms);
        EXPECT_TRUE(client->push_request(qb::http::Request{qb::io::uri{peer.url("/first")}},
                                         [&in_flight](qb::http::Response response) { in_flight.take(std::move(response)); }));
        EXPECT_TRUE(client->push_request(qb::http::Request{qb::io::uri{peer.url("/second")}},
                                         [&queued](qb::http::Response response) { queued.take(std::move(response)); }));
        EXPECT_TRUE(http2_client_failure_test::pump_until([&] { return in_flight.count > 0 && queued.count > 0; }));
    }
    static_cast<void>(http2_client_failure_test::pump_until([] { return false; }, 30ms));
    EXPECT_EQ(in_flight.status, 408) << in_flight.text();
    EXPECT_EQ(in_flight.failure, client_errc::timeout) << in_flight.text();
    EXPECT_EQ(in_flight.body, "Request timeout") << "it was not in flight";
    EXPECT_EQ(queued.status, 408) << queued.text();
    EXPECT_EQ(queued.failure, client_errc::timeout) << queued.text();
}

// A request the client refuses before writing it -- a scheme other than https -- is `refused`, 400.
TEST_F(Http2ClientFailure, ARequestTheClientCannotSendIsRefused) {
    http2_client_failure_test::Outcome outcome;
    {
        auto client = qb::http2::make_client("https://127.0.0.1:9");
        EXPECT_TRUE(client->push_request(qb::http::Request{qb::io::uri{"http://127.0.0.1:9/f"}},
                                         [&outcome](qb::http::Response response) { outcome.take(std::move(response)); }));
        EXPECT_TRUE(http2_client_failure_test::pump_until([&] { return outcome.count > 0; }));
    }
    static_cast<void>(http2_client_failure_test::pump_until([] { return false; }, 30ms));
    EXPECT_EQ(outcome.status, 400) << outcome.text();
    EXPECT_EQ(outcome.failure, client_errc::refused) << outcome.text();
}

// A connection that cannot be made: the request was never written -- `unavailable`, 503.
TEST_F(Http2ClientFailure, AConnectionThatCannotBeMadeFailsUnavailable) {
    const auto port = http2_client_failure_test::closed_port();
    ASSERT_NE(port, 0);
    http2_client_failure_test::Outcome outcome;
    {
        auto client = qb::http2::make_client("https://127.0.0.1:" + std::to_string(port));
        client->set_auto_reconnect(false);
        EXPECT_TRUE(client->push_request(qb::http::Request{qb::io::uri{"https://127.0.0.1:" + std::to_string(port) + "/f"}},
                                         [&outcome](qb::http::Response response) { outcome.take(std::move(response)); }));
        EXPECT_TRUE(http2_client_failure_test::pump_until([&] { return outcome.count > 0; }));
    }
    static_cast<void>(http2_client_failure_test::pump_until([] { return false; }, 30ms));
    EXPECT_EQ(outcome.status, 503) << outcome.text();
    EXPECT_EQ(outcome.failure, client_errc::unavailable) << outcome.text();
    EXPECT_NE(outcome.body.find(qb::http::test::refused_text()), std::string::npos) << "the system's refusal is not named: " << outcome.text();
}

// A connection whose TLS handshake the client refuses -- the server's self-signed identity fails verification -- never
// wrote the request: `unavailable`, 503, as every failed connect (Huly QB-1284), its cause named in the text, OpenSSL's
// reason "certificate verify failed" (qb-io's connector hands it on the never-open socket, `tls_failure()`).
TEST_F(Http2ClientFailure, AConnectionWhoseTlsHandshakeIsRefusedFailsUnavailableNamingTheHandshakesReason) {
    Peer       peer{[](Conn &conn) { conn.hold(); }};
    const auto outcome = http2_client_failure_test::fetch(peer, [](qb::http2::Client &client) {
        client.set_verify_peer(true);
        client.set_auto_reconnect(false);
    });
    EXPECT_EQ(outcome.status, 503) << outcome.text();
    EXPECT_EQ(outcome.failure, client_errc::unavailable) << outcome.text();
    EXPECT_NE(outcome.body.find("certificate verify failed"), std::string::npos) << "OpenSSL's reason is not named: " << outcome.text();
}

// A name the resolver refuses -- a label of 70 octets, past DNS's 63: no server is asked -- never connects: `unavailable`,
// 503, the text the resolver's own sentence, which qb-io hands the completion typed (Huly QB-1284).
TEST_F(Http2ClientFailure, ANameTheResolverRefusesFailsUnavailableInTheResolversWords) {
    const std::string name = std::string(70, 'b') + ".com";
    std::error_code   said;
    ASSERT_TRUE(qb::io::tcp::resolve_endpoints(AF_INET, name, 443, said).empty());
    ASSERT_TRUE(said) << "the resolver answered nothing";
    http2_client_failure_test::Outcome outcome;
    {
        auto client = qb::http2::make_client("https://" + name);
        client->set_auto_reconnect(false);
        EXPECT_TRUE(client->push_request(qb::http::Request{qb::io::uri{"https://" + name + "/f"}},
                                         [&outcome](qb::http::Response response) { outcome.take(std::move(response)); }));
        EXPECT_TRUE(http2_client_failure_test::pump_until([&] { return outcome.count > 0; }));
    }
    static_cast<void>(http2_client_failure_test::pump_until([] { return false; }, 30ms));
    EXPECT_EQ(outcome.status, 503) << outcome.text();
    EXPECT_EQ(outcome.failure, client_errc::unavailable) << outcome.text();
    EXPECT_NE(outcome.body.find(said.message()), std::string::npos) << "the resolver's sentence is not named: " << outcome.text();
}

// A push awaited on a client that is gone by the time it is awaited: never written -- `unavailable`, 503.
TEST_F(Http2ClientFailure, AnAwaitedPushOnAClientThatIsGoneFailsUnavailable) {
    auto client  = qb::http2::make_client("https://127.0.0.1:9");
    auto pending = client->push_request(qb::http::Request{qb::io::uri{"https://127.0.0.1:9/f"}});
    client.reset();
    http2_client_failure_test::Outcome outcome;
    bool                               done     = false;
    auto const                         scenario = [&]() -> qb::io::async::task<void> {
        auto response = co_await std::move(pending);
        outcome.take(std::move(response));
        done = true;
    };
    auto task = scenario();
    task.handle().resume();
    EXPECT_TRUE(http2_client_failure_test::pump_until([&] { return done; }));
    EXPECT_EQ(outcome.status, 503) << outcome.text();
    EXPECT_EQ(outcome.failure, client_errc::unavailable) << outcome.text();
}

// The client's pending limit reached: the request is refused unwritten -- `unavailable`, 503.
TEST_F(Http2ClientFailure, APushPastThePendingLimitFailsUnavailable) {
    Peer                                            peer{[](Conn &conn) {
        static_cast<void>(conn.until_headers());
        conn.hold();
    }};
    std::vector<http2_client_failure_test::Outcome> outcomes(3);
    {
        auto client = qb::http2::make_client(peer.url());
        client->set_verify_peer(false);
        client->set_max_concurrent_streams(1);
        client->set_max_pending_requests(1);
        for (std::size_t i = 0; i < outcomes.size(); ++i)
            static_cast<void>(client->push_request(qb::http::Request{qb::io::uri{peer.url("/" + std::to_string(i))}},
                                                   [&outcomes, i](qb::http::Response response) { outcomes[i].take(std::move(response)); }));
        EXPECT_TRUE(http2_client_failure_test::pump_until([&] { return outcomes[2].count > 0; })) << "the push past the limit was not answered";
    }
    static_cast<void>(http2_client_failure_test::pump_until([] { return false; }, 30ms));
    EXPECT_EQ(outcomes[2].status, 503) << outcomes[2].text();
    EXPECT_EQ(outcomes[2].failure, client_errc::unavailable) << outcomes[2].text();
}

// ------------------------------------------------------------------------------------- every site that sets a value
// One case per site the arm mutants found unread (Huly QB-1284): the rule from both sides -- what was never written reads
// `unavailable` (or `refused`, the client's own refusal), what was written never does.

// The client destroyed under a request in flight: that request fails `connection_closed` (it was written); the one
// queued behind it, never written, `unavailable`; a push its callback makes while the client is destroyed -- a single
// request and a batch -- is answered at once, `unavailable`, never queued.
TEST_F(Http2ClientFailure, TheClientsDestructionFailsWhatItWroteConnectionClosedAndAnswersAPushFromItsCallbacksUnavailable) {
    std::atomic<bool>                  read{false};
    Peer                               peer{[&read](Conn &conn) {
        read = conn.until_headers();
        conn.hold();
    }};
    http2_client_failure_test::Outcome in_flight, queued, pushed;
    std::vector<qb::http::Response>    batch;
    bool                               batch_heard = false;
    {
        auto        client = qb::http2::make_client(peer.url());
        auto *const raw    = client.get();
        client->set_verify_peer(false);
        client->set_max_concurrent_streams(1);
        client->set_auto_reconnect(false);
        EXPECT_TRUE(client->push_request(qb::http::Request{qb::io::uri{peer.url("/first")}}, [&, raw](qb::http::Response response) {
            in_flight.take(std::move(response));
            // under the destructor: answered here, unwritten
            static_cast<void>(raw->push_request(qb::http::Request{qb::io::uri{peer.url("/pushed")}},
                                                [&pushed](qb::http::Response answer) { pushed.take(std::move(answer)); }));
            std::vector<qb::http::Request> members;
            members.emplace_back(qb::io::uri{peer.url("/a")});
            members.emplace_back(qb::io::uri{peer.url("/b")});
            static_cast<void>(raw->push_requests(std::move(members), [&](std::vector<qb::http::Response> answers) {
                batch       = std::move(answers);
                batch_heard = true;
            }));
        }));
        EXPECT_TRUE(client->push_request(qb::http::Request{qb::io::uri{peer.url("/second")}},
                                         [&queued](qb::http::Response response) { queued.take(std::move(response)); }));
        ASSERT_TRUE(http2_client_failure_test::pump_until([&] { return read.load(); })) << "the peer never read the first request";
    } // the client's destruction
    static_cast<void>(http2_client_failure_test::pump_until([] { return false; }, 30ms));
    EXPECT_EQ(in_flight.status, 503) << in_flight.text();
    EXPECT_EQ(in_flight.failure, client_errc::connection_closed) << "in flight: " << in_flight.text();
    EXPECT_EQ(queued.failure, client_errc::unavailable) << "queued: " << queued.text();
    EXPECT_EQ(pushed.count, 1) << pushed.text();
    EXPECT_EQ(pushed.status, 503) << pushed.text();
    EXPECT_EQ(pushed.failure, client_errc::unavailable) << "pushed under the destructor: " << pushed.text();
    ASSERT_TRUE(batch_heard) << "the batch pushed under the destructor was not answered";
    ASSERT_EQ(batch.size(), 2u);
    for (auto const &member : batch) {
        EXPECT_EQ(member.status().code(), 503);
        EXPECT_EQ(member.failure, client_errc::unavailable);
    }
}

// What the client refuses where it is pushed, before writing anything: `refused`, 400 -- a request-target it cannot
// send (a SP in the query), another origin than its own.
TEST_F(Http2ClientFailure, EachRequestTheClientRefusesWhereItIsPushedIsRefused) {
    for (char const *url : {"https://127.0.0.1:9/f?a b", "https://127.0.0.2:9/f"}) {
        SCOPED_TRACE(url);
        http2_client_failure_test::Outcome outcome;
        {
            auto client = qb::http2::make_client("https://127.0.0.1:9");
            static_cast<void>(client->push_request(qb::http::Request{qb::io::uri{url}},
                                                   [&outcome](qb::http::Response response) { outcome.take(std::move(response)); }));
            EXPECT_TRUE(http2_client_failure_test::pump_until([&] { return outcome.count > 0; }));
        }
        static_cast<void>(http2_client_failure_test::pump_until([] { return false; }, 30ms));
        EXPECT_EQ(outcome.status, 400) << outcome.text();
        EXPECT_EQ(outcome.failure, client_errc::refused) << outcome.text();
    }
}

// A batch member past the client's pending limit is answered at its index, never written: `unavailable`, 503.
TEST_F(Http2ClientFailure, ABatchMemberPastThePendingLimitFailsUnavailable) {
    Peer                            peer{[](Conn &conn) {
        static_cast<void>(conn.until_headers());
        conn.hold();
    }};
    std::vector<qb::http::Response> responses;
    bool                            heard = false;
    {
        auto client = qb::http2::make_client(peer.url());
        client->set_verify_peer(false);
        client->set_max_concurrent_streams(1);
        client->set_max_pending_requests(1);
        client->set_request_timeout(1s);
        std::vector<qb::http::Request> requests;
        for (int i = 0; i < 3; ++i)
            requests.emplace_back(qb::io::uri{peer.url("/" + std::to_string(i))});
        static_cast<void>(client->push_requests(std::move(requests), [&](std::vector<qb::http::Response> answers) {
            responses = std::move(answers);
            heard     = true;
        }));
        EXPECT_TRUE(http2_client_failure_test::pump_until([&] { return heard; })) << "the batch was never answered";
    }
    static_cast<void>(http2_client_failure_test::pump_until([] { return false; }, 30ms));
    ASSERT_EQ(responses.size(), 3u);
    EXPECT_EQ(responses[1].status().code(), 503);
    EXPECT_EQ(responses[1].failure, client_errc::unavailable) << "the member past the limit";
}

// A field the request's encoding refuses when it is sent -- a header value no HTTP/1.1 peer could receive -- is the
// request's own fault: `refused`, 400, nothing written for it, the connection serving on.
TEST_F(Http2ClientFailure, AFieldRefusedWhenTheRequestIsSentFailsRefused) {
    Peer                               peer{[](Conn &conn) { conn.hold(); }};
    http2_client_failure_test::Outcome outcome;
    {
        auto client = qb::http2::make_client(peer.url());
        client->set_verify_peer(false);
        qb::http::Request request{qb::io::uri{peer.url("/f")}};
        request.set_header("X-Broken", "a\r\nb: c");
        static_cast<void>(
            client->push_request(std::move(request), [&outcome](qb::http::Response response) { outcome.take(std::move(response)); }));
        EXPECT_TRUE(http2_client_failure_test::pump_until([&] { return outcome.count > 0; }));
    }
    static_cast<void>(http2_client_failure_test::pump_until([] { return false; }, 30ms));
    EXPECT_EQ(outcome.status, 400) << outcome.text();
    EXPECT_EQ(outcome.failure, client_errc::refused) << outcome.text();
}

// A request whose connection never comes up -- the TCP handshake made, the TLS one never answered -- reaches its
// deadline queued: `timeout`, 408, never written (the one value of a queued request besides `unavailable`, told by the
// value alone on HTTP/2 no more than in flight: 408 both).
TEST_F(Http2ClientFailure, ARequestThatWaitsForAConnectionPastItsDeadlineFailsTimeout) {
    qb::io::tcp::listener silent; // listens, never accepts: the kernel completes the TCP handshake, nothing answers TLS
    ASSERT_EQ(silent.listen_v4(0, "127.0.0.1"), 0);
    const auto                         port = silent.local_endpoint().port();
    http2_client_failure_test::Outcome outcome;
    {
        auto client = qb::http2::make_client("https://127.0.0.1:" + std::to_string(port));
        client->set_verify_peer(false);
        client->set_auto_reconnect(false);
        client->set_connect_timeout(5s);
        client->set_request_timeout(300ms);
        static_cast<void>(client->push_request(qb::http::Request{qb::io::uri{"https://127.0.0.1:" + std::to_string(port) + "/f"}},
                                               [&outcome](qb::http::Response response) { outcome.take(std::move(response)); }));
        EXPECT_TRUE(http2_client_failure_test::pump_until([&] { return outcome.count > 0; }));
    }
    static_cast<void>(http2_client_failure_test::pump_until([] { return false; }, 30ms));
    EXPECT_EQ(outcome.status, 408) << outcome.text();
    EXPECT_EQ(outcome.failure, client_errc::timeout) << outcome.text();
}

// The same connection past the client's own connect deadline, before the request's: the request that waited for it was
// never written, `unavailable`, 503, the text naming the deadline (Huly QB-1284).
TEST_F(Http2ClientFailure, ARequestThatWaitsForAConnectionPastTheConnectDeadlineFailsUnavailable) {
    qb::io::tcp::listener silent; // listens, never accepts: the kernel completes the TCP handshake, nothing answers TLS
    ASSERT_EQ(silent.listen_v4(0, "127.0.0.1"), 0);
    const auto                         port = silent.local_endpoint().port();
    http2_client_failure_test::Outcome outcome;
    const auto                         from = std::chrono::steady_clock::now();
    {
        auto client = qb::http2::make_client("https://127.0.0.1:" + std::to_string(port));
        client->set_verify_peer(false);
        client->set_auto_reconnect(false);
        client->set_connect_timeout(300ms);
        client->set_request_timeout(5s);
        static_cast<void>(client->push_request(qb::http::Request{qb::io::uri{"https://127.0.0.1:" + std::to_string(port) + "/f"}},
                                               [&outcome](qb::http::Response response) { outcome.take(std::move(response)); }));
        EXPECT_TRUE(http2_client_failure_test::pump_until([&] { return outcome.count > 0; }));
    }
    static_cast<void>(http2_client_failure_test::pump_until([] { return false; }, 30ms));
    EXPECT_GE(std::chrono::steady_clock::now() - from, 250ms) << "answered before the connect's deadline: " << outcome.text();
    EXPECT_EQ(outcome.status, 503) << outcome.text();
    EXPECT_EQ(outcome.failure, client_errc::unavailable) << outcome.text();
    EXPECT_NE(outcome.body.find("Connection timeout"), std::string::npos) << outcome.text();
}

// A server whose TLS handshake negotiates no h2 (ALPN `http/1.1` alone): the connection never came up for HTTP/2, and
// the request that waited for it was never written -- `unavailable`, 503, the text naming ALPN (Huly QB-1284).
TEST_F(Http2ClientFailure, ARequestToAServerThatNegotiatesNoH2FailsUnavailable) {
    Peer       peer{[](Conn &conn) { conn.hold(); }, {}, {"http/1.1"}};
    const auto outcome = http2_client_failure_test::fetch(peer, [](qb::http2::Client &client) { client.set_auto_reconnect(false); });
    EXPECT_EQ(outcome.status, 503) << outcome.text();
    EXPECT_EQ(outcome.failure, client_errc::unavailable) << outcome.text();
    EXPECT_NE(outcome.body.find("ALPN"), std::string::npos) << outcome.text();
}

// A request in flight whose connection ends with no error -- the peer's close_notify and FIN, no GOAWAY -- was written:
// it fails `connection_closed`, 503, never `unavailable`.
TEST_F(Http2ClientFailure, ARequestInFlightWhoseConnectionEndsWithNoErrorFailsConnectionClosed) {
    std::atomic<bool> read{false};
    Peer              peer{[&read](Conn &conn) {
        read = conn.until_headers();
        conn.end();
    }};
    const auto        outcome = http2_client_failure_test::fetch(peer, [](qb::http2::Client &client) { client.set_auto_reconnect(false); });
    ASSERT_TRUE(read.load()) << "the case proves nothing: the peer ended before it read the request";
    EXPECT_EQ(outcome.status, 503) << outcome.text();
    EXPECT_EQ(outcome.failure, client_errc::connection_closed) << outcome.text();
}

// A push awaited from a callback of a close -- the application's disconnect() failing what it carried -- is answered
// at once, never written: `unavailable`, 503, a single request and a batch alike (both awaited inside that callback).
TEST_F(Http2ClientFailure, APushAwaitedFromACallbackOfACloseFailsUnavailable) {
    std::atomic<bool>                  read{false};
    Peer                               peer{[&read](Conn &conn) {
        read = conn.until_headers();
        conn.hold();
    }};
    http2_client_failure_test::Outcome single;
    std::vector<qb::http::Response>    batch;
    bool                               single_done = false, batch_done = false;
    std::shared_ptr<qb::http2::Client> client = qb::http2::make_client(peer.url());
    client->set_verify_peer(false);
    client->set_auto_reconnect(false);
    auto const awaited_single = [&]() -> qb::io::async::task<void> {
        auto response = co_await client->push_request(qb::http::Request{qb::io::uri{peer.url("/again")}});
        single.take(std::move(response));
        single_done = true;
    };
    auto const awaited_batch = [&]() -> qb::io::async::task<void> {
        std::vector<qb::http::Request> members;
        members.emplace_back(qb::io::uri{peer.url("/a")});
        batch      = co_await client->push_requests(std::move(members));
        batch_done = true;
    };
    std::optional<qb::io::async::task<void>> first, second;
    EXPECT_TRUE(client->push_request(qb::http::Request{qb::io::uri{peer.url("/first")}}, [&](qb::http::Response) {
        first.emplace(awaited_single()); // inside the close's failure callback, both
        first->handle().resume();
        second.emplace(awaited_batch());
        second->handle().resume();
    }));
    ASSERT_TRUE(http2_client_failure_test::pump_until([&] { return read.load(); })) << "the peer never read the first request";
    client->disconnect();
    EXPECT_TRUE(http2_client_failure_test::pump_until([&] { return single_done && batch_done; })) << "the awaited pushes were not answered";
    client.reset();
    static_cast<void>(http2_client_failure_test::pump_until([] { return false; }, 30ms));
    EXPECT_EQ(single.status, 503) << single.text();
    EXPECT_EQ(single.failure, client_errc::unavailable) << single.text();
    ASSERT_EQ(batch.size(), 1u);
    EXPECT_EQ(batch[0].status().code(), 503);
    EXPECT_EQ(batch[0].failure, client_errc::unavailable);
}

// ------------------------------------------------------------------------------- the server's stream limit (Huly QB-1284)
// RFC 9113 §5.1.2: a client opens no stream past the server's SETTINGS_MAX_CONCURRENT_STREAMS. A request past it waits in
// the client's queue of requests that wait -- the one a request past the client's own limit waits in -- until a stream
// ends or the server raises its limit. 3.3.0 answered it 503 `unavailable`, "Failed to send HTTP/2 request".
namespace http2_client_failure_test {
/// One answer per request: pushed in order, each recorded with the order it was answered in.
struct Answers {
    std::vector<int>             status;
    std::vector<std::error_code> failure;
    std::vector<int>             order;
    int                          heard = 0;
    explicit Answers(std::size_t const n)
        : status(n, 0)
        , failure(n)
        , order(n, 0) {}
    /// Pushes request @p i alone, to @p url.
    void
    push_one(qb::http2::Client &client, std::string const &url, std::size_t const i) {
        EXPECT_TRUE(client.push_request(qb::http::Request{qb::io::uri{url}}, [this, i](qb::http::Response r) {
            status[i]  = r.status().code();
            failure[i] = r.failure;
            order[i]   = ++heard;
        }));
    }

    void
    push(qb::http2::Client &client, std::string const &url, std::size_t const n) {
        for (std::size_t i = 0; i < n; ++i)
            EXPECT_TRUE(client.push_request(qb::http::Request{qb::io::uri{url + "/" + std::to_string(i)}}, [this, i](qb::http::Response r) {
                status[i]  = r.status().code();
                failure[i] = r.failure;
                order[i]   = ++heard;
            }));
    }
};
} // namespace http2_client_failure_test

// 51 requests against a server that allows 50 streams: the 51st waits, is sent once one stream has ended, and all 51 are
// answered; nothing past the limit is ever open.
TEST_F(Http2ClientFailure, ARequestPastTheServersStreamLimitWaitsForAStreamToEnd) {
    std::atomic<std::size_t> headers_at_limit{0}, headers_after{0};
    Peer                     peer{
        [&](Conn &conn) {
            if (!conn.until_headers(50))
                return;
            headers_at_limit = conn.read_past_a_ping(100ms);
            conn.ok_head(conn.stream(0), true); // one stream ends
            if (!conn.until_headers(51))
                return;
            headers_after = conn.read_for(0ms);
            for (std::size_t i = 1; i < 51; ++i)
                conn.ok_head(conn.stream(i), true);
            conn.hold();
        },
        Conn::stream_limit(50)
    };
    http2_client_failure_test::Answers answers(51);
    {
        auto client = qb::http2::make_client(peer.url());
        client->set_verify_peer(false);
        client->set_auto_reconnect(false);
        client->set_request_timeout(30s);
        bool up = false;
        EXPECT_TRUE(client->connect([&up](bool ok, std::string const &) { up = ok; }));
        ASSERT_TRUE(http2_client_failure_test::pump_until([&] { return up; })) << "the client never connected";
        ASSERT_TRUE(http2_client_failure_test::pump_until([&] { return peer.acked.load(); })) << "the client never applied the peer's SETTINGS";
        answers.push(*client, peer.url(""), 51);
        EXPECT_TRUE(http2_client_failure_test::pump_until([&] { return answers.heard == 51; })) << answers.heard << " answered";
    }
    static_cast<void>(http2_client_failure_test::pump_until([] { return false; }, 30ms));
    EXPECT_EQ(headers_at_limit.load(), 50u) << "a stream was opened past the server's limit";
    EXPECT_EQ(headers_after.load(), 51u);
    for (std::size_t i = 0; i < 51; ++i) {
        EXPECT_EQ(answers.status[i], 200) << "request " << i << ": " << answers.failure[i].message();
        EXPECT_FALSE(answers.failure[i]) << "request " << i;
    }
    EXPECT_EQ(answers.order[0], 1) << "the stream that ended first was not answered first";
    EXPECT_EQ(answers.order[50], 51) << "the request that waited was not answered last";
}

// A SETTINGS that lowers the limit under the streams open: nothing is reset, and nothing new is opened until the open ones
// fall under it.
TEST_F(Http2ClientFailure, ALimitLoweredUnderTheOpenStreamsResetsNothingAndOpensNothingUntilUnderIt) {
    std::atomic<std::size_t> after_first{0}, after_second{0}, resets{0};
    Peer                     peer{
        [&](Conn &conn) {
            if (!conn.until_headers(3))
                return;
            conn.frame(http2_client_failure_test::SETTINGS, 0, 0, Conn::stream_limit(1));
            if (!conn.until_acks(2)) // the lowered limit applied by the client
                return;
            conn.ok_head(conn.stream(0), true); // two open, the limit 1: nothing new
            after_first = conn.read_past_a_ping(100ms);
            conn.ok_head(conn.stream(1), true); // one open, the limit 1: nothing new
            after_second = conn.read_past_a_ping(100ms);
            conn.ok_head(conn.stream(2), true); // none open: the fourth, then the fifth
            if (!conn.until_headers(4))
                return;
            conn.ok_head(conn.stream(3), true);
            if (!conn.until_headers(5))
                return;
            conn.ok_head(conn.stream(4), true);
            resets = conn.count(http2_client_failure_test::RST_STREAM);
            conn.hold();
        },
        Conn::stream_limit(3)
    };
    http2_client_failure_test::Answers answers(5);
    {
        auto client = qb::http2::make_client(peer.url());
        client->set_verify_peer(false);
        client->set_auto_reconnect(false);
        client->set_request_timeout(30s);
        bool up = false;
        EXPECT_TRUE(client->connect([&up](bool ok, std::string const &) { up = ok; }));
        ASSERT_TRUE(http2_client_failure_test::pump_until([&] { return up; })) << "the client never connected";
        ASSERT_TRUE(http2_client_failure_test::pump_until([&] { return peer.acked.load(); })) << "the client never applied the peer's SETTINGS";
        answers.push(*client, peer.url(""), 5);
        EXPECT_TRUE(http2_client_failure_test::pump_until([&] { return answers.heard == 5; })) << answers.heard << " answered";
    }
    static_cast<void>(http2_client_failure_test::pump_until([] { return false; }, 30ms));
    EXPECT_EQ(after_first.load(), 3u) << "a stream was opened while two were open under a limit of 1";
    EXPECT_EQ(after_second.load(), 3u) << "a stream was opened while one was open under a limit of 1";
    EXPECT_EQ(resets.load(), 0u) << "the client reset a stream for the lowered limit";
    for (std::size_t i = 0; i < 5; ++i)
        EXPECT_EQ(answers.status[i], 200) << "request " << i;
}

// A limit of 0 then raised: nothing is opened under 0, and what waited is sent once the server raises it.
TEST_F(Http2ClientFailure, ALimitOfZeroThenRaisedSendsWhatWaited) {
    std::atomic<std::size_t> under_zero{99};
    Peer                     peer{
        [&](Conn &conn) {
            if (!conn.until_acked())
                return;
            under_zero = conn.read_past_a_ping(200ms);
            conn.frame(http2_client_failure_test::SETTINGS, 0, 0, Conn::stream_limit(2));
            if (!conn.until_headers(2))
                return;
            conn.ok_head(conn.stream(0), true);
            conn.ok_head(conn.stream(1), true);
            conn.hold();
        },
        Conn::stream_limit(0)
    };
    http2_client_failure_test::Answers answers(2);
    {
        auto client = qb::http2::make_client(peer.url());
        client->set_verify_peer(false);
        client->set_auto_reconnect(false);
        client->set_request_timeout(30s);
        bool up = false;
        EXPECT_TRUE(client->connect([&up](bool ok, std::string const &) { up = ok; }));
        ASSERT_TRUE(http2_client_failure_test::pump_until([&] { return up; })) << "the client never connected";
        ASSERT_TRUE(http2_client_failure_test::pump_until([&] { return peer.acked.load(); })) << "the client never applied the peer's SETTINGS";
        answers.push(*client, peer.url(""), 2);
        EXPECT_TRUE(http2_client_failure_test::pump_until([&] { return answers.heard == 2; })) << answers.heard << " answered";
    }
    static_cast<void>(http2_client_failure_test::pump_until([] { return false; }, 30ms));
    EXPECT_EQ(under_zero.load(), 0u) << "a stream was opened under a limit of 0";
    EXPECT_EQ(answers.status[0], 200);
    EXPECT_EQ(answers.status[1], 200);
}

// ------------------------------------------------------------ before the server's first SETTINGS (Huly QB-1284)
// A client may send before the server's preface (RFC 9113 §3.4): until the server's first SETTINGS frame is applied it
// assumes a limit of 100 streams, then takes the one the server advertises, or none when it advertises none. The peer
// below holds its SETTINGS back until it has counted what arrived, so that every host runs the same order.
namespace http2_client_failure_test {
/// A client whose own bound is 200, its connect callback pushing @p n requests to @p peer: what a program does at the
/// natural place, before the server's SETTINGS can have arrived.
inline void
push_at_connect(Peer &peer, Answers &answers, std::size_t const n, std::chrono::milliseconds const budget = 30s) {
    auto        client = qb::http2::make_client(peer.url());
    auto *const raw    = client.get();
    client->set_verify_peer(false);
    client->set_auto_reconnect(false);
    client->set_request_timeout(30s);
    client->set_max_concurrent_streams(200);
    EXPECT_TRUE(client->connect([&answers, &peer, raw, n](bool ok, std::string const &) {
        if (ok)
            answers.push(*raw, peer.url(""), n);
    }));
    EXPECT_TRUE(pump_until([&] { return answers.heard == static_cast<int>(n); }, budget)) << answers.heard << " answered";
}
} // namespace http2_client_failure_test

// 150 pushed at connect: 100 before the server's SETTINGS, the other 50 once a SETTINGS that advertises no limit is
// applied -- all answered.
TEST_F(Http2ClientFailure, BeforeTheServersSettingsTheClientAssumes100StreamsThenNoneWhenTheyAdvertiseNone) {
    std::atomic<std::size_t> before{0}, after{0};
    Peer                     peer{
        [&](Conn &conn) {
            if (!conn.until_only_headers(100))
                return;
            before = conn.read_for(200ms);                             // a while for a 101st that must not come
            conn.frame(http2_client_failure_test::SETTINGS, 0, 0, ""); // advertises no limit
            if (!conn.until_headers(150))
                return;
            after = conn.read_for(0ms);
            for (std::size_t i = 0; i < 150; ++i)
                conn.ok_head(conn.stream(i), true);
            conn.hold();
        },
        std::nullopt
    };
    http2_client_failure_test::Answers answers(150);
    http2_client_failure_test::push_at_connect(peer, answers, 150);
    static_cast<void>(http2_client_failure_test::pump_until([] { return false; }, 30ms));
    EXPECT_EQ(before.load(), 100u) << "streams opened before the server's SETTINGS";
    EXPECT_EQ(after.load(), 150u);
    for (std::size_t i = 0; i < 150; ++i)
        EXPECT_EQ(answers.status[i], 200) << "request " << i;
}

// The same with a SETTINGS that advertises 120: 100 before it, 20 once it is applied, the rest as streams end.
TEST_F(Http2ClientFailure, BeforeTheServersSettingsTheClientAssumes100StreamsThenTheirAdvertisedLimit) {
    std::atomic<std::size_t> before{0}, at_limit{0}, last{0};
    Peer                     peer{
        [&](Conn &conn) {
            if (!conn.until_only_headers(100))
                return;
            before = conn.read_for(200ms);
            conn.frame(http2_client_failure_test::SETTINGS, 0, 0, Conn::stream_limit(120));
            if (!conn.until_headers(120))
                return;
            at_limit = conn.read_past_a_ping(200ms); // a while for a 121st that must not come
            for (std::size_t i = 0; i < 30; ++i)
                conn.ok_head(conn.stream(i), true); // 30 streams end: the last 30 go
            if (!conn.until_headers(150))
                return;
            last = conn.read_for(0ms);
            for (std::size_t i = 30; i < 150; ++i)
                conn.ok_head(conn.stream(i), true);
            conn.hold();
        },
        std::nullopt
    };
    http2_client_failure_test::Answers answers(150);
    http2_client_failure_test::push_at_connect(peer, answers, 150);
    static_cast<void>(http2_client_failure_test::pump_until([] { return false; }, 30ms));
    EXPECT_EQ(before.load(), 100u) << "streams opened before the server's SETTINGS";
    EXPECT_EQ(at_limit.load(), 120u) << "streams opened under the advertised 120";
    EXPECT_EQ(last.load(), 150u);
    for (std::size_t i = 0; i < 150; ++i)
        EXPECT_EQ(answers.status[i], 200) << "request " << i;
}

// The window that remains: a server whose limit is under 100 and under what left before its SETTINGS arrived -- here 0,
// against two requests pushed at connect -- refuses the streams past it with REFUSED_STREAM, and each request fails
// `not_processed`, 502: the value that says it may be sent again. No automatic re-queue.
TEST_F(Http2ClientFailure, StreamsALateLimitRefusesFailNotProcessed) {
    Peer peer{
        [&](Conn &conn) {
            if (!conn.until_only_headers(2))
                return;
            conn.frame(http2_client_failure_test::SETTINGS, 0, 0, Conn::stream_limit(0));
            if (!conn.until_acks(1))
                return;
            conn.rst_stream(conn.stream(0), 0x7); // REFUSED_STREAM
            conn.rst_stream(conn.stream(1), 0x7);
            conn.hold();
        },
        std::nullopt
    };
    http2_client_failure_test::Answers answers(2);
    http2_client_failure_test::push_at_connect(peer, answers, 2);
    static_cast<void>(http2_client_failure_test::pump_until([] { return false; }, 30ms));
    for (std::size_t i = 0; i < 2; ++i) {
        EXPECT_EQ(answers.status[i], 502) << "request " << i;
        EXPECT_EQ(answers.failure[i], client_errc::not_processed) << "request " << i;
    }
}

// A new connection assumes 100 again until its own SETTINGS: the first connection's server allowed 1 stream, the second
// one's holds its SETTINGS back -- 100 streams before them, not 1, then the rest.
TEST_F(Http2ClientFailure, ANewConnectionAssumes100StreamsAgainUntilItsServersSettings) {
    std::atomic<std::size_t> before{0};
    Peer                     peer{
        std::vector<Peer::Script>{
            [](Conn &conn) {
                conn.frame(http2_client_failure_test::SETTINGS, 0, 0, Conn::stream_limit(1));
                if (!conn.until_acks(1))
                    return;
                conn.hold(); // until the client ends this connection
            },
            [&](Conn &conn) {
                if (!conn.until_only_headers(100))
                    return;
                before = conn.read_for(200ms);
                conn.frame(http2_client_failure_test::SETTINGS, 0, 0, "");
                if (!conn.until_headers(150))
                    return;
                for (std::size_t i = 0; i < 150; ++i)
                    conn.ok_head(conn.stream(i), true);
                conn.hold();
            }
        },
        std::nullopt
    };
    http2_client_failure_test::Answers answers(150);
    {
        auto        client = qb::http2::make_client(peer.url());
        auto *const raw    = client.get();
        client->set_verify_peer(false);
        client->set_auto_reconnect(false);
        client->set_request_timeout(30s);
        client->set_max_concurrent_streams(200);
        bool up = false;
        EXPECT_TRUE(client->connect([&up](bool ok, std::string const &) { up = ok; }));
        ASSERT_TRUE(http2_client_failure_test::pump_until([&] { return up; })) << "the client never connected";
        ASSERT_TRUE(http2_client_failure_test::pump_until([&] { return peer.acked.load(); })) << "the client never applied the peer's SETTINGS";
        client->disconnect();
        ASSERT_TRUE(http2_client_failure_test::pump_until([&] { return !client->is_connected(); }));
        EXPECT_TRUE(client->connect([&answers, &peer, raw](bool ok, std::string const &) {
            if (ok)
                answers.push(*raw, peer.url(""), 150);
        }));
        EXPECT_TRUE(http2_client_failure_test::pump_until([&] { return answers.heard == 150; })) << answers.heard << " answered";
    }
    static_cast<void>(http2_client_failure_test::pump_until([] { return false; }, 30ms));
    EXPECT_EQ(before.load(), 100u) << "streams opened on the new connection before its server's SETTINGS";
    for (std::size_t i = 0; i < 150; ++i)
        EXPECT_EQ(answers.status[i], 200) << "request " << i;
}

// A later SETTINGS that does not name the limit leaves it: the server allowed 1, a SETTINGS of the window alone follows
// -- the second request waits until the first one's stream ends.
TEST_F(Http2ClientFailure, ALaterSettingsThatDoesNotNameTheLimitLeavesIt) {
    std::atomic<std::size_t> after{99};
    Peer                     peer{
        [&](Conn &conn) {
            if (!conn.until_headers(1))
                return;
            conn.frame(http2_client_failure_test::SETTINGS, 0, 0, std::string("\x00\x04\x00\x00\xff\xff", 6)); // the window alone
            if (!conn.until_acks(2))
                return;
            after = conn.read_past_a_ping(200ms);
            conn.ok_head(conn.stream(0), true);
            if (!conn.until_headers(2))
                return;
            conn.ok_head(conn.stream(1), true);
            conn.hold();
        },
        Conn::stream_limit(1)
    };
    http2_client_failure_test::Answers answers(2);
    {
        auto client = qb::http2::make_client(peer.url());
        client->set_verify_peer(false);
        client->set_auto_reconnect(false);
        client->set_request_timeout(30s);
        bool up = false;
        EXPECT_TRUE(client->connect([&up](bool ok, std::string const &) { up = ok; }));
        ASSERT_TRUE(http2_client_failure_test::pump_until([&] { return up; })) << "the client never connected";
        ASSERT_TRUE(http2_client_failure_test::pump_until([&] { return peer.acked.load(); })) << "the client never applied the peer's SETTINGS";
        answers.push(*client, peer.url(""), 2);
        EXPECT_TRUE(http2_client_failure_test::pump_until([&] { return answers.heard == 2; })) << answers.heard << " answered";
    }
    static_cast<void>(http2_client_failure_test::pump_until([] { return false; }, 30ms));
    EXPECT_EQ(after.load(), 1u) << "a SETTINGS that does not name the limit lifted it";
    EXPECT_EQ(answers.status[0], 200);
    EXPECT_EQ(answers.status[1], 200);
}

// ------------------------------------------------------------ a stream that ends after its answer (Huly QB-1284)
// The server's limit is 1. A, an upload past the stream's window, is answered early -- a complete response, RFC 9113
// §8.1 --, then its stream ends on the server's side as each case says; B, pushed right after A, waits for the one
// stream. A stream that ended after its response was delivered left the client's map with nothing told, and B sat to
// its deadline -- here none (set_request_timeout(0)): for ever. The peer waits for B's HEADERS for 50 times the
// unblocked control -- the time A's HEADERS took to reach it from A's push -- plus 200 ms, and answers B.
namespace http2_client_failure_test {
constexpr std::uint8_t WINDOW_UPDATE = 0x8;

/// What a case of a stream that ends after its answer saw.
struct StreamLeft {
    std::atomic<bool>        premise{false}; ///< A's body was read past nothing: the upload was in flight
    std::atomic<bool>        b_sent{false};  ///< B's HEADERS reached the peer
    std::atomic<std::size_t> a_blocks{0};    ///< the HEADERS frames of A's stream: 2 once a trailer block left
    std::atomic<std::size_t> resets{0};      ///< the RST_STREAM frames the client wrote
};

/// The payload of a WINDOW_UPDATE of @p increment.
[[nodiscard]] inline std::string
window(std::uint32_t const increment) {
    return std::string{
        static_cast<char>((increment >> 24) & 0x7F), static_cast<char>((increment >> 16) & 0xFF), static_cast<char>((increment >> 8) & 0xFF),
        static_cast<char>(increment & 0xFF)
    };
}

/// The script of the cases: A answered early, then @p end, then B waited for and answered. The client has no deadline: a B
/// that nothing sends is waited for in vain.
inline Peer::Script
answered_early_then(StreamLeft &seen, std::function<void(Conn &)> end) {
    return [&seen, end = std::move(end)](Conn &conn) {
        if (!conn.until_headers(1))
            return;
        seen.premise = conn.until_data();
        static_cast<void>(conn.read_for(100ms)); // the window's worth of A's body
        conn.ok_head(conn.stream(0), true);      // a complete response before the request ended
        end(conn);
        if (conn.until_opened(2)) {
            const auto streams = conn.opened();
            seen.b_sent        = true;
            conn.ok_head(streams[1], true);
        }
        seen.a_blocks = conn.blocks_of(conn.stream(0));
        seen.resets   = conn.count(RST_STREAM);
        conn.hold();
    };
}

/// A, an upload of 200 KiB (with a trailer section when @p trailers), and B, pushed right after it, on a client with no
/// request timeout; @p a and @p b their answers.
inline void
push_upload_then_get(Peer &peer, bool const trailers, Answers &answers) {
    auto client = qb::http2::make_client(peer.url());
    client->set_verify_peer(false);
    client->set_auto_reconnect(false);
    client->set_request_timeout(qb::duration::zero()); // no deadline: a request that waits for ever shows it
    bool up = false;
    EXPECT_TRUE(client->connect([&up](bool ok, std::string const &) { up = ok; }));
    ASSERT_TRUE(pump_until([&] { return up; })) << "the client never connected";
    ASSERT_TRUE(pump_until([&] { return peer.acked.load(); })) << "the client never applied the peer's SETTINGS";
    qb::http::Request upload{qb::http::method::POST, qb::io::uri{peer.url("/a")}};
    upload.body() = std::string(200 * 1024, 'x');
    if (trailers)
        upload.trailers().set_header("x-sum", "0");
    EXPECT_TRUE(client->push_request(std::move(upload), [&answers](qb::http::Response r) {
        answers.status[0]  = r.status().code();
        answers.failure[0] = r.failure;
        answers.order[0]   = ++answers.heard;
    }));
    answers.push_one(*client, peer.url("/b"), 1);
    EXPECT_TRUE(pump_until([&] { return answers.heard == 2; })) << answers.heard << " answered";
}
} // namespace http2_client_failure_test

// The server's RST_STREAM(NO_ERROR) after an early complete answer: "stop sending" (RFC 9113 §8.1).
TEST_F(Http2ClientFailure, ARequestWaitingForAStreamIsSentWhenAnAnsweredUploadsStreamIsReset) {
    http2_client_failure_test::StreamLeft seen;
    Peer                                  peer{
        http2_client_failure_test::answered_early_then(seen,
                                                       [](Conn &conn) {
                                                           conn.rst_stream(conn.stream(0), 0x0); // NO_ERROR
                                                       }),
        Conn::stream_limit(1)
    };
    http2_client_failure_test::Answers answers(2);
    http2_client_failure_test::push_upload_then_get(peer, false, answers);
    static_cast<void>(http2_client_failure_test::pump_until([] { return false; }, 30ms));
    ASSERT_TRUE(seen.premise.load()) << "A's upload was not in flight";
    EXPECT_TRUE(seen.b_sent.load()) << "B was never sent after A's reset";
    EXPECT_EQ(answers.status[0], 200);
    EXPECT_EQ(answers.status[1], 200);
}

// The upload finishing after its early answer: the stream closes when the request's last DATA frame leaves.
TEST_F(Http2ClientFailure, ARequestWaitingForAStreamIsSentWhenAnAnsweredUploadFinishes) {
    http2_client_failure_test::StreamLeft seen;
    Peer                                  peer{
        http2_client_failure_test::answered_early_then(
            seen,
            [](Conn &conn) {
                conn.frame(http2_client_failure_test::WINDOW_UPDATE, 0, conn.stream(0), http2_client_failure_test::window(1u << 20));
                conn.frame(http2_client_failure_test::WINDOW_UPDATE, 0, 0, http2_client_failure_test::window(1u << 20));
            }),
        Conn::stream_limit(1)
    };
    http2_client_failure_test::Answers answers(2);
    http2_client_failure_test::push_upload_then_get(peer, false, answers);
    static_cast<void>(http2_client_failure_test::pump_until([] { return false; }, 30ms));
    ASSERT_TRUE(seen.premise.load()) << "A's upload was not in flight";
    EXPECT_TRUE(seen.b_sent.load()) << "B was never sent after A's window";
    EXPECT_EQ(answers.status[0], 200);
    EXPECT_EQ(answers.status[1], 200);
}

// The same with a trailer section: the stream closes when the trailer block leaves, after the body.
TEST_F(Http2ClientFailure, ARequestWaitingForAStreamIsSentWhenAnAnsweredUploadsTrailerBlockLeaves) {
    http2_client_failure_test::StreamLeft seen;
    Peer                                  peer{
        http2_client_failure_test::answered_early_then(
            seen,
            [](Conn &conn) {
                conn.frame(http2_client_failure_test::WINDOW_UPDATE, 0, conn.stream(0), http2_client_failure_test::window(1u << 20));
                conn.frame(http2_client_failure_test::WINDOW_UPDATE, 0, 0, http2_client_failure_test::window(1u << 20));
            }),
        Conn::stream_limit(1)
    };
    http2_client_failure_test::Answers answers(2);
    http2_client_failure_test::push_upload_then_get(peer, true, answers);
    static_cast<void>(http2_client_failure_test::pump_until([] { return false; }, 30ms));
    ASSERT_TRUE(seen.premise.load()) << "A's upload was not in flight";
    EXPECT_EQ(seen.a_blocks.load(), 2u) << "no trailer block left on A's stream: the case proves nothing";
    EXPECT_TRUE(seen.b_sent.load()) << "B was never sent after A's window";
    EXPECT_EQ(answers.status[0], 200);
    EXPECT_EQ(answers.status[1], 200);
}

// The client's own reset of an answered stream: a WINDOW_UPDATE of 0 on it is a stream error (RFC 9113 §6.9), which the
// client answers with a reset of A's stream.
TEST_F(Http2ClientFailure, ARequestWaitingForAStreamIsSentWhenTheClientResetsAnAnsweredStream) {
    http2_client_failure_test::StreamLeft seen;
    Peer                                  peer{
        http2_client_failure_test::answered_early_then(
            seen,
            [](Conn &conn) { conn.frame(http2_client_failure_test::WINDOW_UPDATE, 0, conn.stream(0), http2_client_failure_test::window(0)); }),
        Conn::stream_limit(1)
    };
    http2_client_failure_test::Answers answers(2);
    http2_client_failure_test::push_upload_then_get(peer, false, answers);
    static_cast<void>(http2_client_failure_test::pump_until([] { return false; }, 30ms));
    ASSERT_TRUE(seen.premise.load()) << "A's upload was not in flight";
    EXPECT_EQ(seen.resets.load(), 1u) << "the client did not reset A\'s stream: the case proves nothing";
    EXPECT_TRUE(seen.b_sent.load()) << "B was never sent after the frame";
    EXPECT_EQ(answers.status[0], 200);
    EXPECT_EQ(answers.status[1], 200);
}

// A stream the client resets for its own REQUEST -- a trailer section past the server's SETTINGS_MAX_HEADER_LIST_SIZE
// in force when it leaves (the server lowered it while the body waited for the window) -- is not "the response refused":
// the server sent nothing wrong, the request is what the client cannot finish. `refused`, the status 3.3.0 gave a stream
// error (502), the text naming the trailers and the limit; it read `protocol` (Huly QB-1284).
TEST_F(Http2ClientFailure, ARequestWhoseTrailersTheClientCannotSendFailsRefused) {
    std::atomic<bool>                  lowered{false};
    Peer                               peer{[&](Conn &conn) {
        if (!conn.until_headers(1))
            return;
        if (!conn.until_data())
            return;
        static_cast<void>(conn.read_for(100ms)); // the window's worth of the body
        conn.frame(http2_client_failure_test::SETTINGS, 0, 0, std::string("\x00\x06", 2) + std::string("\x00\x00\x00\x08", 4)); // 8
        if (!conn.until_acks(2))
            return;
        lowered = true;
        conn.frame(http2_client_failure_test::WINDOW_UPDATE, 0, conn.stream(0), http2_client_failure_test::window(1u << 20));
        conn.frame(http2_client_failure_test::WINDOW_UPDATE, 0, 0, http2_client_failure_test::window(1u << 20));
        conn.hold();
    }};
    http2_client_failure_test::Outcome outcome;
    {
        auto client = qb::http2::make_client(peer.url());
        client->set_verify_peer(false);
        client->set_auto_reconnect(false);
        client->set_request_timeout(30s);
        qb::http::Request upload{qb::http::method::POST, qb::io::uri{peer.url("/a")}};
        upload.body() = std::string(200 * 1024, 'x');
        upload.trailers().set_header("x-sum", "0123456789abcdef0123456789abcdef");
        EXPECT_TRUE(client->push_request(std::move(upload), [&outcome](qb::http::Response r) { outcome.take(std::move(r)); }));
        EXPECT_TRUE(http2_client_failure_test::pump_until([&] { return outcome.count > 0; })) << outcome.text();
    }
    static_cast<void>(http2_client_failure_test::pump_until([] { return false; }, 30ms));
    ASSERT_TRUE(lowered.load()) << "the case proves nothing: the server's limit was not lowered";
    EXPECT_EQ(outcome.status, 502) << outcome.text();
    EXPECT_EQ(outcome.failure, client_errc::refused) << outcome.text();
    EXPECT_NE(outcome.body.find("Trailer section past the server's SETTINGS_MAX_HEADER_LIST_SIZE"), std::string::npos) << outcome.text();
}

// A request waiting for a stream keeps its deadline: under a limit of 0 it never gets one, and its deadline passes in the
// queue -- `timeout`, 408, never written. (With a stream in flight under a limit of 1 the request in flight, older, times
// out first and its reset frees the stream: the request that waited is then sent -- measured, 16 of 50.)
TEST_F(Http2ClientFailure, ARequestWaitingForAStreamKeepsItsDeadline) {
    std::atomic<std::size_t> seen{99};
    Peer                     peer{
        [&](Conn &conn) {
            if (!conn.until_acked())
                return;
            seen = conn.read_past_a_ping(800ms);
            conn.hold();
        },
        Conn::stream_limit(0)
    };
    http2_client_failure_test::Answers answers(1);
    {
        auto client = qb::http2::make_client(peer.url());
        client->set_verify_peer(false);
        client->set_auto_reconnect(false);
        client->set_request_timeout(300ms);
        bool up = false;
        EXPECT_TRUE(client->connect([&up](bool ok, std::string const &) { up = ok; }));
        ASSERT_TRUE(http2_client_failure_test::pump_until([&] { return up; })) << "the client never connected";
        ASSERT_TRUE(http2_client_failure_test::pump_until([&] { return peer.acked.load(); })) << "the client never applied the peer's SETTINGS";
        answers.push(*client, peer.url(""), 1);
        EXPECT_TRUE(http2_client_failure_test::pump_until([&] { return answers.heard == 1; })) << "the request was never answered";
        EXPECT_TRUE(http2_client_failure_test::pump_until([&] { return seen.load() != 99; })) << "the peer never counted";
    }
    static_cast<void>(http2_client_failure_test::pump_until([] { return false; }, 30ms));
    EXPECT_EQ(seen.load(), 0u) << "the request that waited was written";
    EXPECT_EQ(answers.status[0], 408);
    EXPECT_EQ(answers.failure[0], client_errc::timeout) << "its deadline while waiting for a stream";
}

// A GOAWAY while a request waits for a stream fails it `unavailable` (no reconnection), never written.
TEST_F(Http2ClientFailure, ARequestWaitingForAStreamFailsUnavailableAtAGoaway) {
    std::atomic<std::size_t> seen{0};
    Peer                     peer{
        [&](Conn &conn) {
            if (!conn.until_headers(1))
                return;
            conn.goaway(conn.stream(0), 0x0); // NO_ERROR: stream 1 will be processed, nothing after it
            conn.ok_head(conn.stream(0), true);
            seen = conn.read_for(300ms);
            conn.hold();
        },
        Conn::stream_limit(1)
    };
    http2_client_failure_test::Answers answers(2);
    {
        auto client = qb::http2::make_client(peer.url());
        client->set_verify_peer(false);
        client->set_auto_reconnect(false);
        client->set_request_timeout(30s);
        bool up = false;
        EXPECT_TRUE(client->connect([&up](bool ok, std::string const &) { up = ok; }));
        ASSERT_TRUE(http2_client_failure_test::pump_until([&] { return up; })) << "the client never connected";
        ASSERT_TRUE(http2_client_failure_test::pump_until([&] { return peer.acked.load(); })) << "the client never applied the peer's SETTINGS";
        answers.push(*client, peer.url(""), 2);
        EXPECT_TRUE(http2_client_failure_test::pump_until([&] { return answers.heard == 2; })) << answers.heard << " answered";
        EXPECT_TRUE(http2_client_failure_test::pump_until([&] { return seen.load() != 0; })) << "the peer never counted";
    }
    static_cast<void>(http2_client_failure_test::pump_until([] { return false; }, 30ms));
    EXPECT_EQ(seen.load(), 1u) << "the request that waited was written";
    EXPECT_EQ(answers.status[0], 200);
    EXPECT_EQ(answers.status[1], 503);
    EXPECT_EQ(answers.failure[1], client_errc::unavailable) << "waiting at the GOAWAY";
}

// A request waiting for a stream counts against the pending bound -- one more past it is refused, 503 `unavailable` --,
// and the application's disconnect() fails it `unavailable`, never written: the queue's other two rules, unchanged for a
// request that waits for a STREAM.
TEST_F(Http2ClientFailure, ARequestWaitingForAStreamCountsAgainstThePendingBoundAndFailsUnavailableAtAClose) {
    std::atomic<std::size_t> seen{0};
    Peer                     peer{
        [&](Conn &conn) {
            if (!conn.until_headers(1))
                return;
            seen = conn.read_past_a_ping(200ms);
            conn.hold();
        },
        Conn::stream_limit(1)
    };
    http2_client_failure_test::Answers answers(3);
    {
        auto client = qb::http2::make_client(peer.url());
        client->set_verify_peer(false);
        client->set_auto_reconnect(false);
        client->set_request_timeout(30s);
        client->set_max_pending_requests(2); // the request in flight and the one that waits for a stream
        bool up = false;
        EXPECT_TRUE(client->connect([&up](bool ok, std::string const &) { up = ok; }));
        ASSERT_TRUE(http2_client_failure_test::pump_until([&] { return up; })) << "the client never connected";
        ASSERT_TRUE(http2_client_failure_test::pump_until([&] { return peer.acked.load(); })) << "the client never applied the peer's SETTINGS";
        answers.push(*client, peer.url(""), 2);
        EXPECT_FALSE(client->push_request(qb::http::Request{qb::io::uri{peer.url("/2")}}, [&answers](qb::http::Response r) {
            answers.status[2]  = r.status().code();
            answers.failure[2] = r.failure;
            answers.order[2]   = ++answers.heard;
        })) << "the push past the pending bound is refused by its return value";
        EXPECT_TRUE(http2_client_failure_test::pump_until([&] { return answers.heard == 1; })) << "the push past the bound was not answered";
        EXPECT_TRUE(http2_client_failure_test::pump_until([&] { return seen.load() != 0; }));
        client->disconnect();
        EXPECT_TRUE(http2_client_failure_test::pump_until([&] { return answers.heard == 3; }));
    }
    static_cast<void>(http2_client_failure_test::pump_until([] { return false; }, 30ms));
    EXPECT_EQ(seen.load(), 1u) << "the request that waited was written";
    EXPECT_EQ(answers.status[2], 503) << "past the pending bound";
    EXPECT_EQ(answers.failure[2], client_errc::unavailable);
    EXPECT_EQ(answers.order[2], 1) << "the push past the bound is answered first, at once";
    EXPECT_EQ(answers.failure[0], client_errc::connection_closed) << "in flight at the close";
    EXPECT_EQ(answers.failure[1], client_errc::unavailable) << "waiting for a stream at the close";
}

// The client's own limit smaller than the server's stays the bound: one stream at a time under a limit of 1 against a
// server that allows 50.
TEST_F(Http2ClientFailure, TheClientsOwnLimitUnderTheServersStaysTheBound) {
    std::atomic<std::size_t> at_once{0};
    Peer                     peer{
        [&](Conn &conn) {
            for (std::size_t n = 1; n <= 3; ++n) {
                if (!conn.until_headers(n))
                    return;
                at_once = std::max<std::size_t>(at_once.load(), conn.read_past_a_ping(100ms) - (n - 1));
                conn.ok_head(conn.stream(n - 1), true);
            }
            conn.hold();
        },
        Conn::stream_limit(50)
    };
    http2_client_failure_test::Answers answers(3);
    {
        auto client = qb::http2::make_client(peer.url());
        client->set_verify_peer(false);
        client->set_auto_reconnect(false);
        client->set_max_concurrent_streams(1);
        client->set_request_timeout(30s);
        bool up = false;
        EXPECT_TRUE(client->connect([&up](bool ok, std::string const &) { up = ok; }));
        ASSERT_TRUE(http2_client_failure_test::pump_until([&] { return up; })) << "the client never connected";
        ASSERT_TRUE(http2_client_failure_test::pump_until([&] { return peer.acked.load(); })) << "the client never applied the peer's SETTINGS";
        answers.push(*client, peer.url(""), 3);
        EXPECT_TRUE(http2_client_failure_test::pump_until([&] { return answers.heard == 3; })) << answers.heard << " answered";
    }
    static_cast<void>(http2_client_failure_test::pump_until([] { return false; }, 30ms));
    EXPECT_EQ(at_once.load(), 1u) << "more than one stream open under the client's own limit of 1";
    for (std::size_t i = 0; i < 3; ++i)
        EXPECT_EQ(answers.status[i], 200) << "request " << i;
}

// What the protocol still refuses where a request is sent, past the client's checks: a header list past the server's
// SETTINGS_MAX_HEADER_LIST_SIZE (RFC 9113 §6.5.2) -- never written, `unavailable`, 503 "Failed to send HTTP/2 request"
// (Huly QB-1274's bound; the one cause of that answer a server gives, since a request past the stream limit waits).
TEST_F(Http2ClientFailure, ARequestPastTheServersHeaderListSizeFailsUnavailableNeverWritten) {
    std::atomic<std::size_t> seen{99};
    Peer                     peer{
        [&](Conn &conn) {
            if (!conn.until_acked())
                return;
            seen = conn.read_past_a_ping(300ms);
            conn.hold();
        },
        std::string("\x00\x06", 2) + std::string("\x00\x00\x01\x00", 4)
    }; // SETTINGS_MAX_HEADER_LIST_SIZE = 256
    http2_client_failure_test::Outcome outcome;
    {
        auto client = qb::http2::make_client(peer.url());
        client->set_verify_peer(false);
        client->set_auto_reconnect(false);
        bool up = false;
        EXPECT_TRUE(client->connect([&up](bool ok, std::string const &) { up = ok; }));
        ASSERT_TRUE(http2_client_failure_test::pump_until([&] { return up; })) << "the client never connected";
        ASSERT_TRUE(http2_client_failure_test::pump_until([&] { return peer.acked.load(); })) << "the client never applied the peer's SETTINGS";
        qb::http::Request request{qb::io::uri{peer.url("/f")}};
        request.set_header("X-Big", std::string(1024, 'h'));
        EXPECT_TRUE(client->push_request(std::move(request), [&outcome](qb::http::Response response) { outcome.take(std::move(response)); }));
        ASSERT_TRUE(http2_client_failure_test::pump_until([&] { return seen.load() != 99; })) << "the peer never counted";
        ASSERT_EQ(seen.load(), 0u) << "the request was written";
        EXPECT_TRUE(http2_client_failure_test::pump_until([&] { return outcome.count > 0; }));
    }
    static_cast<void>(http2_client_failure_test::pump_until([] { return false; }, 30ms));
    EXPECT_EQ(outcome.status, 503) << outcome.text();
    EXPECT_EQ(outcome.failure, client_errc::unavailable) << outcome.text();
    EXPECT_EQ(outcome.body, "Failed to send HTTP/2 request") << outcome.text();
}

// ------------------------------------------------------------------------------------ the end of a callback's closure
// What the closure of a request's callback does as it ends (Huly QB-1284; tests/shared/closure_end.h): the HTTP/2
// client holds every case.
namespace closure_end_test {

/// The HTTP/2 kit: a server and a client over TLS.
struct Http2 {
    using session_type                                  = qb::http2::DefaultSession;
    static constexpr int  told_of_an_answer_that_closes = 502;   ///< a field no HTTP/2 response carries (RFC 9113 section 8.2.2)
    static constexpr bool carries_one_request_at_a_time = false; ///< several requests are in flight at once

    std::unique_ptr<qb::http2::Server<>> server = qb::http2::make_server();
    std::uint16_t                        port   = 0; ///< the one listen() was given

    [[nodiscard]] static bool
    ready() {
        return qb::http::test::certs_available();
    }
    [[nodiscard]] bool
    listen() {
        if (!server->listen(qb::io::uri("tcp://127.0.0.1:0"), qb::http::test::ssl_cert_path(), qb::http::test::ssl_key_path()))
            return false;
        port = server->transport().local_endpoint().port();
        return port != 0;
    }
    [[nodiscard]] std::shared_ptr<qb::http2::Client>
    client() const {
        auto made = qb::http2::make_client("https://127.0.0.1:" + std::to_string(port));
        made->set_verify_peer(false);
        return made;
    }
    /// The server ends the connection of @p ctx, its request in flight.
    template <typename Ctx>
    void
    end(Ctx &ctx) {
        if (auto session = ctx.session())
            session->disconnect();
    }
    /// How many requests @p client has in flight at once.
    template <typename Client>
    static void
    carries(Client &client, std::size_t const count) {
        client.set_max_concurrent_streams(count);
    }
};

INSTANTIATE_TYPED_TEST_SUITE_P(Http2, ClosureEnd, Http2);
INSTANTIATE_TYPED_TEST_SUITE_P(Http2, TakenBackClosureEnd, Http2);
INSTANTIATE_TYPED_TEST_SUITE_P(Http2, ConnectClosureEnd, Http2);
INSTANTIATE_TYPED_TEST_SUITE_P(Http2, PushedBackClosureEnd, Http2);
INSTANTIATE_TYPED_TEST_SUITE_P(Http2, DrainClosureEnd, Http2);
INSTANTIATE_TYPED_TEST_SUITE_P(Http2, GivenByName, Http2);

} // namespace closure_end_test

// A request the client accepts: what its push ends of the copies of a closure held by value, as it keeps the callback in
// its request, does what a callback may do (closure_end.h).
TEST(Http2ClosureEndAtAPush, AnAcceptedPushWhoseEndsOfAClosureHeldByValueDisconnect) {
    closure_end_test::accepted_with_its_push_armed<closure_end_test::Http2>(closure_end_test::Does::disconnects);
}
TEST(Http2ClosureEndAtAPush, AnAcceptedPushWhoseEndsOfAClosureHeldByValuePush) {
    closure_end_test::accepted_with_its_push_armed<closure_end_test::Http2>(closure_end_test::Does::pushes);
}
TEST(Http2ClosureEndAtAPush, AnAcceptedPushWhoseEndsOfAClosureHeldByValueDropTheLastReference) {
    closure_end_test::accepted_with_its_push_armed<closure_end_test::Http2>(closure_end_test::Does::drops_the_last_reference);
}

// A callback the client takes: what the end of a copy of its closure does as it is moved into the client (closure_end.h).
TEST(Http2ClosureEndWhereItIsTaken, ByAPush) {
    closure_end_test::taken<closure_end_test::Http2>(closure_end_test::Taken::by_a_push);
}
TEST(Http2ClosureEndWhereItIsTaken, APushMadeThereCountsAgainstTheBound) {
    closure_end_test::pushed_past_the_bound_as_it_is_taken<closure_end_test::Http2>();
}
TEST(Http2ClosureEndWhereItIsTaken, ByABatch) {
    closure_end_test::taken<closure_end_test::Http2>(closure_end_test::Taken::by_a_batch);
}
TEST(Http2ClosureEndWhereItIsTaken, ByAConnect) {
    closure_end_test::taken<closure_end_test::Http2>(closure_end_test::Taken::by_a_connect);
}
TEST(Http2ClosureEndWhereItIsTaken, ByAConnectThatWaits) {
    closure_end_test::taken<closure_end_test::Http2>(closure_end_test::Taken::by_a_connect_that_waits);
}

// ---- the hook of a reconnection policy
// `on_retry` is the program's, kept with its policy: called before a wait, ended when another policy replaces it.
namespace closure_end_test {

/// A client no server answers, whose requests are pushed back as they fail: it waits between two attempts, and tells its
/// policy's hook before each wait. Pumped until @p told.
template <typename Told>
void
retries_until(std::shared_ptr<qb::http2::Client> const &client, Told &&told) {
    std::function<void(qb::http::Response)> again = [&](qb::http::Response const &) {
        if (!told())
            static_cast<void>(client->push_request(get("/ok"), again));
    };
    ASSERT_TRUE(client->push_request(get("/ok"), again));
    EXPECT_TRUE(pump(told, 30s)) << "the hook was never told of a wait";
    client->disconnect();
    turns();
}

[[nodiscard]] inline qb::http2::RetryPolicy
soon(std::function<void(int, qb::duration)> on_retry) {
    return qb::http2::RetryPolicy{}.with_initial_delay(1ms).with_multiplier(1.0).with_jitter(false).with_max_attempts(50).with_on_retry(
        std::move(on_retry));
}

} // namespace closure_end_test

// The hook arms another policy: the one it belongs to ends once its call has returned, not under it.
TEST(Http2RetryHookEnd, AHookThatArmsAnotherPolicyEndsAfterItsCall) {
    using namespace closure_end_test;
    qb::io::async::init();
    auto        client = Http2{}.client();
    auto *const raw    = client.get();
    std::string read;
    int         others = 0;
    raw->enable_auto_reconnect(soon([&, raw, held = std::string(200, 'x')](int, qb::duration) {
        raw->enable_auto_reconnect(soon([&others](int, qb::duration) { ++others; }));
        read = held; // what this closure holds, read once the policy it came with is replaced
    }));
    retries_until(client, [&] { return others > 0; });
    EXPECT_EQ(read, std::string(200, 'x'));
}

// The end of the hook of a replaced policy arms a third one: it is the one the client keeps.
TEST(Http2RetryHookEnd, APolicyArmedByTheEndOfTheReplacedOneIsKept) {
    using namespace closure_end_test;
    qb::io::async::init();
    auto        client = Http2{}.client();
    auto *const raw    = client.get();
    Seen        seen;
    int         second = 0, third = 0;
    {
        auto held  = std::make_shared<Held>(seen);
        held->then = [&, raw] {
            raw->enable_auto_reconnect(soon([&third](int, qb::duration) { ++third; }));
        };
        raw->enable_auto_reconnect(soon([held = std::move(held)](int, qb::duration) {}));
    }
    ASSERT_EQ(seen.ends, 0);
    raw->enable_auto_reconnect(soon([&second](int, qb::duration) { ++second; }));
    ASSERT_EQ(seen.ends, 1);
    retries_until(client, [&] { return second + third > 0; });
    EXPECT_EQ(second, 0) << "the policy armed last was overwritten by the one before it";
    EXPECT_GT(third, 0);
}

// A hook may hold the last reference to its client: replaced, it ends last, and the client with it.
TEST(Http2RetryHookEnd, AReplacedHookThatHoldsTheLastReferenceEndsTheClient) {
    using namespace closure_end_test;
    qb::io::async::init();
    {
        auto                                   client = Http2{}.client();
        auto *const                            raw    = client.get();
        std::weak_ptr<qb::http2::Client> const watch{client};
        raw->enable_auto_reconnect(soon([held = std::move(client)](int, qb::duration) {}));
        ASSERT_FALSE(watch.expired());
        raw->enable_auto_reconnect();
        EXPECT_TRUE(watch.expired());
    }
    // The same from the call of the hook.
    auto                                   client = Http2{}.client();
    auto *const                            raw    = client.get();
    std::weak_ptr<qb::http2::Client> const watch{client};
    bool                                   told = false;
    raw->enable_auto_reconnect(soon([held = client, raw, &told](int, qb::duration) {
        raw->enable_auto_reconnect();
        told = true;
    }));
    std::function<void(qb::http::Response)> again = [&](qb::http::Response const &) {
        if (!told)
            static_cast<void>(raw->push_request(get("/ok"), again));
    };
    ASSERT_TRUE(raw->push_request(get("/ok"), again));
    client.reset();
    EXPECT_TRUE(pump([&] { return watch.expired(); }, 30s)) << "the hook was " << (told ? "" : "never ") << "told of a wait";
    EXPECT_TRUE(told);
}

// A hook that lets go of the last reference to its client, which waits for the next attempt: whichever way the attempt
// before ended, the client ends once the hook has returned, and nothing of it is read after.
TEST(Http2RetryHookEnd, AHookThatLetsGoOfTheLastReferenceEndsTheClientAfterItsCall) {
    using namespace closure_end_test;
    ASSERT_TRUE(qb::http::test::certs_available());
    qb::io::async::init();
    qb::io::tcp::listener silent; // connections are taken by the system, and nobody speaks
    ASSERT_EQ(silent.listen_v4(0, "127.0.0.1"), 0);
    qb::http::test::TlsClosingPeer closes{4}; // the transport comes up, and drops before the client is connected
    struct {
        char const   *name;
        std::uint16_t port;
    } const ways[] = {
        {"refused", qb::http::test::ephemeral_port()},
        {"timed out", silent.local_endpoint().port()},
        {"dropped", closes.port()},
    };
    for (auto const &way : ways) {
        SCOPED_TRACE(way.name);
        // of a block of its own: no weak reference keeps it from the reader of freed memory
        std::shared_ptr<qb::http2::Client> client(new qb::http2::Client("https://127.0.0.1:" + std::to_string(way.port)));
        client->set_verify_peer(false);
        client->set_connect_timeout(way.name == std::string("timed out") ? 50ms : 20s);
        Seen        seen;
        std::string read;
        int         told = 0;
        client->enable_auto_reconnect(soon([&, held = std::make_shared<Held>(seen), text = std::string(200, 'x')](int, qb::duration) {
            ++told;
            client.reset();
            EXPECT_EQ(seen.ends, 0) << "it ended under its own call";
            read = text;
        }));
        std::function<void(qb::http::Response)> again = [&](qb::http::Response const &) {
            if (client)
                static_cast<void>(client->push_request(get("/ok"), again));
        };
        ASSERT_TRUE(client->push_request(get("/ok"), again));
        EXPECT_TRUE(pump([&] { return seen.ends > 0; }, 30s)) << "told " << told << " times";
        EXPECT_EQ(told, 1);
        EXPECT_EQ(read, std::string(200, 'x'));
        turns();
        EXPECT_EQ(seen.ends, 1);
    }
}

// The hook is a callback as the others are: what it pushes is never answered inside its own push.
TEST(Http2RetryHook, WhatItPushesIsAnsweredOnTheClientsTurn) {
    using namespace closure_end_test;
    qb::io::async::init();
    auto        client = Http2{}.client();
    auto *const raw    = client.get();
    bool        inside = false, pushed = false;
    std::string heard;
    const auto  hears = [&](char const *const what) {
        return [&, what](auto const &) {
            EXPECT_FALSE(inside) << what << " was answered inside the hook that pushed it";
            heard += what;
        };
    };
    raw->enable_auto_reconnect(soon([&](int, qb::duration) {
        if (std::exchange(pushed, true))
            return;
        inside = true;
        EXPECT_TRUE(raw->push_requests({}, hears("batch ")));
        EXPECT_TRUE(raw->push_request(get("https://elsewhere.invalid/"), hears("refused ")));
        inside = false;
    }));
    retries_until(client, [&] { return heard.size() >= 14; });
    EXPECT_EQ(heard, "batch refused ") << "each once, in their order";
}

// The hook nobody replaced ends in the client's destructor, the client whole: what it pushes is refused, and what it arms
// is not kept.
TEST(Http2RetryHookEnd, TheHookOfADestroyedClientEndsWhileTheClientIsWhole) {
    using namespace closure_end_test;
    qb::io::async::init();
    auto        client = Http2{}.client();
    auto *const raw    = client.get();
    Seen        seen, armed_there, refused_there;
    int         answered = 0;
    {
        auto held  = std::make_shared<Held>(seen);
        held->then = [&, raw] {
            static_cast<void>(raw->push_request(get("/ok"), [&answered](qb::http::Response const &response) {
                EXPECT_EQ(response.status(), qb::http::status::SERVICE_UNAVAILABLE);
                ++answered;
            }));
            raw->enable_auto_reconnect(soon([other = std::make_shared<Held>(armed_there)](int, qb::duration) {}));
            EXPECT_EQ(armed_there.ends, 1);
            EXPECT_FALSE(raw->connect([other = std::make_shared<Held>(refused_there)](bool, std::string const &) {}));
        };
        raw->enable_auto_reconnect(soon([held = std::move(held)](int, qb::duration) {}));
    }
    client.reset();
    EXPECT_EQ(seen.ends, 1);
    EXPECT_EQ(answered, 1);
    EXPECT_EQ(refused_there.ends, 1); // put aside by the client, which has yet to end what it put aside
}

// ---- detail::callable_place, where a callable is replaced with no memory asked for
namespace closure_end_test {

using Place = qb::http::detail::callable_place<std::function<void()>>;

/// Calls what @p place holds now.
inline void
call(Place &place) {
    place.use([](std::function<void()> &held) { held(); });
}

/// A callable that adds @p name to @p told when it is called, and runs @p at_its_end as the last copy of it ends.
[[nodiscard]] inline std::function<void()>
named(std::string &told, char const name, std::function<void()> at_its_end = {}) {
    struct Ends {
        std::function<void()> then;
        ~Ends() {
            if (then)
                then();
        }
    };
    return [&told, name, held = std::shared_ptr<Ends>(new Ends{std::move(at_its_end)})] {
        told += name;
    };
}

} // namespace closure_end_test

// Each one's end sets the next: the last set is the one kept, and each ended once, out of a call of it.
TEST(CallablePlace, WhatTheEndOfTheReplacedOneSetsIsKept) {
    using namespace closure_end_test;
    std::string told, ended;
    Place       place;
    call(place); // empty: nothing is called
    place.set(named(told, 'a', [&] {
        ended += 'a';
        call(place); // the latest set, which waits for this end
        place.set(named(told, 'c', [&] {
            ended += 'c';
            place.set(named(told, 'e'));
        }));
        place.set(named(told, 'd')); // ends c, whose end sets e: set last
        call(place);
    }));
    call(place);
    place.set(named(told, 'b', [&] { ended += 'b'; }));
    call(place);
    EXPECT_EQ(told, "abee");
    EXPECT_EQ(ended, "abc");
    place.set(nullptr);
    call(place);
    EXPECT_EQ(told, "abee");
}

// A std::function may move a small closure by copying it, and end the copy left behind while the place is being filled.
TEST(CallablePlace, WhatTheEndOfACopyLeftBehindSetsIsKept) {
    using namespace closure_end_test;
    struct Told {
        Place       place;
        std::string told;
        bool        armed = false;
    } told;
    struct Small {
        Told *at;
        explicit Small(Told &to) noexcept
            : at(&to) {}
        Small(Small const &) noexcept = default;
        ~Small() {
            if (std::exchange(at->armed, false))
                at->place.set([to = at] { to->told += 'c'; });
        }
        void
        operator()() const {
            at->told += 'a';
        }
    };
    told.place.set(Small{told});
    call(told.place);
    told.armed = true;
    told.place.set([&told] { told.told += 'b'; });
    EXPECT_FALSE(told.armed);
    call(told.place);
    EXPECT_EQ(told.told, "ac");
}

// Replaced under its own call, it ends once that has returned; called again meanwhile, it is the latest set that is.
TEST(CallablePlace, WhatACallSetsIsCalledAtOnceAndTheOneThatRunsEndsAfterItsCall) {
    using namespace closure_end_test;
    std::string told;
    int         depth = 0, ended_in_its_call = 0, ends = 0;
    Place       place;
    place.set([&, held = named(told, 'a', [&] {
                      ++ends;
                      ended_in_its_call += depth;
                  })] {
        ++depth;
        held();
        if (told.size() == 1) {
            call(place); // itself, again
            place.set(named(told, 'b'));
            call(place);
            place.set(named(told, 'c'));
            call(place);
        }
        --depth;
    });
    call(place);
    EXPECT_EQ(told, "aabc");
    EXPECT_EQ(ends, 1);
    EXPECT_EQ(ended_in_its_call, 0);
    call(place);
    EXPECT_EQ(told, "aabcc");
}
