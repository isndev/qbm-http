/**
 * @file qbm/http/tests/system/http2/http2-unclean-end.cpp
 * @brief The HTTP/2 client and server session name the error their connection ended with (Huly QB-1284).
 *
 * qb-io tells a connection's end with its reason and, for a reset, a refused write or the event loop's kill, the system's
 * error. The HTTP/2 client failed every request of a connection that ended so with "Connection lost" alone, and the
 * server session logged "Disconnected by peer." for every end of reason 0 -- the loop's kill included, which is no
 * peer's doing. Both now name the error: the client "Connection lost: <message>", the session's WARN line
 * "Disconnected: <message> (reason code 0)". A clean end keeps its words.
 *
 * Each peer is raw, on the test's side of the loopback: a TLS server (ALPN h2) that answers the client's preface with an
 * empty SETTINGS, waits for its request's HEADERS and resets the connection; a TLS client (ALPN h2) that sends the
 * preface and resets -- or closes. What the server session logged is read from a log of the case's own (`log_of()`, as
 * the GOAWAY cases capture it).
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <random>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <vector>

#include <gtest/gtest.h>

#if !defined(_WIN32)
#include <unistd.h> // close()
#endif

#include "../../shared/loopback_server.h"
#include "../../shared/ssl_test_resource.h"

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <qb/io.h>
#include <qb/io/tcp/ssl/listener.h>
#include <qb/io/tcp/ssl/socket.h>
#include <qbm/http/http.h>

using namespace std::chrono_literals;
using qb::http::test::ServerThread;

namespace http2_unclean_end_test {

using steady = std::chrono::steady_clock;

/// OpenSSL's own reason for a TLS end without close_notify -- what qb-io's message carries -- in the wording of the OpenSSL
/// the test runs with (it differs between versions for other ends: never a literal).
[[nodiscard]] inline std::string
unexpected_eof_reason() {
    const char *const text = ERR_reason_error_string(ERR_PACK(ERR_LIB_SSL, 0, SSL_R_UNEXPECTED_EOF_WHILE_READING));
    return text ? text : "unexpected eof while reading";
}

/// The error a reset is told with, as the system names it.
[[nodiscard]] inline std::error_code
reset_error() {
#ifdef _WIN32
    return {WSAECONNRESET, std::system_category()};
#else
    return {ECONNRESET, std::system_category()};
#endif
}

/// Pumps the thread's loop until @p done holds, @p budget at most.
template <typename Pred>
[[nodiscard]] bool
pump_until(Pred &&done, std::chrono::milliseconds const budget) {
    const auto deadline = steady::now() + budget;
    while (!done()) {
        if (steady::now() >= deadline)
            return false;
        qb::io::async::run(EVRUN_NOWAIT);
    }
    return true;
}

/// Resets @p socket: a close with a linger of zero and no shutdown first, an RST alone.
inline void
reset(qb::io::tcp::ssl::socket &socket) {
    struct linger hard{};
    hard.l_onoff  = 1;
    hard.l_linger = 0;
    static_cast<void>(socket.set_optval(SOL_SOCKET, SO_LINGER, hard));
    socket.close(QB_SD_NONE);
}

/// A TLS server peer, ALPN h2, on its own thread: one connection, the client's preface answered with an empty SETTINGS,
/// and once a HEADERS frame of the client's AND its acknowledgement of that SETTINGS have arrived, the connection reset
/// (or ended with a bare FIN). Ended before the acknowledgement, the client's write of it met the reset first
/// ("Broken pipe"), or left octets unread at a FIN, which the peer's close turned into a reset (review XH-B's F1: 11 red
/// in 1000 iterations): the case's premise -- everything the client writes read, then the end -- is observed, not timed.
class ResettingH2Peer {
public:
    /// @p bare: the peer ends with a FIN and no close_notify instead of a reset.
    explicit ResettingH2Peer(bool const bare = false)
        : _bare(bare) {
        _listener.init(qb::io::ssl::Context::server(qb::http::test::ssl_cert_path(), qb::http::test::ssl_key_path()).alpn({"h2"}));
        if (_listener.listen_v4(0, "127.0.0.1") != 0 || _listener.set_nonblocking(true) != 0)
            return;
        port    = _listener.local_endpoint().port();
        _thread = std::thread([this] { serve(); });
    }

    ~ResettingH2Peer() {
        _release = true;
        if (_thread.joinable())
            _thread.join();
    }

    ResettingH2Peer(ResettingH2Peer const &)            = delete;
    ResettingH2Peer &operator=(ResettingH2Peer const &) = delete;

    std::uint16_t     port = 0;
    std::atomic<bool> headers_read{false};   ///< a HEADERS frame of the client's arrived before the reset
    std::atomic<bool> settings_acked{false}; ///< the client's SETTINGS acknowledgement arrived before the reset
    std::atomic<bool> reset_sent{false};

private:
    void
    serve() {
        const auto deadline = steady::now() + 10s;
        while (!_release && steady::now() < deadline) {
            qb::io::tcp::ssl::socket socket;
            if (_listener.accept(socket) != 0 || !socket.is_open()) {
                std::this_thread::sleep_for(1ms);
                continue;
            }
            static_cast<void>(socket.set_nonblocking(true));
            while (!socket.handshake_complete() && !_release && steady::now() < deadline) {
                if (socket.do_handshake() < 0)
                    return;
                if (!socket.handshake_complete())
                    std::this_thread::sleep_for(1ms);
            }
            static constexpr unsigned char settings[] = {0, 0, 0, 0x4, 0, 0, 0, 0, 0}; // an empty SETTINGS frame
            static_cast<void>(socket.write(settings, sizeof(settings)));
            std::string input;
            while (!(headers_read && settings_acked) && !_release && steady::now() < deadline) {
                char      buffer[4096];
                const int n = socket.read(buffer, sizeof(buffer));
                if (n > 0)
                    input.append(buffer, static_cast<std::size_t>(n));
                else
                    std::this_thread::sleep_for(1ms);
                headers_read   = has_frame(input, 0x1, 0x0);
                settings_acked = has_frame(input, 0x4, 0x1);
            }
            if (_bare) {
                socket.quiet_shutdown(); // no close_notify: the client reads a TLS end its peer cut
                static_cast<void>(socket.disconnect());
            } else {
                reset(socket);
            }
            reset_sent = true;
            return;
        }
    }

    /// Whether @p input -- the client's preface, then its frames -- holds a frame of @p type whose flags hold @p flags.
    [[nodiscard]] static bool
    has_frame(std::string const &input, unsigned char const type, unsigned char const flags) {
        constexpr std::size_t preface = 24;
        std::size_t           at      = preface;
        while (input.size() >= preface && at + 9 <= input.size()) {
            const auto length = (std::size_t{static_cast<unsigned char>(input[at])} << 16)
                                | (std::size_t{static_cast<unsigned char>(input[at + 1])} << 8)
                                | std::size_t{static_cast<unsigned char>(input[at + 2])};
            if (static_cast<unsigned char>(input[at + 3]) == type && (static_cast<unsigned char>(input[at + 4]) & flags) == flags)
                return true;
            at += 9 + length;
        }
        return false;
    }

    bool const                 _bare;
    qb::io::tcp::ssl::listener _listener;
    std::atomic<bool>          _release{false};
    std::thread                _thread; // last: started once every member it reads is built
};

} // namespace http2_unclean_end_test

TEST(Http2UncleanEnd, TheClientNamesTheErrorItsConnectionEndedWith) {
    ASSERT_TRUE(qb::http::test::certs_available());
    qb::io::async::init();
    http2_unclean_end_test::ResettingH2Peer peer;
    ASSERT_NE(peer.port, 0);
    int         answers = 0; // declared before the client: its destructor answers what it still holds
    std::string body;
    {
        auto client = qb::http2::make_client("https://127.0.0.1:" + std::to_string(peer.port));
        client->set_verify_peer(false); // the test's self-signed identity
        qb::http::Request request{qb::io::uri{"https://127.0.0.1:" + std::to_string(peer.port) + "/lost"}};
        ASSERT_TRUE(client->push_request(std::move(request), [&](qb::http::Response response) {
            ++answers;
            body = response.body().as<std::string>();
        }));
        ASSERT_TRUE(http2_unclean_end_test::pump_until([&] { return answers != 0; }, 10s)) << "the client never answered";
    }
    ASSERT_TRUE(peer.headers_read) << "the case proves nothing: the request never reached the peer before its reset";
    ASSERT_TRUE(peer.settings_acked) << "the case proves nothing: the peer ended before it read the client's acknowledgement";
    EXPECT_EQ(answers, 1);
    EXPECT_NE(body.find("Connection lost"), std::string::npos) << body;
    EXPECT_NE(body.find(http2_unclean_end_test::reset_error().message()), std::string::npos)
        << "the client did not name the error its connection ended with: " << body;
}

// A TLS end without close_notify: qb-io tells `stream_truncated` with OpenSSL's reason as its message, and the client
// names both (Huly QB-1284).
TEST(Http2UncleanEnd, TheClientNamesQbIosMessageWithTheError) {
    ASSERT_TRUE(qb::http::test::certs_available());
    qb::io::async::init();
    http2_unclean_end_test::ResettingH2Peer peer{true};
    ASSERT_NE(peer.port, 0);
    int         answers = 0;
    std::string body;
    {
        auto client = qb::http2::make_client("https://127.0.0.1:" + std::to_string(peer.port));
        client->set_verify_peer(false);
        qb::http::Request request{qb::io::uri{"https://127.0.0.1:" + std::to_string(peer.port) + "/lost"}};
        ASSERT_TRUE(client->push_request(std::move(request), [&](qb::http::Response response) {
            ++answers;
            body = response.body().as<std::string>();
        }));
        ASSERT_TRUE(http2_unclean_end_test::pump_until([&] { return answers != 0; }, 10s)) << "the client never answered";
    }
    ASSERT_TRUE(peer.headers_read) << "the case proves nothing: the request never reached the peer before its end";
    ASSERT_TRUE(peer.settings_acked) << "the case proves nothing: the peer ended before it read the client's acknowledgement";
    EXPECT_NE(body.find("Connection lost"), std::string::npos) << body;
    EXPECT_NE(body.find(http2_unclean_end_test::unexpected_eof_reason()), std::string::npos) << "qb-io's message is not named: " << body;
}

#ifdef QB_WITH_LOGGING
namespace http2_unclean_end_test {

class Server;

/// Counts its own construction and destruction on its server, read from the test's thread.
class Session : public qb::http2::use<Session>::session<Server> {
public:
    explicit Session(Server &server);
    ~Session();

private:
    Server &_owner;
};

class Server : public qb::http2::use<Server>::server<Session> {
public:
    std::atomic<int> created{0};
    std::atomic<int> destroyed{0};

    Server() {
        router().get("/", [](auto ctx) {
            ctx->response().status() = qb::http::status::NO_CONTENT;
            ctx->complete();
        });
        router().compile();
    }
};

inline Session::Session(Server &server)
    : session(server)
    , _owner(server) {
    ++_owner.created;
}

inline Session::~Session() {
    ++_owner.destroyed;
}

/// What the process logged while @p body ran, INFO lines included: a log of its own (the capture of
/// http2-server-goaway.cpp), then the process's own file and threshold again.
/// The current threshold of the process's log: the lowest level it writes.
[[nodiscard]] inline qb::io::log::Level
log_level() {
    for (const auto level : {qb::io::log::Level::DEBUG, qb::io::log::Level::VERBOSE, qb::io::log::Level::INFO, qb::io::log::Level::WARN})
        if (nanolog::is_logged(level))
            return level;
    return qb::io::log::Level::CRIT;
}

[[nodiscard]] std::string
log_of(const std::function<void()> &body) {
    const auto      dir = std::filesystem::temp_directory_path() / ("qbm-http-h2-unclean-" + std::to_string(std::random_device{}()));
    std::error_code ec;
    EXPECT_TRUE(std::filesystem::create_directory(dir, ec)) << ec.message();
    const auto base  = dir / "capture";
    const auto level = log_level();
    qb::io::log::init(base.string(), 64);
    qb::io::log::setLevel(qb::io::log::Level::INFO); // the session's own close is an INFO line
    EXPECT_TRUE(nanolog::log_file_opened());
    EXPECT_TRUE(nanolog::is_logged(qb::io::log::Level::INFO));
    body();
    qb::io::log::init("./qb", 512);
    qb::io::log::setLevel(level);
    std::string content;
    {
        std::ifstream      in(base.string() + ".1.log", std::ios::binary);
        std::ostringstream bytes;
        bytes << in.rdbuf();
        content = bytes.str();
    }
    std::filesystem::remove_all(dir, ec);
    return content;
}

/// A raw TLS client, ALPN h2: the connection preface and an empty SETTINGS, then -- once the server's SETTINGS and its
/// acknowledgement of ours are read, so that the server has nothing left to write -- a reset, or a close (its FIN). A
/// server still writing when the peer is gone is told the write's error instead (a broken pipe), whatever the end.
inline bool
preface_then_end(std::uint16_t port, int const how, std::function<bool()> const &session_up) {
    const bool               reset_it = how == 1; // 0: close_notify and FIN; 1: a reset; 2: a FIN without close_notify
    qb::io::tcp::ssl::socket socket{qb::io::ssl::Context::client().alpn({"h2"})};
    socket.set_insecure();
    if (socket.connect_v4("127.0.0.1", port) != 0 || socket.get_alpn_selected_protocol() != "h2")
        return false;
    static constexpr std::string_view preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    std::string                       bytes(preface);
    bytes.append(std::string_view("\0\0\0\x04\0\0\0\0\0", 9)); // an empty SETTINGS frame
    if (socket.write(bytes.data(), bytes.size()) != static_cast<int>(bytes.size()))
        return false;
    static_cast<void>(socket.set_nonblocking(true));
    const auto  deadline = steady::now() + 5s;
    std::string in;
    bool        acked = false, settings = false;
    while (!(acked && settings) && steady::now() < deadline) {
        char      buffer[4096];
        const int n = socket.read(buffer, sizeof(buffer));
        if (n > 0)
            in.append(buffer, static_cast<std::size_t>(n));
        else
            std::this_thread::sleep_for(1ms);
        std::size_t at = 0;
        while (at + 9 <= in.size()) {
            const auto length = (std::size_t{static_cast<unsigned char>(in[at])} << 16)
                                | (std::size_t{static_cast<unsigned char>(in[at + 1])} << 8)
                                | std::size_t{static_cast<unsigned char>(in[at + 2])};
            if (static_cast<unsigned char>(in[at + 3]) == 0x4) {
                if ((static_cast<unsigned char>(in[at + 4]) & 0x1) != 0)
                    acked = true;
                else
                    settings = true;
            }
            at += 9 + length;
        }
    }
    while (!session_up() && steady::now() < deadline)
        std::this_thread::sleep_for(1ms);
    if (!(acked && settings))
        return false;
    if (reset_it) {
        reset(socket);
    } else {
        if (how == 2)
            socket.quiet_shutdown(); // no close_notify
        static_cast<void>(socket.disconnect());
    }
    return true;
}

} // namespace http2_unclean_end_test

// The session told "Disconnected by peer." for every end of reason 0, the loop's kill included, which is no peer's
// doing. An end with an error is now told by it -- a reset here, the same line the kill takes (its error, EBADF or
// ENOMEM) -- and a clean end keeps its words.
TEST(Http2UncleanEnd, TheServerSessionLogsTheErrorItsConnectionEndedWith) {
    ASSERT_TRUE(qb::http::test::certs_available());
    const std::string cert = qb::http::test::ssl_cert_path().string();
    const std::string key  = qb::http::test::ssl_key_path().string();
    std::string       reset_line, fin_line, bare_line;
    for (const int how : {1, 0, 2}) {
        std::string &line = how == 1 ? reset_line : how == 0 ? fin_line : bare_line;
        const auto   log  = http2_unclean_end_test::log_of([&] {
            ServerThread<http2_unclean_end_test::Server> server([cert, key](http2_unclean_end_test::Server &srv) -> bool {
                srv.transport().init(qb::io::ssl::Context::server(cert, key).alpn({"h2"}));
                if (srv.transport().listen_v4(0, "127.0.0.1") != 0)
                    return false;
                srv.start();
                return true;
            });
            ASSERT_TRUE(server.ready());
            auto &srv = server.server();
            ASSERT_TRUE(http2_unclean_end_test::preface_then_end(server.port(), how, [&] { return srv.created.load() == 1; }));
            const auto deadline = http2_unclean_end_test::steady::now() + 5s;
            while (srv.destroyed.load() == 0 && http2_unclean_end_test::steady::now() < deadline)
                std::this_thread::sleep_for(1ms);
            EXPECT_EQ(srv.destroyed.load(), 1) << "the session never ended";
        });
        for (std::size_t at = log.find("Disconnected"); at != std::string::npos; at = log.find("Disconnected", at + 1)) {
            line = log.substr(at, log.find('\n', at) - at);
            break;
        }
    }
    std::cout << "[  LOGGED  ] reset: \"" << reset_line << "\"; FIN: \"" << fin_line << "\"; FIN without close_notify: \"" << bare_line
              << "\"\n";
    EXPECT_NE(bare_line.find(http2_unclean_end_test::unexpected_eof_reason()), std::string::npos)
        << "the session's line for a TLS end without close_notify does not name qb-io's message: " << bare_line;
    EXPECT_NE(reset_line.find("Disconnected: " + http2_unclean_end_test::reset_error().message()), std::string::npos)
        << "the session's line for a reset does not name its error: " << reset_line;
    EXPECT_EQ(reset_line.find("Disconnected by peer"), std::string::npos) << reset_line;
    EXPECT_NE(fin_line.find("Disconnected by peer."), std::string::npos) << "a clean end lost its words: " << fin_line;
}

// The session's own close after its last response -- `close_after_deliver()`, here the HTTP/1.1 fallback's one exchange
// -- ends with reason 0 and no error, as a peer's end does: it was logged "Disconnected by peer." at WARN (review XH-A's
// F9). It is told as the session's own, at INFO.
TEST(Http2UncleanEnd, TheServerSessionTellsItsOwnCloseAfterDeliveringApartFromThePeers) {
    ASSERT_TRUE(qb::http::test::certs_available());
    const std::string cert = qb::http::test::ssl_cert_path().string();
    const std::string key  = qb::http::test::ssl_key_path().string();
    std::string       response;
    const auto        log = http2_unclean_end_test::log_of([&] {
        ServerThread<http2_unclean_end_test::Server> server([cert, key](http2_unclean_end_test::Server &srv) -> bool {
            srv.transport().init(qb::io::ssl::Context::server(cert, key).alpn({"h2", "http/1.1"}));
            if (srv.transport().listen_v4(0, "127.0.0.1") != 0)
                return false;
            srv.start();
            return true;
        });
        ASSERT_TRUE(server.ready());
        auto                    &srv = server.server();
        qb::io::tcp::ssl::socket socket{qb::io::ssl::Context::client().alpn({"http/1.1"})};
        socket.set_insecure();
        ASSERT_EQ(socket.connect_v4("127.0.0.1", server.port()), 0);
        const std::string request = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
        ASSERT_EQ(socket.write(request.data(), request.size()), static_cast<int>(request.size()));
        static_cast<void>(socket.set_nonblocking(true));
        const auto deadline = http2_unclean_end_test::steady::now() + 5s;
        // Read to the server's end: its response, then its close (the session closes after delivering it).
        for (bool ended = false; !ended && http2_unclean_end_test::steady::now() < deadline;) {
            char      buffer[1024];
            const int n = socket.read(buffer, sizeof(buffer));
            if (n > 0)
                response.append(buffer, static_cast<std::size_t>(n));
            else if (n < 0 && !qb::io::socket::not_recv_error(qb::io::socket::get_last_errno()))
                ended = true; // the server's end: an EOF reads as -1 with no error
            else
                std::this_thread::sleep_for(1ms);
        }
        static_cast<void>(socket.disconnect());
        while (srv.destroyed.load() == 0 && http2_unclean_end_test::steady::now() < deadline)
            std::this_thread::sleep_for(1ms);
        EXPECT_EQ(srv.destroyed.load(), 1) << "the session never ended";
    });
    std::string       line;
    if (const auto at = log.find("Disconnected"); at != std::string::npos)
        line = log.substr(at, log.find('\n', at) - at);
    std::cout << "[  LOGGED  ] the session's own close: \"" << line << "\"\n";
    ASSERT_NE(response.find("HTTP/1.1 204"), std::string::npos) << "the case proves nothing: no HTTP/1.1 exchange -- " << response;
    EXPECT_NE(line.find("closed by the session after delivering its last response"), std::string::npos) << line;
    EXPECT_EQ(line.find("Disconnected by peer"), std::string::npos) << line;
}

// The client's own line for the end of its connection names the error it ended with (review XH-B's F10): it said the
// reason alone, "Disconnected (reason: 0)", for a reset as for a clean end.
TEST(Http2UncleanEnd, TheClientLogsTheErrorItsConnectionEndedWith) {
    ASSERT_TRUE(qb::http::test::certs_available());
    qb::io::async::init();
    int        answers = 0;
    bool       read    = false;
    const auto log     = http2_unclean_end_test::log_of([&] {
        http2_unclean_end_test::ResettingH2Peer peer;
        ASSERT_NE(peer.port, 0);
        {
            auto client = qb::http2::make_client("https://127.0.0.1:" + std::to_string(peer.port));
            client->set_verify_peer(false);
            client->set_auto_reconnect(false);
            ASSERT_TRUE(client->push_request(qb::http::Request{qb::io::uri{"https://127.0.0.1:" + std::to_string(peer.port) + "/lost"}},
                                             [&](qb::http::Response) { ++answers; }));
            ASSERT_TRUE(http2_unclean_end_test::pump_until([&] { return answers != 0; }, 10s)) << "the client never answered";
        }
        read = peer.headers_read && peer.settings_acked;
    });
    ASSERT_TRUE(read) << "the case proves nothing: the peer ended before it read what the client wrote";
    std::string line;
    if (const auto at = log.find("Disconnected (reason: "); at != std::string::npos)
        line = log.substr(at, log.find('\n', at) - at);
    std::cout << "[  LOGGED  ] the client's end: \"" << line << "\"\n";
    EXPECT_NE(line.find(": " + http2_unclean_end_test::reset_error().message()), std::string::npos) << "the error is not named: " << line;
}

// The same close after an HTTP/1.1 request the session refuses -- a header section past its limits, answered 431
// `Connection: close` (http1_refuse_request()) -- is the session's own too, told at INFO (review XH-B's F10: no case read
// this call of close_after_delivering()).
TEST(Http2UncleanEnd, TheServerSessionTellsItsOwnCloseAfterARefusedHttp1Request) {
    ASSERT_TRUE(qb::http::test::certs_available());
    const std::string cert = qb::http::test::ssl_cert_path().string();
    const std::string key  = qb::http::test::ssl_key_path().string();
    std::string       response;
    const auto        log = http2_unclean_end_test::log_of([&] {
        ServerThread<http2_unclean_end_test::Server> server([cert, key](http2_unclean_end_test::Server &srv) -> bool {
            srv.transport().init(qb::io::ssl::Context::server(cert, key).alpn({"h2", "http/1.1"}));
            if (srv.transport().listen_v4(0, "127.0.0.1") != 0)
                return false;
            srv.start();
            return true;
        });
        ASSERT_TRUE(server.ready());
        auto                    &srv = server.server();
        qb::io::tcp::ssl::socket socket{qb::io::ssl::Context::client().alpn({"http/1.1"})};
        socket.set_insecure();
        ASSERT_EQ(socket.connect_v4("127.0.0.1", server.port()), 0);
        const std::string request = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Large: " + std::string(256 * 1024, 'h') + "\r\n\r\n";
        static_cast<void>(socket.set_nonblocking(true));
        const auto deadline = http2_unclean_end_test::steady::now() + 5s;
        for (std::size_t sent = 0; sent < request.size() && http2_unclean_end_test::steady::now() < deadline;) {
            const int n = socket.write(request.data() + sent, request.size() - sent);
            if (n > 0)
                sent += static_cast<std::size_t>(n);
            else if (n < 0 && !qb::io::socket::not_recv_error(qb::io::socket::get_last_errno()))
                break; // the server refused and closed before the rest: its answer is still to read
            else
                std::this_thread::sleep_for(1ms);
        }
        for (bool ended = false; !ended && http2_unclean_end_test::steady::now() < deadline;) {
            char      buffer[1024];
            const int n = socket.read(buffer, sizeof(buffer));
            if (n > 0)
                response.append(buffer, static_cast<std::size_t>(n));
            else if (n < 0 && !qb::io::socket::not_recv_error(qb::io::socket::get_last_errno()))
                ended = true;
            else
                std::this_thread::sleep_for(1ms);
        }
        static_cast<void>(socket.disconnect());
        while (srv.destroyed.load() == 0 && http2_unclean_end_test::steady::now() < deadline)
            std::this_thread::sleep_for(1ms);
        EXPECT_EQ(srv.destroyed.load(), 1) << "the session never ended";
    });
    std::string       line;
    if (const auto at = log.find("Disconnected"); at != std::string::npos)
        line = log.substr(at, log.find('\n', at) - at);
    std::cout << "[  LOGGED  ] the session's own close after a refusal: \"" << line << "\"\n";
    ASSERT_NE(response.find("HTTP/1.1 431"), std::string::npos) << "the case proves nothing: no refusal -- " << response.substr(0, 200);
    EXPECT_NE(line.find("closed by the session after delivering its last response"), std::string::npos) << line;
}
#endif

// ------------------------------------------------------------------------------------------------ the loop's kill
#if !defined(_WIN32) && defined(NDEBUG)
namespace http2_unclean_end_test {

class ListeningServer;

class ListeningSession : public qb::http2::use<ListeningSession>::session<ListeningServer> {
public:
    explicit ListeningSession(ListeningServer &server)
        : session(server) {}
};

/// Records what the server is told when its listening socket ends.
class ListeningServer : public qb::http2::use<ListeningServer>::server<ListeningSession> {
public:
    std::atomic<int> reason{-99};
    std::atomic<int> error{-99};
    std::atomic<int> told{0};

    ListeningServer() {
        router().compile();
    }

    void
    on(qb::http::event::disconnected &&event) {
        reason = event.reason;
        error  = event.error_code.value();
        ++told;
    }
};

} // namespace http2_unclean_end_test

// The HTTP/2 server's listening socket killed by its loop -- its descriptor closed behind it, on a loop built on the
// poll backend (`QB_EV_BACKEND`), which tells it (POLLNVAL; kqueue and epoll drop it): the server is told the end with
// its error, EBADF (Huly QB-1284). A Release build on POSIX: libev asserts on a killed descriptor otherwise.
TEST(Http2UncleanEnd, AServerWhoseLoopKillsItsListenerIsToldTheError) {
    ASSERT_TRUE(qb::http::test::certs_available());
    const std::string cert = qb::http::test::ssl_cert_path().string();
    const std::string key  = qb::http::test::ssl_key_path().string();
    ASSERT_EQ(::setenv("QB_EV_BACKEND", "poll", 1), 0);
#ifdef QB_WITH_LOGGING
    const auto log = http2_unclean_end_test::log_of([&] {
#else
    {
#endif
        ServerThread<http2_unclean_end_test::ListeningServer> server([cert, key](http2_unclean_end_test::ListeningServer &srv) -> bool {
            srv.transport().init(qb::io::ssl::Context::server(cert, key).alpn({"h2"}));
            if (srv.transport().listen_v4(0, "127.0.0.1") != 0)
                return false;
            srv.start();
            return true;
        });
        ASSERT_TRUE(server.ready());
        auto     &srv = server.server();
        int const fd  = static_cast<int>(srv.transport().native_handle());
        ASSERT_GE(fd, 0);
        ::close(fd); // the number stays free until the server's end: nothing else opens one meanwhile
        const auto deadline = http2_unclean_end_test::steady::now() + 5s;
        while (srv.told == 0 && http2_unclean_end_test::steady::now() < deadline)
            std::this_thread::sleep_for(1ms);
        std::cout << "[   TOLD   ] the listener killed: reason " << srv.reason << ", error " << srv.error << '\n';
        EXPECT_EQ(srv.told, 1);
        EXPECT_EQ(srv.reason, 0);
        EXPECT_EQ(srv.error, EBADF) << "the server was not told the listener's error";
#ifdef QB_WITH_LOGGING
    });
    // Its line names the error too (review XH-B's F10): it said "Reason: 0" alone.
    std::string line;
    if (const auto at = log.find("HTTP/2 server disconnected"); at != std::string::npos)
        line = log.substr(at, log.find('\n', at) - at);
    std::cout << "[  LOGGED  ] the listener killed: \"" << line << "\"\n";
    EXPECT_NE(line.find(std::error_code(EBADF, std::system_category()).message()), std::string::npos) << "the error is not named: " << line;
#else
    }
#endif
    ASSERT_EQ(::unsetenv("QB_EV_BACKEND"), 0);
}
#endif
