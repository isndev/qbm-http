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

#include "../../shared/loopback_server.h"
#include "../../shared/ssl_test_resource.h"

#include <qb/io.h>
#include <qb/io/tcp/ssl/listener.h>
#include <qb/io/tcp/ssl/socket.h>
#include <qbm/http/http.h>

using namespace std::chrono_literals;
using qb::http::test::ServerThread;

namespace http2_unclean_end_test {

using steady = std::chrono::steady_clock;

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
/// and once a HEADERS frame of the client's has arrived, the connection reset.
class ResettingH2Peer {
public:
    ResettingH2Peer() {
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
    std::atomic<bool> headers_read{false}; ///< a HEADERS frame of the client's arrived before the reset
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
            while (!headers_read && !_release && steady::now() < deadline) {
                char      buffer[4096];
                const int n = socket.read(buffer, sizeof(buffer));
                if (n > 0)
                    input.append(buffer, static_cast<std::size_t>(n));
                else
                    std::this_thread::sleep_for(1ms);
                headers_read = has_headers(input);
            }
            reset(socket);
            reset_sent = true;
            return;
        }
    }

    /// Whether @p input -- the client's preface, then its frames -- holds a HEADERS frame.
    [[nodiscard]] static bool
    has_headers(std::string const &input) {
        constexpr std::size_t preface = 24;
        std::size_t           at      = preface;
        while (input.size() >= preface && at + 9 <= input.size()) {
            const auto length = (std::size_t{static_cast<unsigned char>(input[at])} << 16)
                                | (std::size_t{static_cast<unsigned char>(input[at + 1])} << 8)
                                | std::size_t{static_cast<unsigned char>(input[at + 2])};
            if (static_cast<unsigned char>(input[at + 3]) == 0x1)
                return true;
            at += 9 + length;
        }
        return false;
    }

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
    EXPECT_EQ(answers, 1);
    EXPECT_NE(body.find("Connection lost"), std::string::npos) << body;
    EXPECT_NE(body.find(http2_unclean_end_test::reset_error().message()), std::string::npos)
        << "the client did not name the error its connection ended with: " << body;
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

/// What the process logged while @p body ran: a log of its own (the capture of http2-server-goaway.cpp), then the
/// process's own file again.
[[nodiscard]] std::string
log_of(const std::function<void()> &body) {
    const auto      dir = std::filesystem::temp_directory_path() / ("qbm-http-h2-unclean-" + std::to_string(std::random_device{}()));
    std::error_code ec;
    EXPECT_TRUE(std::filesystem::create_directory(dir, ec)) << ec.message();
    const auto base = dir / "capture";
    qb::io::log::init(base.string(), 64);
    EXPECT_TRUE(nanolog::log_file_opened());
    EXPECT_TRUE(nanolog::is_logged(qb::io::log::Level::WARN));
    body();
    qb::io::log::init("./qb", 512);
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
preface_then_end(std::uint16_t port, bool reset_it, std::function<bool()> const &session_up) {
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
    if (reset_it)
        reset(socket);
    else
        static_cast<void>(socket.disconnect());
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
    std::string       reset_line, fin_line;
    for (const bool reset_it : {true, false}) {
        std::string &line = reset_it ? reset_line : fin_line;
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
            ASSERT_TRUE(http2_unclean_end_test::preface_then_end(server.port(), reset_it, [&] { return srv.created.load() == 1; }));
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
    std::cout << "[  LOGGED  ] reset: \"" << reset_line << "\"; FIN: \"" << fin_line << "\"\n";
    EXPECT_NE(reset_line.find("Disconnected: " + http2_unclean_end_test::reset_error().message()), std::string::npos)
        << "the session's line for a reset does not name its error: " << reset_line;
    EXPECT_EQ(reset_line.find("Disconnected by peer"), std::string::npos) << reset_line;
    EXPECT_NE(fin_line.find("Disconnected by peer."), std::string::npos) << "a clean end lost its words: " << fin_line;
}
#endif
