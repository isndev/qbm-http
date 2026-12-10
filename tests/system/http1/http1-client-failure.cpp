/**
 * @file qbm/http/tests/system/http1/http1-client-failure.cpp
 * @brief What `Response::failure` says on each response an HTTP/1.1 client makes itself, read site by site (Huly QB-1284).
 *
 * A response a client makes -- instead of receiving it from a server -- carries the failure it was made for: the error
 * qb-io told for a connection error, a `qb::http::client_errc` otherwise. An application tests the value, not the text,
 * to know what happened to ITS request, and whether that request may have reached the server. Each case here reads the
 * value at one place the clients make a response, over the paths that reach it: the persistent `qb::http1::Client`, the
 * one-shot verb with a callback, the same verb awaited, the redirect follower.
 *
 * A peer on its own thread runs a script on each connection it accepts -- plain or TLS -- and the test's thread drives
 * the client's loop until it answers.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */

#include <atomic>
#include <chrono>
#include <functional>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>

#include <gtest/gtest.h>

#include <qb/io/async.h>
#include <qb/io/async/coroutine.h>
#include <qb/io/system/sys__socket.h>
#include <qb/io/tcp/listener.h>
#include <qb/io/tcp/socket.h>
#include <qbm/http/http.h>
#include <qbm/http/redirect.h>

#if QB_HAS_SSL
#include <openssl/ssl.h>
#include <qb/io/tcp/ssl/error.h>
#include <qb/io/tcp/ssl/listener.h>
#include <qb/io/tcp/ssl/socket.h>

#include "../../shared/ssl_test_resource.h"
#endif

#if !defined(_WIN32)
#include <sys/socket.h>
#endif

using namespace std::chrono_literals;

namespace http1_client_failure_test {

using steady = std::chrono::steady_clock;

/// Pumps the thread's loop until @p done holds, five seconds at most.
template <typename Pred>
[[nodiscard]] bool
pump_until(Pred &&done, std::chrono::milliseconds const budget = 5s) {
    const auto deadline = steady::now() + budget;
    while (!done()) {
        if (steady::now() >= deadline)
            return false;
        qb::io::async::run(EVRUN_NOWAIT);
    }
    return true;
}

/// What a client handed the application.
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

/// One accepted connection, as a script sees it.
struct Conn {
    virtual ~Conn()                                   = default;
    virtual std::string read_request()                = 0; ///< up to the end of a header section
    virtual bool        write(std::string_view bytes) = 0; ///< through TLS when the peer is TLS
    virtual void        quiet()                       = 0; ///< no close_notify from now on (TLS)
    virtual void        fin()                         = 0; ///< shutdown(SD_SEND)
    virtual void        reset()                       = 0; ///< SO_LINGER 0 and close
    virtual void        disconnect()                  = 0; ///< the clean end: over TLS close_notify, then the FIN
    virtual std::string drain()                       = 0; ///< reads raw until the client's end: "fin", "reset" or "none"
    std::atomic<bool>  *release                       = nullptr;
    steady::time_point  deadline;
};

template <typename Socket>
struct ConnT final : Conn {
    Socket &socket;

    explicit ConnT(Socket &s)
        : socket(s) {}

    std::string
    read_request() override {
        std::string request;
        while (request.find("\r\n\r\n") == std::string::npos && !*release && steady::now() < deadline) {
            char      buffer[2048];
            const int n = socket.read(buffer, sizeof(buffer));
            if (n > 0)
                request.append(buffer, static_cast<std::size_t>(n));
            else
                std::this_thread::sleep_for(1ms);
        }
        return request;
    }

    bool
    write(std::string_view bytes) override {
        std::size_t sent = 0;
        while (sent < bytes.size() && !*release && steady::now() < deadline) {
            const int n = socket.write(bytes.data() + sent, bytes.size() - sent);
            if (n > 0)
                sent += static_cast<std::size_t>(n);
            else
                std::this_thread::sleep_for(1ms);
        }
        return sent == bytes.size();
    }

    void
    quiet() override {
        if constexpr (requires { socket.quiet_shutdown(); })
            socket.quiet_shutdown();
    }

    void
    fin() override {
        static_cast<void>(::shutdown(socket.native_handle(), QB_SD_SEND));
    }

    void
    reset() override {
        struct linger hard{};
        hard.l_onoff  = 1;
        hard.l_linger = 0;
        static_cast<void>(socket.set_optval(SOL_SOCKET, SO_LINGER, hard));
        socket.close(QB_SD_NONE);
    }

    void
    disconnect() override {
        static_cast<void>(socket.disconnect());
    }

    std::string
    drain() override {
        while (!*release && steady::now() < deadline) {
            char       buffer[4096];
            const auto n = ::recv(socket.native_handle(), buffer, static_cast<int>(sizeof(buffer)), 0);
            if (n == 0)
                return "fin";
            if (n < 0) {
                if (!qb::io::socket::not_recv_error(qb::io::socket::get_last_errno()))
                    return "reset";
                std::this_thread::sleep_for(1ms);
            }
        }
        return "none";
    }
};

/// A peer that accepts @p connections connections, one after the other, and runs @p script on each.
class ScriptPeer {
public:
    using Script = std::function<void(int index, Conn &conn)>;

    ScriptPeer(bool const tls, int const connections, Script script)
        : _tls(tls)
        , _connections(connections)
        , _script(std::move(script)) {
        if (_tls) {
#if QB_HAS_SSL
            _tls_listener.init(qb::io::ssl::Context::server(qb::http::test::ssl_cert_path(), qb::http::test::ssl_key_path()));
            if (_tls_listener.listen_v4(0, "127.0.0.1") != 0 || _tls_listener.set_nonblocking(true) != 0)
                throw std::runtime_error("peer: TLS listen failed");
            port    = _tls_listener.local_endpoint().port();
            _thread = std::thread([this] { serve_tls(); });
#else
            throw std::logic_error("peer: a TLS peer in a build without TLS");
#endif
        } else {
            if (_listener.listen_v4(0, "127.0.0.1") != 0 || _listener.set_nonblocking(true) != 0)
                throw std::runtime_error("peer: listen failed");
            port    = _listener.local_endpoint().port();
            _thread = std::thread([this] { serve_plain(); });
        }
    }

    ~ScriptPeer() {
        release = true;
        _thread.join();
    }

    ScriptPeer(ScriptPeer const &)            = delete;
    ScriptPeer &operator=(ScriptPeer const &) = delete;

    [[nodiscard]] std::string
    url(std::string const &path = "/f") const {
        return std::string(_tls ? "https" : "http") + "://127.0.0.1:" + std::to_string(port) + path;
    }

    std::uint16_t     port = 0;
    std::atomic<bool> release{false};
    std::atomic<int>  served{0};

private:
    void
    serve_plain() {
        const auto deadline = steady::now() + 15s;
        for (int index = 0; index < _connections && !release;) {
            if (steady::now() >= deadline)
                return;
            qb::io::tcp::socket socket = _listener.accept();
            if (!socket.is_open()) {
                std::this_thread::sleep_for(1ms);
                continue;
            }
            static_cast<void>(socket.set_nonblocking(true));
            ConnT<qb::io::tcp::socket> conn{socket};
            conn.release  = &release;
            conn.deadline = deadline;
            _script(index, conn);
            ++index;
            ++served;
        }
    }

#if QB_HAS_SSL
    void
    serve_tls() {
        const auto deadline = steady::now() + 15s;
        for (int index = 0; index < _connections && !release;) {
            if (steady::now() >= deadline)
                return;
            qb::io::tcp::ssl::socket socket;
            if (_tls_listener.accept(socket) != 0 || !socket.is_open()) {
                std::this_thread::sleep_for(1ms);
                continue;
            }
            static_cast<void>(socket.set_nonblocking(true));
            if (socket.ssl_handle())
                static_cast<void>(SSL_set_num_tickets(socket.ssl_handle(), 0)); // no ticket after the handshake: no octet unread
            bool failed = false;
            while (!socket.handshake_complete() && !release && steady::now() < deadline) {
                if (socket.do_handshake() < 0) {
                    failed = true;
                    break;
                }
                if (!socket.handshake_complete())
                    std::this_thread::sleep_for(1ms);
            }
            if (failed)
                continue;
            ConnT<qb::io::tcp::ssl::socket> conn{socket};
            conn.release  = &release;
            conn.deadline = deadline;
            _script(index, conn);
            ++index;
            ++served;
        }
    }
#endif

    bool const            _tls;
    int const             _connections;
    Script                _script;
    qb::io::tcp::listener _listener;
#if QB_HAS_SSL
    qb::io::tcp::ssl::listener _tls_listener;
#endif
    std::thread _thread; // last: started once every member it reads is built
};

/// Two requests on one persistent client, the second queued behind the first.
struct Two {
    Outcome first, second;
};

inline Two
two_requests(bool const tls, bool const auto_reconnect, ScriptPeer::Script script, int const connections) {
    Two        two;
    ScriptPeer peer{tls, connections, std::move(script)};
    {
        auto client = qb::http1::make_client(peer.url());
        client->set_request_timeout(5s);
        client->set_verify_peer(false);
        client->set_auto_reconnect(auto_reconnect);
        bool connected = false;
        EXPECT_TRUE(client->connect([&connected](bool ok, std::string const &) { connected = ok; }));
        EXPECT_TRUE(pump_until([&] { return connected; })) << "the persistent client never connected";
        EXPECT_TRUE(client->push_request(qb::http::Request{qb::io::uri{peer.url("/first")}},
                                         [&two](qb::http::Response response) { two.first.take(std::move(response)); }));
        EXPECT_TRUE(client->push_request(qb::http::Request{qb::io::uri{peer.url("/second")}},
                                         [&two](qb::http::Response response) { two.second.take(std::move(response)); }));
        EXPECT_TRUE(pump_until([&] { return two.first.count > 0 && two.second.count > 0; }))
            << "first: " << two.first.text() << "; second: " << two.second.text();
    }
    static_cast<void>(pump_until([] { return false; }, 30ms)); // the client's deferred releases
    return two;
}

/// The head of a response that declares 64 octets, and the part of them its peer writes.
constexpr std::string_view DECLARED = "HTTP/1.1 200 OK\r\nContent-Length: 64\r\n\r\npartial";
/// The head of a response its connection's close delimits, and the part of its body its peer writes.
constexpr std::string_view CLOSE_DELIMITED = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nfirst-half;";

} // namespace http1_client_failure_test

using http1_client_failure_test::Conn;
using http1_client_failure_test::ScriptPeer;

// ------------------------------------------------------------------------------------- a request that was never written
// A request queued behind the active one was never written: without reconnection it fails `client_errc::unavailable`,
// 503, whatever ended the connection before it -- a reset included. The value tells an application whether a request
// may have reached the server; the connection's error is the ACTIVE request's failure (Huly QB-1284, review XH-B's F4).
TEST(Http1ClientFailure, AQueuedRequestThatWasNeverWrittenFailsUnavailableWhateverEndedTheConnection) {
    qb::io::async::init();
    using qb::http::client_errc;
    { // a reset: the active request fails with the system's error
        const auto two = http1_client_failure_test::two_requests(
            false, false,
            [](int, Conn &conn) {
                static_cast<void>(conn.read_request());
                conn.reset();
            },
            1);
        EXPECT_EQ(two.first.status, 502) << two.first.text();
        EXPECT_EQ(two.first.failure, std::errc::connection_reset) << two.first.text();
        EXPECT_EQ(two.second.status, 503) << two.second.text();
        EXPECT_EQ(two.second.failure, client_errc::unavailable) << "the queued request: " << two.second.text();
        EXPECT_NE(two.second.body.find("Connection lost"), std::string::npos) << "the text names what ended it: " << two.second.text();
    }
    { // a FIN inside a declared-length body: the active request fails `connection_closed`
        const auto two = http1_client_failure_test::two_requests(
            false, false,
            [](int, Conn &conn) {
                static_cast<void>(conn.read_request());
                static_cast<void>(conn.write(http1_client_failure_test::DECLARED));
                conn.fin();
                static_cast<void>(conn.drain());
            },
            1);
        EXPECT_EQ(two.first.status, 502) << two.first.text();
        EXPECT_EQ(two.first.failure, client_errc::connection_closed) << two.first.text();
        EXPECT_EQ(two.second.status, 503) << two.second.text();
        EXPECT_EQ(two.second.failure, client_errc::unavailable) << "the queued request: " << two.second.text();
    }
#if QB_HAS_SSL
    ASSERT_TRUE(qb::http::test::certs_available());
    { // a TLS end without close_notify under a close-delimited body: the active request fails `stream_truncated`
        const auto two = http1_client_failure_test::two_requests(
            true, false,
            [](int, Conn &conn) {
                static_cast<void>(conn.read_request());
                static_cast<void>(conn.write(http1_client_failure_test::CLOSE_DELIMITED));
                conn.quiet();
                conn.fin();
                static_cast<void>(conn.drain());
            },
            1);
        EXPECT_EQ(two.first.status, 502) << two.first.text();
        EXPECT_EQ(two.first.failure, qb::io::ssl::error::stream_truncated) << two.first.text();
        EXPECT_EQ(two.second.status, 503) << two.second.text();
        EXPECT_EQ(two.second.failure, client_errc::unavailable) << "the queued request: " << two.second.text();
    }
#endif
}

// With automatic reconnection -- the default -- a request queued behind one whose connection ended does not fail at
// all: the next connection serves it, and its response, a server's, carries no failure (Huly QB-1284).
TEST(Http1ClientFailure, WithReconnectionAQueuedRequestIsServedByTheNextConnection) {
    qb::io::async::init();
    const auto two = http1_client_failure_test::two_requests(
        false, true,
        [](int index, Conn &conn) {
            static_cast<void>(conn.read_request());
            if (index == 0) {
                static_cast<void>(conn.write(http1_client_failure_test::DECLARED));
                conn.fin();
                static_cast<void>(conn.drain());
            } else {
                static_cast<void>(conn.write("HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecond"));
                conn.disconnect();
            }
        },
        2);
    EXPECT_EQ(two.first.status, 502) << two.first.text();
    EXPECT_EQ(two.first.failure, qb::http::client_errc::connection_closed) << two.first.text();
    EXPECT_EQ(two.second.status, 200) << two.second.text();
    EXPECT_EQ(two.second.body, "second") << two.second.text();
    EXPECT_FALSE(two.second.failure) << "a response a server sent carries a failure: " << two.second.text();
}
