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

#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <optional>
#include <random>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <tuple>
#include <type_traits>
#include <utility>

#include <gtest/gtest.h>

#include <qb/io/async.h>
#include <qb/io/async/coroutine.h>
#include <qb/io/system/sys__socket.h>
#include <qb/io/tcp/listener.h>
#include <qb/io/tcp/socket.h>
#include <qbm/http/http.h>
#include <qbm/http/redirect.h>

#include "../../shared/closure_end.h"
#include "../../shared/closure_end_places.h"
#include "../../shared/loopback_server.h"

#if QB_HAS_SSL
#include <openssl/ssl.h>
#include <qb/io/tcp/ssl/error.h>
#include <qb/io/tcp/ssl/listener.h>
#include <qb/io/tcp/ssl/socket.h>

#include "../../shared/ssl_test_resource.h"
#endif

#if !defined(_WIN32)
#include <sys/socket.h>
#include <unistd.h> // ::close: the listener killed behind its server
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
#if QB_HAS_SSL
/// The head of a response its connection's close delimits, and the part of its body its peer writes (the TLS rows).
constexpr std::string_view CLOSE_DELIMITED = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nfirst-half;";
#endif

/// The four HTTP/1.1 client paths.
enum class Via {
    persistent, ///< `qb::http1::Client`, a request pushed with a callback
    one_shot,   ///< `qb::http::REQUEST(request, callback, timeout, verify_peer, tls_truncation)`
    awaited,    ///< the same verb awaited in a coroutine
    redirected, ///< the redirect follower, `qb::http::REQUEST(request, callback, timeout, verify_peer, RedirectOptions)`
};

[[nodiscard]] inline const char *
name(Via const via) {
    switch (via) {
        case Via::persistent:
            return "persistent";
        case Via::one_shot:
            return "one_shot";
        case Via::awaited:
            return "awaited";
        case Via::redirected:
            return "redirected";
    }
    return "?";
}

[[nodiscard]] inline std::string
via_name(::testing::TestParamInfo<Via> const &info) {
    return name(info.param);
}

/// One request to @p url through @p via, given up the TLS truncation check when @p ignore; @p prepare edits the request;
/// @p verify_peer whether TLS verifies the server's certificate (the tests' own identity is self-signed: off but where
/// the refusal is the case).
inline Outcome
fetch(Via const via, std::string const &url, bool const ignore = false, std::function<void(qb::http::Request &)> const &prepare = {},
      bool const verify_peer = false) {
    qb::http::Request request{qb::io::uri{url}};
    if (prepare)
        prepare(request);
    const auto truncation = ignore ? qb::http::tls_truncation::ignore() : qb::http::tls_truncation::check();
    switch (via) {
        case Via::persistent: {
            Outcome outcome;
            {
                auto client = qb::http1::make_client(url);
                client->set_request_timeout(5s);
                client->set_verify_peer(verify_peer);
                client->set_ignore_tls_truncation(ignore);
                EXPECT_TRUE(
                    client->push_request(std::move(request), [&outcome](qb::http::Response response) { outcome.take(std::move(response)); }));
                EXPECT_TRUE(pump_until([&] { return outcome.count > 0; })) << "the persistent client never answered";
            }
            static_cast<void>(pump_until([] { return false; }, 30ms));
            return outcome;
        }
        case Via::one_shot: {
            auto outcome = std::make_shared<Outcome>();
            qb::http::REQUEST(
                std::move(request), [outcome](qb::http::async::Reply &&reply) { outcome->take(std::move(reply.response)); }, 5s, verify_peer,
                truncation);
            EXPECT_TRUE(pump_until([&] { return outcome->count > 0; })) << "the one-shot verb never answered";
            static_cast<void>(pump_until([] { return false; }, 30ms));
            return *outcome;
        }
        case Via::awaited: {
            Outcome    outcome;
            bool       done     = false;
            auto const scenario = [&]() -> qb::io::async::task<void> {
                auto reply = co_await qb::http::REQUEST(std::move(request), 5s, verify_peer, truncation);
                outcome.take(std::move(reply.response));
                done = true;
            };
            auto task = scenario();
            task.handle().resume();
            EXPECT_TRUE(pump_until([&] { return done; })) << "the awaited verb never answered";
            static_cast<void>(pump_until([] { return false; }, 30ms));
            return outcome;
        }
        case Via::redirected: {
            auto                      outcome = std::make_shared<Outcome>();
            qb::http::RedirectOptions options;
            options.ignore_tls_truncation = ignore;
            qb::http::REQUEST(
                std::move(request), [outcome](qb::http::async::RedirectReply &&reply) { outcome->take(std::move(reply.response)); }, 5s,
                verify_peer, options);
            EXPECT_TRUE(pump_until([&] { return outcome->count > 0; })) << "the redirect follower never answered";
            static_cast<void>(pump_until([] { return false; }, 30ms));
            return *outcome;
        }
    }
    return {};
}

/// A host name the resolver refuses by itself: a label of 70 octets, past the 63 DNS allows -- no server is asked.
[[nodiscard]] inline std::string
a_name_the_resolver_refuses() {
    return std::string(70, 'b') + ".com";
}

/// The system's resolver keeps a descriptor of its own from its first use (macOS: its connection to mDNSResponder): made
/// at the binary's start, so that no case's census meets it as a descriptor the case left.
inline const bool resolver_used_once = [] {
    static_cast<void>(qb::io::tcp::resolve_endpoints(AF_INET, a_name_the_resolver_refuses(), 80));
    return true;
}();

/// A port nothing listens on: one a listener held and closed, so that a connection to it is refused at once (a port
/// bound and not listened drops the SYN on macOS: a timeout, not a refusal).
[[nodiscard]] inline std::uint16_t
closed_port() {
    qb::io::tcp::listener listener;
    if (listener.listen_v4(0, "127.0.0.1") != 0)
        return 0;
    const auto port = listener.local_endpoint().port();
    static_cast<void>(listener.close());
    return port;
}

class Vias : public ::testing::TestWithParam<Via> {};

} // namespace http1_client_failure_test

using http1_client_failure_test::Conn;
using http1_client_failure_test::ScriptPeer;
using http1_client_failure_test::Via;
using http1_client_failure_test::Vias;

// ------------------------------------------------------------------------------------- a request that was never written
// A request queued behind the active one was never written: without reconnection it fails `client_errc::unavailable`,
// 503, whatever ended the connection before it -- a reset included. The value tells an application whether a request
// may have reached the server; the connection's error is the ACTIVE request's failure (Huly QB-1284).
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

// ----------------------------------------------------------------------------------------------- each value, each place
// A FIN inside a declared-length body: the connection ended before the response completed with no error of its own --
// `client_errc::connection_closed`, 502, on every path (Huly QB-1284).
TEST_P(Vias, AFinInsideADeclaredLengthBodyFailsConnectionClosed) {
    qb::io::async::init();
    ScriptPeer peer{false, 1, [](int, Conn &conn) {
                        static_cast<void>(conn.read_request());
                        static_cast<void>(conn.write(http1_client_failure_test::DECLARED));
                        conn.fin();
                        static_cast<void>(conn.drain());
                    }};
    const auto outcome = http1_client_failure_test::fetch(GetParam(), peer.url());
    EXPECT_EQ(outcome.status, 502) << outcome.text();
    EXPECT_EQ(outcome.failure, qb::http::client_errc::connection_closed) << outcome.text();
}

#if QB_HAS_SSL
// The opt-out gives up the truncation check for a body its connection's close delimits, and for nothing else: a
// DECLARED-length body a TLS end without close_notify cut still fails, `stream_truncated`, the missing close_notify
// named -- with the check and without it, on every path (Huly QB-1284).
TEST_P(Vias, TheOptOutDoesNotDeliverADeclaredLengthBodyATruncationCut) {
    qb::io::async::init();
    ASSERT_TRUE(qb::http::test::certs_available());
    for (const bool ignore : {false, true}) {
        ScriptPeer peer{true, 1, [](int, Conn &conn) {
                            static_cast<void>(conn.read_request());
                            static_cast<void>(conn.write(http1_client_failure_test::DECLARED));
                            conn.quiet();
                            conn.fin();
                            static_cast<void>(conn.drain());
                        }};
        const auto outcome = http1_client_failure_test::fetch(GetParam(), peer.url(), ignore);
        EXPECT_EQ(outcome.status, 502) << (ignore ? "opt-out: " : "check: ") << outcome.text();
        EXPECT_EQ(outcome.failure, qb::io::ssl::error::stream_truncated) << (ignore ? "opt-out: " : "check: ") << outcome.text();
        EXPECT_NE(outcome.body.find("close_notify"), std::string::npos) << (ignore ? "opt-out: " : "check: ") << outcome.text();
    }
}
#endif

#ifdef QB_HAS_COMPRESSION
// A response whose `Content-Encoding` the client cannot decode is a response the client cannot take: 502 and
// `client_errc::protocol` on every path -- it was 400, the status of a request the client refused (Huly
// QB-1284).
TEST_P(Vias, AResponseTheClientCannotDecodeFails502Protocol) {
    qb::io::async::init();
    ScriptPeer peer{false, 1, [](int, Conn &conn) {
                        static_cast<void>(conn.read_request());
                        static_cast<void>(conn.write("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 9\r\n\r\nnot-gzip!"));
                        conn.disconnect();
                    }};
    const auto outcome = http1_client_failure_test::fetch(GetParam(), peer.url());
    EXPECT_EQ(outcome.status, 502) << outcome.text();
    EXPECT_EQ(outcome.failure, qb::http::client_errc::protocol) << outcome.text();
}

// A request whose body the client cannot code -- a `Content-Encoding` it does not know -- is refused before it is
// written: 400, `client_errc::refused`, on every path (Huly QB-1284).
TEST_P(Vias, ARequestWhoseBodyTheClientCannotCodeIsRefused) {
    qb::io::async::init();
    ScriptPeer peer{false, 1, [](int, Conn &conn) {
                        static_cast<void>(conn.read_request());
                        conn.disconnect();
                    }};
    const auto outcome = http1_client_failure_test::fetch(GetParam(), peer.url(), false, [](qb::http::Request &request) {
        request.method() = qb::http::method::POST;
        request.body()   = std::string("a body to code");
        request.set_header("Content-Encoding", "no-such-coding");
    });
    EXPECT_EQ(outcome.status, 400) << outcome.text();
    EXPECT_EQ(outcome.failure, qb::http::client_errc::refused) << outcome.text();
}
#endif

// A request whose field the serializer cannot write -- a value with a line break -- is refused before it is written:
// 400, `client_errc::refused`, on every path (Huly QB-1284: the one-shot verb's site, read by no case before).
TEST_P(Vias, ARequestTheSerializerRefusesIsRefused) {
    qb::io::async::init();
    ScriptPeer peer{false, 1, [](int, Conn &conn) {
                        static_cast<void>(conn.read_request());
                        conn.disconnect();
                    }};
    const auto outcome = http1_client_failure_test::fetch(GetParam(), peer.url(), false,
                                                          [](qb::http::Request &request) { request.set_header("X-Broken", "a\r\nb: c"); });
    EXPECT_EQ(outcome.status, 400) << outcome.text();
    EXPECT_EQ(outcome.failure, qb::http::client_errc::refused) << outcome.text();
}

// A connection that cannot be made: the request was never written -- 503, `client_errc::unavailable`, on every path
// (Huly QB-1284) --, the system's refusal named in the text (qb-io's connector hands it as the
// thread's last error).
TEST_P(Vias, AConnectionThatCannotBeMadeFailsUnavailable) {
    qb::io::async::init();
    const auto port = http1_client_failure_test::closed_port();
    ASSERT_NE(port, 0) << "no port to close";
    const auto outcome = http1_client_failure_test::fetch(GetParam(), "http://127.0.0.1:" + std::to_string(port) + "/f");
    EXPECT_EQ(outcome.status, 503) << outcome.text();
    EXPECT_EQ(outcome.failure, qb::http::client_errc::unavailable) << outcome.text();
    EXPECT_NE(outcome.body.find(qb::http::test::refused_text()), std::string::npos) << "the refusal is not named: " << outcome.text();
}

#if QB_HAS_SSL
// A connection whose TLS handshake the client refuses -- the server's identity, self-signed here, fails verification --
// never wrote the request: `unavailable`, 503, as every failed connect (Huly QB-1284: never written is `unavailable`,
// whatever failed), its cause named in the text -- OpenSSL's reason, "certificate verify failed: ...", which qb-io's
// connector hands on the never-open socket (`tls_failure()`).
TEST_P(Vias, AConnectionWhoseTlsHandshakeIsRefusedFailsUnavailableNamingTheHandshakesReason) {
    qb::io::async::init();
    ASSERT_TRUE(qb::http::test::certs_available());
    ScriptPeer peer{true, 1, [](int, Conn &conn) { static_cast<void>(conn.drain()); }};
    auto const outcome = http1_client_failure_test::fetch(GetParam(), peer.url("/f"), false, {}, true);
    EXPECT_EQ(outcome.status, 503) << outcome.text();
    EXPECT_EQ(outcome.failure, qb::http::client_errc::unavailable) << outcome.text();
    EXPECT_NE(outcome.body.find("certificate verify failed"), std::string::npos) << "OpenSSL's reason is not named: " << outcome.text();
}
#endif

// A name the resolver refuses -- a label of 70 octets, past DNS's 63: refused by the resolver itself, nothing asked of a
// server -- never connects: `unavailable`, 503, the text the resolver's own sentence (qb-io hands the completion the
// resolver's answer, typed: `qb::io::resolver_category()`, "qb.resolver", on POSIX). The thread's slot carried
// EADDRNOTAVAIL there, "Can't assign requested address" -- an EAI_* code cannot travel in errno (Huly QB-1284).
TEST_P(Vias, ANameTheResolverRefusesFailsUnavailableInTheResolversWords) {
    qb::io::async::init();
    const auto      name = http1_client_failure_test::a_name_the_resolver_refuses();
    std::error_code said;
    ASSERT_TRUE(qb::io::tcp::resolve_endpoints(AF_INET, name, 80, said).empty());
    ASSERT_TRUE(said) << "the resolver answered nothing";
#if !defined(_WIN32)
    EXPECT_STREQ(said.category().name(), "qb.resolver") << said.message();
#endif
    const auto outcome = http1_client_failure_test::fetch(GetParam(), "http://" + name + "/f");
    EXPECT_EQ(outcome.status, 503) << outcome.text();
    EXPECT_EQ(outcome.failure, qb::http::client_errc::unavailable) << outcome.text();
    EXPECT_NE(outcome.body.find(said.message()), std::string::npos) << "the resolver's sentence is not named: " << outcome.text();
}

INSTANTIATE_TEST_SUITE_P(Http1ClientFailure, Vias, ::testing::Values(Via::persistent, Via::one_shot, Via::awaited, Via::redirected),
                         http1_client_failure_test::via_name);

// The application's own disconnect() under a request in flight: the active request fails 503,
// `client_errc::connection_closed`, the one queued behind it -- never written -- `unavailable` (Huly
// QB-1284).
TEST(Http1ClientFailure, TheApplicationsDisconnectFailsTheActiveRequestConnectionClosed) {
    qb::io::async::init();
    std::atomic<bool>                  read{false};
    ScriptPeer                         peer{false, 1, [&read](int, Conn &conn) {
                        static_cast<void>(conn.read_request());
                        read = true;
                        static_cast<void>(conn.drain()); // holds the request unanswered until the client ends
                                            }};
    http1_client_failure_test::Outcome active, queued;
    {
        auto client = qb::http1::make_client(peer.url());
        client->set_request_timeout(5s);
        client->set_auto_reconnect(false);
        bool connected = false;
        EXPECT_TRUE(client->connect([&connected](bool ok, std::string const &) { connected = ok; }));
        ASSERT_TRUE(http1_client_failure_test::pump_until([&] { return connected; })) << "the persistent client never connected";
        EXPECT_TRUE(client->push_request(qb::http::Request{qb::io::uri{peer.url("/first")}},
                                         [&active](qb::http::Response response) { active.take(std::move(response)); }));
        EXPECT_TRUE(client->push_request(qb::http::Request{qb::io::uri{peer.url("/second")}},
                                         [&queued](qb::http::Response response) { queued.take(std::move(response)); }));
        ASSERT_TRUE(http1_client_failure_test::pump_until([&] { return read.load(); })) << "the peer never read the active request";
        client->disconnect();
        EXPECT_TRUE(http1_client_failure_test::pump_until([&] { return active.count > 0 && queued.count > 0; }));
    }
    static_cast<void>(http1_client_failure_test::pump_until([] { return false; }, 30ms));
    EXPECT_EQ(active.status, 503) << active.text();
    EXPECT_EQ(active.failure, qb::http::client_errc::connection_closed) << "the active request: " << active.text();
    EXPECT_EQ(queued.status, 503) << queued.text();
    EXPECT_EQ(queued.failure, qb::http::client_errc::unavailable) << "the queued request: " << queued.text();
}

// A push awaited on a client that is gone by the time it is awaited: never written -- 503, `client_errc::unavailable`
// (Huly QB-1284).
TEST(Http1ClientFailure, AnAwaitedPushOnAClientThatIsGoneFailsUnavailable) {
    qb::io::async::init();
    auto client  = qb::http1::make_client("http://127.0.0.1:9/");
    auto pending = client->push_request(qb::http::Request{qb::io::uri{"http://127.0.0.1:9/f"}});
    client.reset();
    http1_client_failure_test::Outcome outcome;
    bool                               done     = false;
    auto const                         scenario = [&]() -> qb::io::async::task<void> {
        auto response = co_await std::move(pending);
        outcome.take(std::move(response));
        done = true;
    };
    auto task = scenario();
    task.handle().resume();
    EXPECT_TRUE(http1_client_failure_test::pump_until([&] { return done; })) << "the awaited push never answered";
    EXPECT_EQ(outcome.status, 503) << outcome.text();
    EXPECT_EQ(outcome.failure, qb::http::client_errc::unavailable) << outcome.text();
}

// A response the parser refuses while the client is still writing its request -- an upload qb-io delivers before it
// ends the connection, with no reason of its own -- is a response the client refused: 502, `client_errc::protocol`,
// not `connection_closed` (Huly QB-1284).
TEST(Http1ClientFailure, AResponseTheParserRefusesWhileAnUploadIsQueuedFailsProtocol) {
    qb::io::async::init();
    for (const auto via : {Via::persistent, Via::one_shot}) {
        std::atomic<bool> drained{false};
        ScriptPeer        peer{false, 1, [&drained](int, Conn &conn) {
                            static_cast<void>(conn.read_request());
                            static_cast<void>(conn.write("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n"));
                            drained = conn.drain() == "fin"; // the upload read whole, then the client's end
                               }};
        const auto        outcome = http1_client_failure_test::fetch(via, peer.url(), false, [](qb::http::Request &request) {
            request.method() = qb::http::method::POST;
            request.body()   = std::string(16u << 20u, 'u'); // more than the sockets hold: still queued when the head is refused
        });
        EXPECT_EQ(outcome.status, 502) << http1_client_failure_test::name(via) << ": " << outcome.text();
        EXPECT_EQ(outcome.failure, qb::http::client_errc::protocol) << http1_client_failure_test::name(via) << ": " << outcome.text();
    }
}

// A request whose deadline passes while it waits in the persistent client's queue, behind one in flight: `timeout`,
// 408 -- never written, but its deadline is its own (Huly QB-1284: a value no case read before).
TEST(Http1ClientFailure, AQueuedRequestWhoseDeadlinePassesFailsTimeout) {
    qb::io::async::init();
    ScriptPeer                         peer{false, 1, [](int, Conn &conn) {
                        static_cast<void>(conn.read_request());
                        static_cast<void>(conn.drain()); // holds the request in flight unanswered until the client ends
                                            }};
    http1_client_failure_test::Outcome queued;
    {
        auto client = qb::http1::make_client(peer.url());
        client->set_request_timeout(5s); // the request in flight outlives the case
        EXPECT_TRUE(client->push_request(qb::http::Request{qb::io::uri{peer.url("/first")}}, [](qb::http::Response) {}));
        client->set_request_timeout(200ms); // the queued request's own deadline, armed at its push
        EXPECT_TRUE(client->push_request(qb::http::Request{qb::io::uri{peer.url("/second")}},
                                         [&queued](qb::http::Response response) { queued.take(std::move(response)); }));
        EXPECT_TRUE(http1_client_failure_test::pump_until([&] { return queued.count > 0; })) << "the queued request never answered";
    }
    static_cast<void>(http1_client_failure_test::pump_until([] { return false; }, 30ms));
    EXPECT_EQ(queued.status, 408) << queued.text();
    EXPECT_EQ(queued.failure, qb::http::client_errc::timeout) << queued.text();
}

// A request-target the client cannot send -- a control byte in the query -- is refused where it is pushed: `refused`,
// 400, on the persistent client and the one-shot verb (Huly QB-1284).
TEST(Http1ClientFailure, ARequestTargetTheClientCannotSendIsRefused) {
    qb::io::async::init();
    for (const auto via : {Via::persistent, Via::one_shot}) {
        ScriptPeer peer{false, 1, [](int, Conn &conn) {
                            static_cast<void>(conn.read_request());
                            conn.disconnect();
                        }};
        const auto outcome = http1_client_failure_test::fetch(via, peer.url(), false, [&peer](qb::http::Request &request) {
            request.uri() = qb::io::uri{peer.url("/f?a\x01"
                                                 "b")};
        });
        EXPECT_EQ(outcome.status, 400) << http1_client_failure_test::name(via) << ": " << outcome.text();
        EXPECT_EQ(outcome.failure, qb::http::client_errc::refused) << http1_client_failure_test::name(via) << ": " << outcome.text();
    }
}

// A push past the persistent client's pending limit is refused unwritten: `unavailable`, 503 (Huly QB-1284: a
// value no case read before).
TEST(Http1ClientFailure, APushPastThePendingLimitFailsUnavailable) {
    qb::io::async::init();
    ScriptPeer                         peer{false, 1, [](int, Conn &conn) {
                        static_cast<void>(conn.read_request());
                        static_cast<void>(conn.drain()); // holds the request in flight unanswered until the client ends
                                            }};
    http1_client_failure_test::Outcome refused;
    {
        auto client = qb::http1::make_client(peer.url());
        client->set_request_timeout(5s);
        client->set_max_pending_requests(1); // the request in flight counts
        EXPECT_TRUE(client->push_request(qb::http::Request{qb::io::uri{peer.url("/first")}}, [](qb::http::Response) {}));
        static_cast<void>(client->push_request(qb::http::Request{qb::io::uri{peer.url("/second")}},
                                               [&refused](qb::http::Response response) { refused.take(std::move(response)); }));
        EXPECT_TRUE(http1_client_failure_test::pump_until([&] { return refused.count > 0; })) << "the push past the limit never answered";
    }
    static_cast<void>(http1_client_failure_test::pump_until([] { return false; }, 30ms));
    EXPECT_EQ(refused.status, 503) << refused.text();
    EXPECT_EQ(refused.failure, qb::http::client_errc::unavailable) << refused.text();
}

#if QB_HAS_SSL
// The opt-out follows every hop, another origin included, as verify_peer does (Huly QB-1284): a
// redirect to another origin whose close-delimited body ends without close_notify is delivered with the opt-out, and
// fails `stream_truncated`, 502, without it.
TEST(Http1ClientFailure, TheOptOutFollowsARedirectToAnotherOrigin) {
    qb::io::async::init();
    ASSERT_TRUE(qb::http::test::certs_available());
    for (const bool ignore : {false, true}) {
        std::atomic<bool>         reached{false};
        ScriptPeer                target{true, 1, [&reached](int, Conn &conn) {
                              static_cast<void>(conn.read_request());
                              reached = true;
                              static_cast<void>(conn.write(http1_client_failure_test::CLOSE_DELIMITED));
                              conn.quiet();
                              conn.fin();
                              static_cast<void>(conn.drain());
                                         }};
        const std::string         to = target.url("/b");
        ScriptPeer                origin{true, 1, [&to](int, Conn &conn) {
                              static_cast<void>(conn.read_request());
                              static_cast<void>(conn.write("HTTP/1.1 302 Found\r\nLocation: " + to + "\r\nContent-Length: 0\r\n\r\n"));
                              conn.disconnect();
                                         }};
        auto                      outcome = std::make_shared<http1_client_failure_test::Outcome>();
        qb::http::RedirectOptions options;
        options.allow_cross_origin    = true;
        options.ignore_tls_truncation = ignore;
        qb::http::REQUEST(
            qb::http::Request{qb::io::uri{origin.url("/a")}},
            [outcome](qb::http::async::RedirectReply &&reply) { outcome->take(std::move(reply.response)); }, 5s, false, options);
        EXPECT_TRUE(http1_client_failure_test::pump_until([&] { return outcome->count > 0; })) << "the redirect follower never answered";
        static_cast<void>(http1_client_failure_test::pump_until([] { return false; }, 30ms));
        EXPECT_TRUE(reached.load()) << "the case proves nothing: the redirect never reached the other origin";
        if (ignore) {
            EXPECT_EQ(outcome->status, 200) << "opt-out: " << outcome->text();
            EXPECT_EQ(outcome->body, "first-half;") << outcome->text();
            EXPECT_FALSE(outcome->failure) << outcome->text();
        } else {
            EXPECT_EQ(outcome->status, 502) << "check: " << outcome->text();
            EXPECT_EQ(outcome->failure, qb::io::ssl::error::stream_truncated) << outcome->text();
        }
    }
}
#endif

#ifdef QB_WITH_LOGGING
// ------------------------------------------------------------------------------------------------------ the log lines
namespace http1_client_failure_test {

/// The current threshold of the process's log: the lowest level it writes.
[[nodiscard]] inline qb::io::log::Level
log_level() {
    for (const auto level : {qb::io::log::Level::DEBUG, qb::io::log::Level::VERBOSE, qb::io::log::Level::INFO, qb::io::log::Level::WARN})
        if (nanolog::is_logged(level))
            return level;
    return qb::io::log::Level::CRIT;
}

/// What the process logged while @p body ran, INFO lines included: a log of its own, then the process's own file and
/// threshold again (the capture of http1-unclean-end.cpp).
[[nodiscard]] inline std::string
log_of(std::function<void()> const &body) {
    const auto      dir = std::filesystem::temp_directory_path() / ("qbm-http-h1-failure-" + std::to_string(std::random_device{}()));
    std::error_code ec;
    EXPECT_TRUE(std::filesystem::create_directory(dir, ec)) << ec.message();
    const auto base  = dir / "capture";
    const auto level = log_level();
    qb::io::log::init(base.string(), 64);
    qb::io::log::setLevel(qb::io::log::Level::INFO);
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

[[nodiscard]] inline std::string
line_of(std::string const &log, std::string const &head) {
    const auto at = log.find(head);
    return at == std::string::npos ? std::string() : log.substr(at, log.find('\n', at) - at);
}

} // namespace http1_client_failure_test

// The one-shot verb's line for a connection that ended before a complete response names its error (Huly QB-1284):
// it said the reason alone.
TEST(Http1ClientFailure, TheOneShotVerbsLineForAConnectionLostNamesItsError) {
    qb::io::async::init();
    const auto log  = http1_client_failure_test::log_of([] {
        ScriptPeer peer{false, 1, [](int, Conn &conn) {
                            static_cast<void>(conn.read_request());
                            conn.reset();
                        }};
        const auto outcome = http1_client_failure_test::fetch(Via::one_shot, peer.url());
        EXPECT_EQ(outcome.failure, std::errc::connection_reset) << outcome.text();
    });
    const auto line = http1_client_failure_test::line_of(log, "HTTP/1.1 client disconnected before a complete response");
    std::cout << "[  LOGGED  ] the one-shot verb's end: \"" << line << "\"\n";
    EXPECT_NE(line.find(std::error_code(ECONNRESET, std::system_category()).message()), std::string::npos)
        << "the error is not named: " << line;
}

#if !defined(_WIN32) && defined(NDEBUG)
namespace http1_client_failure_test {
class ListeningServer;
class ListeningSession : public qb::http::use<ListeningSession>::session<ListeningServer> {
public:
    explicit ListeningSession(ListeningServer &server)
        : session(server) {}
};
/// Hears the end of its listening socket, and nothing else.
class ListeningServer : public qb::http::use<ListeningServer>::server<ListeningSession> {
public:
    std::atomic<int> told{0};
    ListeningServer() {
        router().compile();
    }
    void
    on(qb::http::event::disconnected &&) {
        ++told;
    }
};
} // namespace http1_client_failure_test

// The HTTP/1.1 server's line for its listening socket killed by its loop names the error (Huly QB-1284): the
// descriptor closed behind it, on a loop built on the poll backend, which tells it (a Release build on POSIX: libev
// asserts on a killed descriptor otherwise), as http1-unclean-end.cpp's kill case does.
TEST(Http1ClientFailure, TheServersLineForItsListenerKilledNamesTheError) {
    ASSERT_EQ(::setenv("QB_EV_BACKEND", "poll", 1), 0);
    const auto log = http1_client_failure_test::log_of([] {
        qb::http::test::ServerThread<http1_client_failure_test::ListeningServer> server(
            [](http1_client_failure_test::ListeningServer &srv) -> bool { return srv.listen(qb::io::uri{"tcp://127.0.0.1:0"}); });
        ASSERT_TRUE(server.ready());
        auto     &srv = server.server();
        int const fd  = static_cast<int>(srv.transport().native_handle());
        ASSERT_GE(fd, 0);
        ::close(fd); // the number stays free until the server's end: nothing else opens one meanwhile
        const auto deadline = http1_client_failure_test::steady::now() + 5s;
        while (srv.told == 0 && http1_client_failure_test::steady::now() < deadline)
            std::this_thread::sleep_for(1ms);
        EXPECT_EQ(srv.told, 1) << "the server was never told its listener's end";
    });
    ASSERT_EQ(::unsetenv("QB_EV_BACKEND"), 0);
    const auto line = http1_client_failure_test::line_of(log, "HTTP/1.1 server disconnected");
    std::cout << "[  LOGGED  ] the listener killed: \"" << line << "\"\n";
    EXPECT_NE(line.find(std::error_code(EBADF, std::system_category()).message()), std::string::npos) << "the error is not named: " << line;
}
#endif
#endif

// ------------------------------------------------------------------------------------- every site that sets a value
// One case per site the arm mutants found unread (Huly QB-1284): the rule from both sides -- what was never written reads
// `unavailable` (or `refused`, the client's own refusal), what was written never does.

// The persistent client's request in flight whose connection the server ends cleanly before any response -- a FIN, no
// error, nothing cut -- was written: `connection_closed`, 502; the one queued behind it, never written, `unavailable`.
TEST(Http1ClientFailure, AFinBeforeAnyResponseFailsTheRequestInFlightConnectionClosedAndTheQueuedOneUnavailable) {
    qb::io::async::init();
    const auto two = http1_client_failure_test::two_requests(
        false, false,
        [](int, Conn &conn) {
            static_cast<void>(conn.read_request());
            conn.fin();
            static_cast<void>(conn.drain());
        },
        1);
    EXPECT_EQ(two.first.status, 502) << two.first.text();
    EXPECT_EQ(two.first.failure, qb::http::client_errc::connection_closed) << "in flight: " << two.first.text();
    EXPECT_EQ(two.second.failure, qb::http::client_errc::unavailable) << "queued: " << two.second.text();
}

// A request's deadline in flight: it fails `timeout`, 504; the one queued behind it, whose own deadline has not passed,
// fails with the connection the timeout retires -- never written, `unavailable`, 503 "Connection lost".
TEST(Http1ClientFailure, ADeadlineInFlightFailsTimeoutAndTheQueuedRequestUnavailable) {
    qb::io::async::init();
    ScriptPeer                         peer{false, 1, [](int, Conn &conn) {
                        static_cast<void>(conn.read_request());
                        static_cast<void>(conn.drain()); // never answered
                                            }};
    http1_client_failure_test::Outcome first, second;
    {
        auto client = qb::http1::make_client(peer.url());
        client->set_auto_reconnect(false);
        bool connected = false;
        EXPECT_TRUE(client->connect([&connected](bool ok, std::string const &) { connected = ok; }));
        ASSERT_TRUE(http1_client_failure_test::pump_until([&] { return connected; })) << "the client never connected";
        client->set_request_timeout(300ms);
        EXPECT_TRUE(
            client->push_request(qb::http::Request{qb::io::uri{peer.url("/first")}}, [&](qb::http::Response r) { first.take(std::move(r)); }));
        EXPECT_TRUE(client->push_request(qb::http::Request{qb::io::uri{peer.url("/second")}},
                                         [&](qb::http::Response r) { second.take(std::move(r)); }));
        EXPECT_TRUE(http1_client_failure_test::pump_until([&] { return first.count > 0 && second.count > 0; }));
    }
    static_cast<void>(http1_client_failure_test::pump_until([] { return false; }, 30ms));
    EXPECT_EQ(first.status, 504) << first.text();
    EXPECT_EQ(first.failure, qb::http::client_errc::timeout) << first.text();
    EXPECT_EQ(second.status, 503) << second.text();
    EXPECT_EQ(second.failure, qb::http::client_errc::unavailable) << second.text();
}

// The client destroyed under a request in flight: a push its callback makes under the destructor is answered at once,
// never written -- `unavailable`, 503.
TEST(Http1ClientFailure, APushUnderTheClientsDestructionFailsUnavailable) {
    qb::io::async::init();
    std::atomic<bool>                  read{false};
    ScriptPeer                         peer{false, 1, [&read](int, Conn &conn) {
                        static_cast<void>(conn.read_request());
                        read = true;
                        static_cast<void>(conn.drain());
                                            }};
    http1_client_failure_test::Outcome in_flight, pushed;
    {
        auto        client = qb::http1::make_client(peer.url());
        auto *const raw    = client.get();
        client->set_auto_reconnect(false);
        bool connected = false;
        EXPECT_TRUE(client->connect([&connected](bool ok, std::string const &) { connected = ok; }));
        ASSERT_TRUE(http1_client_failure_test::pump_until([&] { return connected; })) << "the client never connected";
        EXPECT_TRUE(client->push_request(qb::http::Request{qb::io::uri{peer.url("/first")}}, [&, raw](qb::http::Response r) {
            in_flight.take(std::move(r));
            static_cast<void>(raw->push_request(qb::http::Request{qb::io::uri{peer.url("/pushed")}},
                                                [&pushed](qb::http::Response a) { pushed.take(std::move(a)); }));
        }));
        ASSERT_TRUE(http1_client_failure_test::pump_until([&] { return read.load(); })) << "the peer never read the request";
    } // the client's destruction
    static_cast<void>(http1_client_failure_test::pump_until([] { return false; }, 30ms));
    EXPECT_EQ(in_flight.failure, qb::http::client_errc::connection_closed) << "in flight: " << in_flight.text();
    EXPECT_EQ(pushed.count, 1) << pushed.text();
    EXPECT_EQ(pushed.status, 503) << pushed.text();
    EXPECT_EQ(pushed.failure, qb::http::client_errc::unavailable) << "pushed under the destructor: " << pushed.text();
}

// A push awaited from a callback of a close -- the application's disconnect() failing the request in flight -- is
// answered at once, never written: `unavailable`, 503, a single request and a batch alike.
TEST(Http1ClientFailure, APushAwaitedFromACallbackOfACloseFailsUnavailable) {
    qb::io::async::init();
    std::atomic<bool>                  read{false};
    ScriptPeer                         peer{false, 1, [&read](int, Conn &conn) {
                        static_cast<void>(conn.read_request());
                        read = true;
                        static_cast<void>(conn.drain());
                                            }};
    http1_client_failure_test::Outcome single;
    std::vector<qb::http::Response>    batch;
    bool                               single_done = false, batch_done = false;
    auto                               client = qb::http1::make_client(peer.url());
    client->set_auto_reconnect(false);
    bool connected = false;
    EXPECT_TRUE(client->connect([&connected](bool ok, std::string const &) { connected = ok; }));
    ASSERT_TRUE(http1_client_failure_test::pump_until([&] { return connected; })) << "the client never connected";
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
    ASSERT_TRUE(http1_client_failure_test::pump_until([&] { return read.load(); })) << "the peer never read the request";
    client->disconnect();
    EXPECT_TRUE(http1_client_failure_test::pump_until([&] { return single_done && batch_done; })) << "the awaited pushes were not answered";
    client.reset();
    static_cast<void>(http1_client_failure_test::pump_until([] { return false; }, 30ms));
    EXPECT_EQ(single.status, 503) << single.text();
    EXPECT_EQ(single.failure, qb::http::client_errc::unavailable) << single.text();
    ASSERT_EQ(batch.size(), 1u);
    EXPECT_EQ(batch[0].failure, qb::http::client_errc::unavailable);
}

// With automatic reconnection a request queued behind one whose connection ended is kept for the next connection; the
// callback of the one that failed turns automatic reconnection off: the request kept fails then, never written --
// `unavailable`, 503, "HTTP/1.1 client is not connected".
TEST(Http1ClientFailure, ARequestKeptForReconnectionFailsUnavailableWhenACallbackTurnsReconnectionOff) {
    qb::io::async::init();
    ScriptPeer                         peer{false, 1, [](int, Conn &conn) {
                        static_cast<void>(conn.read_request());
                        conn.fin();
                        static_cast<void>(conn.drain());
                                            }};
    http1_client_failure_test::Outcome first, second;
    {
        auto client    = qb::http1::make_client(peer.url());
        bool connected = false;
        EXPECT_TRUE(client->connect([&connected](bool ok, std::string const &) { connected = ok; }));
        ASSERT_TRUE(http1_client_failure_test::pump_until([&] { return connected; })) << "the client never connected";
        auto *const raw = client.get();
        EXPECT_TRUE(client->push_request(qb::http::Request{qb::io::uri{peer.url("/first")}}, [&first, raw](qb::http::Response r) {
            first.take(std::move(r));
            raw->set_auto_reconnect(false);
        }));
        EXPECT_TRUE(client->push_request(qb::http::Request{qb::io::uri{peer.url("/second")}},
                                         [&](qb::http::Response r) { second.take(std::move(r)); }));
        EXPECT_TRUE(http1_client_failure_test::pump_until([&] { return first.count > 0 && second.count > 0; }));
    }
    static_cast<void>(http1_client_failure_test::pump_until([] { return false; }, 30ms));
    EXPECT_EQ(first.failure, qb::http::client_errc::connection_closed) << first.text();
    EXPECT_EQ(second.status, 503) << second.text();
    EXPECT_EQ(second.failure, qb::http::client_errc::unavailable) << second.text();
    EXPECT_EQ(second.body, "HTTP/1.1 client is not connected") << second.text();
}

// A client no shared_ptr owns -- constructed in place -- cannot connect for a request (connect() needs an owner to keep
// alive): with automatic reconnection, the request it queued fails at once, never written -- `unavailable`, 503, "HTTP/1.1
// client no longer available".
TEST(Http1ClientFailure, ARequestOnAClientNoSharedPtrOwnsFailsUnavailable) {
    qb::io::async::init();
    http1_client_failure_test::Outcome outcome;
    {
        qb::http1::Client client("http://127.0.0.1:9/");
        static_cast<void>(client.push_request(qb::http::Request{qb::io::uri{"http://127.0.0.1:9/f"}},
                                              [&](qb::http::Response r) { outcome.take(std::move(r)); }));
        EXPECT_TRUE(http1_client_failure_test::pump_until([&] { return outcome.count > 0; }, 1s));
    }
    EXPECT_EQ(outcome.status, 503) << outcome.text();
    EXPECT_EQ(outcome.failure, qb::http::client_errc::unavailable) << outcome.text();
    EXPECT_EQ(outcome.body, "HTTP/1.1 client no longer available") << outcome.text();
}

#if QB_HAS_SSL
// A connect whose TLS handshake is never answered -- the TCP handshake made by the kernel, nothing accepts -- past the
// client's connect timeout: the request that waited for it was never written, `unavailable`, 503.
TEST(Http1ClientFailure, AConnectThatTimesOutFailsTheRequestUnavailable) {
    qb::io::async::init();
    qb::io::tcp::listener silent; // listens, never accepts
    ASSERT_EQ(silent.listen_v4(0, "127.0.0.1"), 0);
    const auto                         url = "https://127.0.0.1:" + std::to_string(silent.local_endpoint().port());
    http1_client_failure_test::Outcome outcome;
    {
        auto client = qb::http1::make_client(url);
        client->set_verify_peer(false);
        client->set_auto_reconnect(false);
        client->set_connect_timeout(300ms);
        client->set_request_timeout(5s);
        int        told = 0;
        bool       up   = true;
        const auto from = std::chrono::steady_clock::now();
        EXPECT_TRUE(client->connect([&](bool ok, std::string const &) {
            ++told;
            up = ok;
        }));
        EXPECT_TRUE(
            client->push_request(qb::http::Request{qb::io::uri{url + "/f"}}, [&](qb::http::Response r) { outcome.take(std::move(r)); }));
        EXPECT_TRUE(http1_client_failure_test::pump_until([&] { return outcome.count > 0; }, 4s));
        EXPECT_GE(std::chrono::steady_clock::now() - from, 250ms) << "answered before the connect's deadline: " << outcome.text();
        EXPECT_EQ(told, 1);
        EXPECT_FALSE(up);
    }
    static_cast<void>(http1_client_failure_test::pump_until([] { return false; }, 30ms));
    EXPECT_EQ(outcome.status, 503) << outcome.text();
    EXPECT_EQ(outcome.failure, qb::http::client_errc::unavailable) << outcome.text();
    // The connector's own deadline is ETIMEDOUT (WSAETIMEDOUT on Windows), worded by the system: "Connection timed out"
    // on POSIX, a sentence with no "timed out" in it on Windows -- the needle is that wording, never a word of it.
    const std::string deadline = std::error_code(ETIMEDOUT, std::system_category()).message();
    EXPECT_NE(outcome.body.find(deadline), std::string::npos) << "the text names the deadline (\"" << deadline << "\"): " << outcome.text();
}
#else
// https in a build without TLS: refused where it is asked, never written -- `unavailable`, 503, on the one-shot verb.
TEST(Http1ClientFailure, AnHttpsRequestInABuildWithoutTlsFailsUnavailable) {
    qb::io::async::init();
    const auto outcome = http1_client_failure_test::fetch(Via::one_shot, "https://127.0.0.1:9/f");
    EXPECT_EQ(outcome.status, 503) << outcome.text();
    EXPECT_EQ(outcome.failure, qb::http::client_errc::unavailable) << outcome.text();
}
#endif

// ------------------------------------------------------------------------- a redirect chain's last value (Huly QB-1284)
namespace http1_client_failure_test {
/// What a redirect chain answered: the terminal reply and how many hops it recorded.
struct Chain {
    Outcome     terminal;
    std::size_t hops      = 99;
    int         processed = 0;
};

/// A POST to a first server that processes it and answers 303 to @p next, followed with cross-origin allowed.
inline Chain
follow_a_303_to(std::string const &next) {
    Chain                     chain;
    std::atomic<int>          processed{0};
    ScriptPeer                origin{false, 1, [&](int, Conn &conn) {
                          const auto request = conn.read_request();
                          if (request.rfind("POST /a", 0) == 0)
                              ++processed; // the order is placed
                          static_cast<void>(conn.write("HTTP/1.1 303 See Other\r\nLocation: " + next + "\r\nContent-Length: 0\r\n\r\n"));
                          conn.disconnect();
                                     }};
    auto                      outcome = std::make_shared<Outcome>();
    auto                      hops    = std::make_shared<std::size_t>(99);
    qb::http::RedirectOptions options;
    options.allow_cross_origin = true;
    qb::http::Request request{qb::http::method::POST, qb::io::uri{origin.url("/a")}};
    request.body() = "order=1";
    qb::http::REQUEST(
        std::move(request),
        [outcome, hops](qb::http::async::RedirectReply &&reply) {
            *hops = reply.hops.size();
            outcome->take(std::move(reply.response));
        },
        5s, true, options);
    EXPECT_TRUE(pump_until([&] { return outcome->count > 0; })) << "the redirect follower never answered";
    static_cast<void>(pump_until([] { return false; }, 30ms));
    chain.terminal  = *outcome;
    chain.hops      = *hops;
    chain.processed = processed.load();
    return chain;
}
} // namespace http1_client_failure_test

// A POST the first server processed -- it answered 303 --, whose next hop cannot connect: the application's request WAS
// processed, so the terminal reply is never `unavailable` (it was, and a retry on "not processed" sent the POST again):
// `connection_closed`, the status kept (503), the text naming the hop, why, and the hops answered.
TEST(Http1ClientFailure, ARedirectChainWithAnAnsweredHopNeverEndsUnavailable) {
    qb::io::async::init();
    const auto chain =
        http1_client_failure_test::follow_a_303_to("http://127.0.0.1:" + std::to_string(http1_client_failure_test::closed_port()) + "/b");
    ASSERT_EQ(chain.processed, 1) << "the case proves nothing: the first server did not process the POST";
    EXPECT_EQ(chain.hops, 1u);
    EXPECT_EQ(chain.terminal.status, 503) << chain.terminal.text();
    EXPECT_EQ(chain.terminal.failure, qb::http::client_errc::connection_closed) << chain.terminal.text();
    EXPECT_EQ(chain.terminal.body.rfind("Redirect hop 2 failed after 1 answered hop(s): ", 0), 0u) << chain.terminal.text();
}

// A first hop that cannot connect: no hop answered, nothing processed -- `unavailable`, as before.
TEST(Http1ClientFailure, ARedirectChainWhoseFirstHopCannotConnectFailsUnavailable) {
    qb::io::async::init();
    auto                      outcome = std::make_shared<http1_client_failure_test::Outcome>();
    auto                      hops    = std::make_shared<std::size_t>(99);
    qb::http::RedirectOptions options;
    options.allow_cross_origin = true;
    qb::http::REQUEST(
        qb::http::Request{
            qb::http::method::POST, qb::io::uri{"http://127.0.0.1:" + std::to_string(http1_client_failure_test::closed_port()) + "/a"}
        },
        [outcome, hops](qb::http::async::RedirectReply &&reply) {
            *hops = reply.hops.size();
            outcome->take(std::move(reply.response));
        },
        5s, true, options);
    EXPECT_TRUE(http1_client_failure_test::pump_until([&] { return outcome->count > 0; }));
    EXPECT_EQ(*hops, 0u);
    EXPECT_EQ(outcome->status, 503) << outcome->text();
    EXPECT_EQ(outcome->failure, qb::http::client_errc::unavailable) << outcome->text();
}

// A Location of another scheme is no hop: the follower stops there and the terminal reply is the 303 itself, the
// server's, with no failure -- a hop refused for its scheme is reached by no chain.
TEST(Http1ClientFailure, ARedirectToAnotherSchemeEndsTheChainAtTheRedirect) {
    qb::io::async::init();
    const auto chain = http1_client_failure_test::follow_a_303_to("ftp://127.0.0.1/b");
    ASSERT_EQ(chain.processed, 1);
    EXPECT_EQ(chain.hops, 0u);
    EXPECT_EQ(chain.terminal.status, 303) << chain.terminal.text();
    EXPECT_FALSE(chain.terminal.failure) << chain.terminal.text();
}

#if !QB_HAS_SSL
// Without TLS in the build, a chain whose FIRST hop is https: refused where it is asked, no hop answered, nothing
// written -- 503 `unavailable`, `hops` empty, safe to send again (the follower's own refusal, redirect.h's `#if
// !QB_HAS_SSL` branch; Huly QB-1284).
TEST(Http1ClientFailure, ARedirectChainWhoseFirstHopIsHttpsInABuildWithoutTlsFailsUnavailable) {
    qb::io::async::init();
    auto                      outcome = std::make_shared<http1_client_failure_test::Outcome>();
    auto                      hops    = std::make_shared<std::size_t>(99);
    auto                      safe    = std::make_shared<bool>(false);
    qb::http::RedirectOptions options;
    options.allow_cross_origin = true;
    qb::http::REQUEST(
        qb::http::Request{qb::http::method::POST, qb::io::uri{"https://127.0.0.1:9/a"}},
        [outcome, hops, safe](qb::http::async::RedirectReply &&reply) {
            *hops = reply.hops.size();
            *safe = qb::http::safe_to_send_again(reply.response.failure);
            outcome->take(std::move(reply.response));
        },
        5s, true, options);
    EXPECT_TRUE(http1_client_failure_test::pump_until([&] { return outcome->count > 0; }));
    EXPECT_EQ(*hops, 0u);
    EXPECT_EQ(outcome->status, 503) << outcome->text();
    EXPECT_EQ(outcome->failure, qb::http::client_errc::unavailable) << outcome->text();
    EXPECT_TRUE(*safe) << outcome->text();
}

// Without TLS in the build, a 303 to https: the hop cannot be made, after a hop answered -- `connection_closed`, 503.
TEST(Http1ClientFailure, ARedirectChainToHttpsInABuildWithoutTlsNeverEndsUnavailable) {
    qb::io::async::init();
    const auto chain = http1_client_failure_test::follow_a_303_to("https://127.0.0.1:9/b");
    ASSERT_EQ(chain.processed, 1);
    EXPECT_EQ(chain.hops, 1u);
    EXPECT_EQ(chain.terminal.status, 503) << chain.terminal.text();
    EXPECT_EQ(chain.terminal.failure, qb::http::client_errc::connection_closed) << chain.terminal.text();
}
#endif

// ------------------------------------------------------------- a connect's error, not the thread's slot (Huly QB-1284)
namespace http1_client_failure_test {
/// A TCP socket whose is_open() leaves ETIMEDOUT in the thread's error slot: a call between the connect's failure and
/// what its completion reads -- the one-shot session's completion calls is_open() first.
class polluting_socket : public qb::io::tcp::socket {
public:
    polluting_socket()                                        = default;
    polluting_socket(polluting_socket &&) noexcept            = default;
    polluting_socket &operator=(polluting_socket &&) noexcept = default;

    [[nodiscard]] bool
    is_open() const {
        const bool open = qb::io::tcp::socket::is_open();
#ifdef _WIN32
        ::WSASetLastError(WSAETIMEDOUT);
#else
        errno = ETIMEDOUT;
#endif
        return open;
    }
};
/// The plain TCP transport over that socket.
class polluting_tcp : public qb::io::stream<polluting_socket> {
public:
    static constexpr bool
    is_secure() noexcept {
        return false;
    }
};
} // namespace http1_client_failure_test

// A refused connect, its completion's first call leaving ETIMEDOUT in the thread's slot: the text names the refusal --
// the connect's own error, handed typed --, not the slot's "timed out". Read from the slot, the text moved with it.
TEST(Http1ClientFailure, AConnectFailureIsNamedByItsOwnErrorWhateverTheThreadsSlotHoldsAfter) {
    qb::io::async::init();
    const auto port = http1_client_failure_test::closed_port();
    ASSERT_NE(port, 0) << "no port to close";
    auto              outcome = std::make_shared<http1_client_failure_test::Outcome>();
    qb::http::Request request{qb::io::uri{"http://127.0.0.1:" + std::to_string(port) + "/f"}};
    request.set_header("host", "127.0.0.1:" + std::to_string(port));
    auto answer = [outcome](qb::http::async::Reply &&reply) {
        outcome->take(std::move(reply.response));
    };
    (new qb::http::async::session<decltype(answer), http1_client_failure_test::polluting_tcp>(std::move(answer), request))->connect(5s);
    EXPECT_TRUE(http1_client_failure_test::pump_until([&] { return outcome->count > 0; })) << "never answered";
    const std::string slot = std::error_code(ETIMEDOUT, std::system_category()).message();
    EXPECT_EQ(outcome->status, 503) << outcome->text();
    EXPECT_EQ(outcome->failure, qb::http::client_errc::unavailable) << outcome->text();
    EXPECT_NE(outcome->body.find(qb::http::test::refused_text()), std::string::npos) << "the refusal is not named: " << outcome->text();
    EXPECT_EQ(outcome->body.find(slot), std::string::npos) << "the text moved with the thread's slot: " << outcome->text();
}

// ------------------------------------------------------------------------------------ the end of a callback's closure
// What the closure of a request's callback does as it ends (Huly QB-1284; tests/shared/closure_end.h): the HTTP/1.1
// client destroys the callback of a request it answers under the read of the answer, or under the end of its
// connection -- where a disconnect() made with no callback on the stack frees the connection that is dispatching.
namespace closure_end_test {

/// The HTTP/1.1 kit: a server and a persistent client over plain TCP.
struct Http1 {
    using session_type                                  = qb::http::DefaultSession;
    static constexpr int  told_of_an_answer_that_closes = 200;  ///< the response itself: the field ends its connection
    static constexpr bool carries_one_request_at_a_time = true; ///< the next request is sent once the one before is answered

    std::unique_ptr<qb::http::Server<>> server = qb::http::make_server();
    std::uint16_t                       port   = qb::http::test::ephemeral_port();

    [[nodiscard]] static bool
    ready() {
        return true;
    }
    [[nodiscard]] bool
    listen() {
        return server->listen(qb::io::uri("http://127.0.0.1:" + std::to_string(port)));
    }
    [[nodiscard]] std::shared_ptr<qb::http1::Client>
    client() const {
        return qb::http1::make_client("http://127.0.0.1:" + std::to_string(port));
    }
    /// The server ends the connection of @p ctx, its request in flight.
    template <typename Ctx>
    void
    end(Ctx &ctx) {
        if (auto session = ctx.session())
            session->disconnect();
    }
};

INSTANTIATE_TYPED_TEST_SUITE_P(Http1, ClosureEnd, Http1);
INSTANTIATE_TYPED_TEST_SUITE_P(Http1, ConnectClosureEnd, Http1);
INSTANTIATE_TYPED_TEST_SUITE_P(Http1, PushedBackClosureEnd, Http1);
INSTANTIATE_TYPED_TEST_SUITE_P(Http1, DrainClosureEnd, Http1);
INSTANTIATE_TYPED_TEST_SUITE_P(Http1, GivenByName, Http1);

} // namespace closure_end_test

// A request refused where it is sent, behind an answer the client keeps for its turn (closure_end.h): its refusal is kept
// for that turn too, and the client is under the read of the first response when it moves the callback into the kept
// answer. A closure held by value and kept in place may be copied by that move: what each of its ends does, it does on
// a client that is whole.
TEST(Http1ClientFailure, RefusedBehindAKeptAnswerTheEndsOfAClosureHeldByValueDisconnect) {
    closure_end_test::refused_behind_a_kept_answer<closure_end_test::Http1>(closure_end_test::Does::disconnects,
                                                                            closure_end_test::Kept::in_place);
}
TEST(Http1ClientFailure, RefusedBehindAKeptAnswerTheEndOfAClosureHeldByValueAndKeptApartDisconnects) {
    closure_end_test::refused_behind_a_kept_answer<closure_end_test::Http1>(closure_end_test::Does::disconnects, closure_end_test::Kept::apart);
}
TEST(Http1ClientFailure, RefusedBehindAKeptAnswerTheEndsOfAClosureHeldByValuePush) {
    closure_end_test::refused_behind_a_kept_answer<closure_end_test::Http1>(closure_end_test::Does::pushes, closure_end_test::Kept::in_place);
}
TEST(Http1ClientFailure, RefusedBehindAKeptAnswerTheEndsOfAClosureHeldByValueDropTheLastReference) {
    closure_end_test::refused_behind_a_kept_answer<closure_end_test::Http1>(closure_end_test::Does::drops_the_last_reference,
                                                                            closure_end_test::Kept::in_place);
}

// A request the client accepts: what its push ends of the copies of a closure held by value, as it keeps the callback in
// its request, does what a callback may do (closure_end.h).
TEST(Http1ClientFailure, AnAcceptedPushWhoseEndsOfAClosureHeldByValueDisconnect) {
    closure_end_test::accepted_with_its_push_armed<closure_end_test::Http1>(closure_end_test::Does::disconnects);
}
TEST(Http1ClientFailure, AnAcceptedPushWhoseEndsOfAClosureHeldByValuePush) {
    closure_end_test::accepted_with_its_push_armed<closure_end_test::Http1>(closure_end_test::Does::pushes);
}
TEST(Http1ClientFailure, AnAcceptedPushWhoseEndsOfAClosureHeldByValueDropTheLastReference) {
    closure_end_test::accepted_with_its_push_armed<closure_end_test::Http1>(closure_end_test::Does::drops_the_last_reference);
}

// A 101 the request did not offer fails that request under the read of the 101 (502, `client_errc::protocol`): the
// closure of its callback ends there, and may disconnect the client.
TEST(Http1ClientFailure, AtASwitchTheRequestDidNotOfferTheClosuresEndDisconnects) {
    qb::io::async::init();
    closure_end_test::Seen seen;
    ScriptPeer             peer{false, 1, [](int, Conn &conn) {
                        static_cast<void>(conn.read_request());
                        static_cast<void>(conn.write("HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: foo\r\n\r\n"));
                        static_cast<void>(conn.drain()); // until the client ends its connection
                                }};
    qb::http::Request      request{qb::io::uri{peer.url("/f")}};
    auto                   client = qb::http1::make_client(peer.url());
    client->set_request_timeout(30s);
    auto held  = std::make_shared<closure_end_test::Held>(seen);
    held->then = closure_end_test::deed(closure_end_test::Does::disconnects, client, seen, request);
    ASSERT_TRUE(client->push_request(request, closure_end_test::watched(std::move(held), closure_end_test::Kept::in_place)));
    ASSERT_TRUE(closure_end_test::pump([&seen] { return seen.answered == 1 && seen.ends == 1; }))
        << "told " << seen.answered << ", closure ends " << seen.ends;
    EXPECT_EQ(seen.status, 502);
    closure_end_test::turns();
    client.reset();
    closure_end_test::turns();
    EXPECT_EQ(seen.answered, 1);
    EXPECT_EQ(seen.ends, 1);
}

// The session of a one-shot verb deletes itself once its callback has heard, and the callback's closure ends there. That end
// tears the thread's loop down, as a program that is done with it does: the session is the loop's, through its timer, and it
// is destroyed once.
TEST(Http1OneShotClosureEnd, TearsItsLoopDown) {
    int  heard = 0, status = 0, ends = 0;
    auto program = std::thread([&] { // a thread of its own: the loop torn down is this one's
        qb::io::async::init();
        struct TearsDown {
            int &ends;
            ~TearsDown() {
                ++ends;
                qb::io::async::listener::current.clear();
            }
        };
        std::shared_ptr<TearsDown> held(new TearsDown{ends});
        qb::http::GET(
            qb::http::Request{qb::io::uri{"http://127.0.0.1:1/f"}},
            [held = std::move(held), &heard, &status](qb::http::async::Reply &&reply) {
                ++heard;
                status = static_cast<int>(reply.response.status());
            },
            5s);
        EXPECT_TRUE(closure_end_test::pump([&ends] { return ends == 1; }));
    });
    program.join();
    EXPECT_EQ(heard, 1);
    EXPECT_EQ(status, 503);
    EXPECT_EQ(ends, 1);
}

// A request refused where it is pushed -- a client that is not connected, automatic reconnection off --, pushed back by
// the end of its callback's closure, eight times over: each refusal is heard on a turn of the client, none from inside
// the end of the closure before it -- as a callback that pushes its request back hears none from inside its own push.
// The closures are kept apart from their callback objects: each ends where the client destroys its callback.
TEST(Http1ClientFailure, ARefusalPushedBackFromTheClosuresEndIsHeardOnTheClientsTurn) {
    qb::io::async::init();
    struct Chain {
        int                   heard              = 0;
        int                   ending             = 0; ///< the ends of a closure on the stack
        int                   heard_under_an_end = 0;
        int                   left               = 8;
        std::function<void()> push;
    } chain;
    struct Link {
        Chain &chain;
        ~Link() {
            ++chain.ending;
            if (chain.left > 0) {
                --chain.left;
                chain.push();
            }
            --chain.ending;
        }
    };
    const qb::http::Request request{qb::io::uri{"http://127.0.0.1:9/f"}};
    auto                    client = qb::http1::make_client("http://127.0.0.1:9");
    client->set_auto_reconnect(false);
    chain.push = [&chain, &request, raw = client.get()] {
        auto link = std::shared_ptr<Link>(new Link{chain});
        EXPECT_TRUE(raw->push_request(request, [link = std::move(link), apart = std::array<char, 96>{}](qb::http::Response response) {
            EXPECT_EQ(response.status(), qb::http::status::SERVICE_UNAVAILABLE);
            ++link->chain.heard;
            link->chain.heard_under_an_end += link->chain.ending + apart[0];
        }));
    };
    chain.push();
    EXPECT_TRUE(closure_end_test::pump([&chain] { return chain.heard == 9; })) << "heard " << chain.heard << " of 9";
    closure_end_test::turns();
    EXPECT_EQ(chain.heard, 9);
    EXPECT_EQ(chain.left, 0);
    EXPECT_EQ(chain.heard_under_an_end, 0) << "a refusal was heard from inside the end of a closure";
    client.reset();
    closure_end_test::turns();
}

// ------------------------------------------------------------------- whose callable a one-shot verb calls (Huly QB-1284)
// A one-shot verb, or the redirect follower, has returned when it calls its callable, and the scope that made the request
// has usually ended by then: the request keeps a callable of its own, moved from a temporary, copied from a name. It is the
// caller's object only where the caller says so, with std::ref, or where that object cannot be copied.
namespace http1_client_failure_test {

/// The eight verbs, by the name each is called by.
inline constexpr std::array<char const *, 8> verbs{"REQUEST", "GET", "POST", "PUT", "DEL", "HEAD", "OPTIONS", "PATCH"};
/// TCP, and TLS where the build has it.
#if QB_HAS_SSL
inline constexpr int transports = 2;
#else
inline constexpr int transports = 1;
#endif

/// One function that sends a request and calls its callable after it has returned: a verb, over TCP or TLS, that follows
/// the redirects or not.
struct Door {
    std::size_t verb    = 0;
    bool        tls     = false;
    bool        follows = false;

    /// Sends @p request, @p callable forwarded as the caller gave it.
    template <typename Callable>
    void
    send(qb::http::Request request, Callable &&callable) const {
        const auto with = [&](auto const &...options) {
            switch (verb) {
                case 0:
                    return qb::http::REQUEST(std::move(request), std::forward<Callable>(callable), 30s, false, options...);
                case 1:
                    return qb::http::GET(std::move(request), std::forward<Callable>(callable), 30s, false, options...);
                case 2:
                    return qb::http::POST(std::move(request), std::forward<Callable>(callable), 30s, false, options...);
                case 3:
                    return qb::http::PUT(std::move(request), std::forward<Callable>(callable), 30s, false, options...);
                case 4:
                    return qb::http::DEL(std::move(request), std::forward<Callable>(callable), 30s, false, options...);
                case 5:
                    return qb::http::HEAD(std::move(request), std::forward<Callable>(callable), 30s, false, options...);
                case 6:
                    return qb::http::OPTIONS(std::move(request), std::forward<Callable>(callable), 30s, false, options...);
                default:
                    return qb::http::PATCH(std::move(request), std::forward<Callable>(callable), 30s, false, options...);
            }
        };
        if (!follows)
            with();
        else if constexpr (std::is_constructible_v<std::decay_t<Callable>, Callable>)
            with(qb::http::RedirectOptions{});
        else
            FAIL() << "a verb that follows redirects owns its callable: it takes no name that cannot be copied";
    }
};

/// What became of a callable and of its copies.
struct Tally {
    int copies  = 0;
    int moves   = 0;
    int alive   = 0;
    int answers = 0;
    int status  = 0;
};

/// A callable with a state of its own: how many answers this very object heard.
struct Counter {
    Tally *tally;
    int    heard = 0;

    explicit Counter(Tally &t)
        : tally(&t) {
        ++tally->alive;
    }
    Counter(Counter const &other)
        : tally(other.tally)
        , heard(other.heard) {
        ++tally->alive;
        ++tally->copies;
    }
    Counter(Counter &&other) noexcept
        : tally(other.tally)
        , heard(other.heard) {
        ++tally->alive;
        ++tally->moves;
    }
    Counter &operator=(Counter const &) = delete;
    ~Counter() {
        --tally->alive;
    }

    void
    operator()(qb::http::async::Reply &&reply) {
        ++heard;
        ++tally->answers;
        tally->status = reply.response.status().code();
    }
};

/// The same, which can be moved and not copied.
struct MovedCounter : Counter {
    using Counter::Counter;
    MovedCounter(MovedCounter &&) noexcept = default;
};
static_assert(!std::is_copy_constructible_v<MovedCounter>);

/// The same, which a constant can be called as.
struct ConstantCounter : Counter {
    using Counter::Counter;
    void
    operator()(qb::http::async::Reply &&reply) const {
        ++tally->answers;
        tally->status = reply.response.status().code();
    }
};

// What a door that kept a reference keeps, for each way to give it a callable.
template <typename Given, typename Kept>
inline constexpr bool keeps = std::is_same_v<qb::http::detail::kept_callable_t<Given>, Kept>;
struct AbstractCallable {
    virtual ~AbstractCallable()                        = default;
    virtual void operator()(qb::http::async::Reply &&) = 0;
};
static_assert(keeps<Counter, Counter> && keeps<Counter &, Counter> && keeps<Counter const &, Counter>);
static_assert(keeps<MovedCounter, MovedCounter> && keeps<MovedCounter &, MovedCounter &>);
static_assert(keeps<std::reference_wrapper<Counter>, std::reference_wrapper<Counter>>);
static_assert(keeps<std::reference_wrapper<Counter> &, std::reference_wrapper<Counter>>);
static_assert(keeps<void (&)(qb::http::async::Reply &&), void (*)(qb::http::async::Reply &&)>);
static_assert(keeps<AbstractCallable &, AbstractCallable &>); // no object of its type exists: the caller's is the one

/// A class others derive from: a copy made through a reference to it keeps this part alone.
struct Base : Counter {
    using Counter::Counter;
    Base(Base const &) = default;
    virtual ~Base()    = default;
    virtual void
    operator()(qb::http::async::Reply &&reply) {
        Counter::operator()(std::move(reply));
        tally->status = -1; // the base answered
    }
};
struct Derived final : Base {
    using Base::Base;
    void
    operator()(qb::http::async::Reply &&reply) override {
        Counter::operator()(std::move(reply));
    }
};
static_assert(keeps<Base &, Base &> && keeps<Base const &, Base const &> && keeps<Base, Base>);
static_assert(keeps<Derived &, Derived> && keeps<Derived const &, Derived>);

/// A class others may derive from, which is given as what it is.
struct Open : Counter {
    using Counter::Counter;
    Open(Open const &) = default;
    virtual ~Open()    = default;
};
static_assert(std::is_polymorphic_v<Open> && !std::is_final_v<Open>);

class OneShotDoors : public ::testing::TestWithParam<std::tuple<std::size_t, int, bool>> {
protected:
    OneShotDoors() {
        qb::io::async::init();
        door = Door{std::get<0>(GetParam()), std::get<1>(GetParam()) == 1, std::get<2>(GetParam())};
        peer.emplace(door.tls, 4, [](int, Conn &conn) {
            static_cast<void>(conn.read_request());
            static_cast<void>(conn.write("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));
            conn.disconnect();
        });
    }

    [[nodiscard]] qb::http::Request
    request() const {
        return qb::http::Request{qb::io::uri{peer->url()}};
    }

    /// Turns the loop until the request @p tally counts has been answered and has let go of what it kept.
    static void
    answered(Tally const &tally, int const kept_by_the_caller) {
        EXPECT_TRUE(pump_until([&] { return tally.answers == 1 && tally.alive == kept_by_the_caller; }))
            << tally.answers << " answer(s), " << tally.alive << " callable(s) alive for " << kept_by_the_caller;
        EXPECT_EQ(tally.answers, 1);
        EXPECT_EQ(tally.status, 200);
    }

    Door                      door;
    std::optional<ScriptPeer> peer;
};

/// The verbs alone: they used to keep a callable given by name by reference, and still do where a copy would not be it.
class OneShotDoorsThatBorrowed : public OneShotDoors {};
/// The verbs that follow redirects: they have always copied it.
class OneShotDoorsThatCopied : public OneShotDoors {};

/// A function of the program, given by its name.
inline int answers_of_a_function = 0;
inline void
a_function(qb::http::async::Reply &&reply) {
    answers_of_a_function += reply.response.status() == qb::http::status::SERVICE_UNAVAILABLE ? 1 : 100;
}

} // namespace http1_client_failure_test

using http1_client_failure_test::Counter;
using http1_client_failure_test::MovedCounter;
using http1_client_failure_test::OneShotDoors;
using http1_client_failure_test::OneShotDoorsThatBorrowed;
using http1_client_failure_test::OneShotDoorsThatCopied;
using http1_client_failure_test::Tally;

// The most ordinary shape there is: the callback has a name, and the function that sent the request returns.
TEST_P(OneShotDoors, ACallableGivenByNameHearsTheAnswerAfterItsScope) {
    int         answers = 0;
    std::string word;
    {
        auto callback = [&answers, &word, mine = std::string(64, 'w')](qb::http::async::Reply &&) {
            word = mine;
            ++answers;
        };
        door.send(request(), callback);
    }
    EXPECT_TRUE(http1_client_failure_test::pump_until([&answers] { return answers > 0; })) << "never answered";
    EXPECT_EQ(word, std::string(64, 'w'));
    http1_client_failure_test::ScriptPeer &server = *peer;
    EXPECT_TRUE(http1_client_failure_test::pump_until([&server] { return server.served == 1; }));
    EXPECT_EQ(answers, 1);
}

TEST_P(OneShotDoors, ACallableGivenByNameIsCopiedOnceAndATemporaryIsMoved) {
    Tally   named;
    Counter callable{named};
    door.send(request(), callable);
    EXPECT_EQ(named.copies, 1);
    EXPECT_EQ(named.moves, 0) << "a type with no move is copied again there";
    answered(named, 1);
    EXPECT_EQ(callable.heard, 0) << "the caller's own object heard the answer";

    Tally                                            constant;
    http1_client_failure_test::ConstantCounter const unchanging{constant}; // copied as a plain object: once, and moved from there on
    door.send(request(), unchanging);
    EXPECT_EQ(constant.copies, 1);
    answered(constant, 1);
    EXPECT_EQ(constant.copies, 1) << "the answer copied it";

    Tally temporary;
    door.send(request(), Counter{temporary});
    answered(temporary, 0);
    EXPECT_EQ(temporary.copies, 0);
    EXPECT_LE(temporary.moves, 1);

    Tally        moved;
    MovedCounter handed_over{moved};
    door.send(request(), std::move(handed_over));
    answered(moved, 1);
    EXPECT_LE(moved.moves, 1);
}

TEST_P(OneShotDoors, StdRefSharesTheCallersCallable) {
    Tally   tally;
    Counter callable{tally};
    door.send(request(), std::ref(callable));
    answered(tally, 1);
    EXPECT_EQ(callable.heard, 1);
    auto shared   = std::ref(callable); // a name again: the reference is what is copied
    tally.answers = 0;
    door.send(request(), shared);
    answered(tally, 1);
    EXPECT_EQ(callable.heard, 2);
    EXPECT_EQ(tally.copies + tally.moves, 0);
}

TEST_P(OneShotDoorsThatBorrowed, ANamedCallableThatCannotBeCopiedIsTheOneCalled) {
    Tally        tally;
    MovedCounter callable{tally};
    door.send(request(), callable);
    answered(tally, 1);
    EXPECT_EQ(callable.heard, 1);
    EXPECT_EQ(tally.moves, 0) << "the caller's object was moved from";
}

// A copy made through a reference to a base would answer as the base: the caller's object is the one called.
TEST_P(OneShotDoorsThatBorrowed, ABaseReferenceGivenByNameIsAnsweredByTheDerivedClass) {
    using http1_client_failure_test::Base;
    using http1_client_failure_test::Derived;
    Tally   tally;
    Derived callable{tally};
    Base   &base = callable;
    door.send(request(), base);
    answered(tally, 1);
    EXPECT_EQ(callable.heard, 1);
    EXPECT_EQ(tally.copies, 0);

    Tally   named;
    Derived whole{named}; // nothing derives from it: its copy is whole
    door.send(request(), whole);
    answered(named, 1);
    EXPECT_EQ(whole.heard, 0);
    EXPECT_EQ(named.copies, 1);
}

// Theirs is a copy whatever its class: the program's own object may be gone when the answer comes.
TEST_P(OneShotDoorsThatCopied, APolymorphicCallableGivenByNameHearsTheAnswerAfterItsScope) {
    Tally tally;
    {
        http1_client_failure_test::Open callable{tally};
        door.send(request(), callable);
    }
    EXPECT_EQ(tally.alive, 1) << "the request holds none of its own";
    answered(tally, 0);
    EXPECT_EQ(tally.copies, 1);
}

namespace http1_client_failure_test {

/// Every verb, over TCP and TLS, following redirects as @p follows says.
template <typename Follows>
[[nodiscard]] auto
doors(Follows const &follows) {
    return ::testing::Combine(::testing::Range(std::size_t{0}, verbs.size()), ::testing::Range(0, transports), follows);
}

[[nodiscard]] inline std::string
door_name(::testing::TestParamInfo<OneShotDoors::ParamType> const &info) {
    return std::string(verbs[std::get<0>(info.param)]) + (std::get<1>(info.param) == 1 ? "_tls" : "")
           + (std::get<2>(info.param) ? "_follows" : "");
}

} // namespace http1_client_failure_test

INSTANTIATE_TEST_SUITE_P(Http1ClientFailure, OneShotDoors, http1_client_failure_test::doors(::testing::Bool()),
                         http1_client_failure_test::door_name);
INSTANTIATE_TEST_SUITE_P(Http1ClientFailure, OneShotDoorsThatBorrowed, http1_client_failure_test::doors(::testing::Values(false)),
                         http1_client_failure_test::door_name);
INSTANTIATE_TEST_SUITE_P(Http1ClientFailure, OneShotDoorsThatCopied, http1_client_failure_test::doors(::testing::Values(true)),
                         http1_client_failure_test::door_name);

// A scheme the verb refuses is answered inside the call: by the same callable an answer of the network would reach.
TEST(Http1ClientFailure, ARefusedSchemeIsHeardByTheCallableTheRequestKeeps) {
    qb::io::async::init();
    const auto refused = [] {
        return qb::http::Request{qb::io::uri{"ftp://127.0.0.1/f"}};
    };
    for (bool const follows : {false, true}) {
        SCOPED_TRACE(follows ? "redirects followed" : "the verb alone");
        http1_client_failure_test::Door const door{1, false, follows};
        Tally                                 tally;
        Counter                               callable{tally};
        door.send(refused(), callable);
        EXPECT_TRUE(http1_client_failure_test::pump_until([&tally] { return tally.answers == 1 && tally.alive == 1; }));
        EXPECT_EQ(tally.status, 400);
        EXPECT_EQ(tally.copies, 1);
        EXPECT_EQ(callable.heard, 0);
        door.send(refused(), std::ref(callable));
        EXPECT_TRUE(http1_client_failure_test::pump_until([&tally] { return tally.answers == 2; }));
        EXPECT_EQ(callable.heard, 1);
        EXPECT_EQ(tally.copies, 1);
    }
}

// What else has a name: a function, a constant, a std::function.
TEST(Http1ClientFailure, AFunctionAConstantAndAStdFunctionAreGivenByName) {
    qb::io::async::init();
    const auto port = http1_client_failure_test::closed_port();
    ASSERT_NE(port, 0) << "no port to close";
    for (bool const follows : {false, true}) {
        SCOPED_TRACE(follows ? "redirects followed" : "the verb alone");
        http1_client_failure_test::Door const door{1, false, follows};
        const auto                            request = [port] {
            return qb::http::Request{qb::io::uri{"http://127.0.0.1:" + std::to_string(port) + "/f"}};
        };
        int constant = 0, held = 0;
        http1_client_failure_test::answers_of_a_function = 0;
        {
            const auto callback = [&constant, word = std::string(64, 'w')](qb::http::async::Reply &&) {
                constant += word == std::string(64, 'w');
            };
            std::function<void(qb::http::async::Reply &&)> function = [&held, word = std::string(64, 'w')](qb::http::async::Reply &&) {
                held += word == std::string(64, 'w');
            };
            door.send(request(), http1_client_failure_test::a_function);
            door.send(request(), callback);
            door.send(request(), function);
        }
        EXPECT_TRUE(http1_client_failure_test::pump_until([&] {
            return http1_client_failure_test::answers_of_a_function == 1 && constant == 1 && held == 1;
        })) << http1_client_failure_test::answers_of_a_function
            << ", " << constant << ", " << held;
    }
}
