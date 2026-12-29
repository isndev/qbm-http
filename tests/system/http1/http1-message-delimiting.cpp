/**
 * @file qbm/http/tests/system/http1/http1-message-delimiting.cpp
 * @brief Where an HTTP/1.1 message ends, form by form, as the server and the client read it on a connection (Huly QB-1463).
 *
 * One case per form and per side. The forms are those whose reading decides where a message ends, or whether another follows
 * it: the octets of a quoted chunk extension, the whitespace around a `Content-Length`, a `Transfer-Encoding`, a `close` or
 * a `keep-alive` option, the end of a status line and of a request line, a `Transfer-Encoding` with no value.
 *
 * **The server** reads the form with a second request written behind it in one go, and the case names what was answered and
 * what was routed: a message that ends where it should leaves the second one whole. That one asks for the close, so every
 * exchange ends by itself. **The client** reads the form from a peer that writes it, then sends another request: the case
 * names both answers, and the connections it took -- one when the first response left it usable, two when it did not.
 *
 * Each case has its controls, read the same way: a message of the same shape that is taken, and one that is refused.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include <qb/io/async.h>
#include <qb/io/async/coroutine.h>
#include <qb/io/system/sys__socket.h>
#include <qb/io/tcp/listener.h>
#include <qb/io/tcp/socket.h>
#include <qbm/http/http.h>

#include "../../shared/loopback_server.h"

using namespace std::chrono_literals;

namespace http1_message_delimiting_test {

using steady = std::chrono::steady_clock;

/// The wall no exchange reaches: only a hang does.
constexpr auto k_budget = 30s;

const std::string k_length  = "Content-Length: 5\r\n";
const std::string k_chunked = "Transfer-Encoding: chunked\r\n";
const std::string k_chunks  = "5\r\nhello\r\n0\r\n\r\n";

// ---- the server ----------------------------------------------------------------------------------------------------------

class Server;
class Session : public qb::http::use<Session>::session<Server> {
public:
    explicit Session(Server &server);
};

/// Answers 200 to a POST of `/up`, to a GET of `/now` and of `/next`, and keeps what it routed, body and all.
class Server : public qb::http::use<Server>::server<Session> {
    std::mutex  _lock;
    std::string _routed;

public:
    Server() {
        const auto route = [this](auto ctx) {
            {
                std::lock_guard<std::mutex> hold(_lock);
                _routed += " " + std::string(ctx->request().uri().path()) + "[" + ctx->request().body().template as<std::string>() + "]";
            }
            ctx->response().status() = qb::http::status::OK;
            ctx->complete();
        };
        router().post("/up", route);
        router().get("/now", route);
        router().get("/next", route);
        router().compile();
    }

    [[nodiscard]] std::string
    take_routed() {
        std::lock_guard<std::mutex> hold(_lock);
        return std::exchange(_routed, {});
    }
};

Session::Session(Server &server)
    : session(server) {}

/// One server for a case, on its own thread.
class Exchange {
    Server                              *_server = nullptr;
    qb::http::test::ServerThread<Server> _thread;

public:
    Exchange()
        : _thread([this](Server &server) {
            _server = &server;
            if (server.transport().listen_v4(0, "127.0.0.1") != 0)
                return false;
            server.start();
            return true;
        }) {
        if (!_thread.ready())
            throw std::runtime_error("the server did not start");
    }

    /// Writes @p wire and a second request behind it on one connection, and reads to its end. @return the status of each
    /// answer, then each path routed with its body: `200 200 /up[hello] /next[]`.
    [[nodiscard]] std::string
    of(std::string const &wire) {
        qb::io::tcp::socket peer;
        if (peer.connect_v4("127.0.0.1", _thread.port()) != 0 || peer.set_nonblocking(true) != 0)
            throw std::runtime_error("cannot connect to the server");
        const std::string all = wire + "GET /next HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
        if (peer.write(all.data(), all.size()) != static_cast<int>(all.size()))
            throw std::runtime_error("the requests were not written whole");

        std::string answers;
        const auto  deadline = steady::now() + k_budget;
        for (;;) {
            char      buffer[4096];
            const int n = ::recv(peer.native_handle(), buffer, static_cast<int>(sizeof(buffer)), 0);
            if (n > 0) {
                answers.append(buffer, static_cast<std::size_t>(n));
                continue;
            }
            if (n == 0 || !qb::io::socket::not_recv_error(qb::io::socket::get_last_errno()))
                break;
            if (steady::now() > deadline)
                return "the connection did not end";
            std::this_thread::sleep_for(1ms);
        }

        std::string said;
        for (auto at = answers.find("HTTP/1.1 "); at != std::string::npos; at = answers.find("HTTP/1.1 ", at + 1))
            said += (said.empty() ? "" : " ") + answers.substr(at + 9, 3);
        return said + _server->take_routed();
    }
};

[[nodiscard]] std::string
post(std::string const &fields, std::string const &body) {
    return "POST /up HTTP/1.1\r\nHost: a\r\n" + fields + "\r\n" + body;
}

constexpr std::string_view k_both_served  = "200 200 /up[hello] /next[]"; ///< the second request was read behind the first
constexpr std::string_view k_first_served = "200 /up[hello]";             ///< and the connection ended there
constexpr std::string_view k_refused      = "400";                        ///< nothing was routed

// ---- the client ----------------------------------------------------------------------------------------------------------

/// Writes @p first behind the first request it reads, whole or cut, and a plain response behind each other one.
class Peer {
    std::string           _first;
    bool                  _ends;
    std::atomic<bool>     _stop{false};
    std::atomic<int>      _connections{0};
    qb::io::tcp::listener _listener;
    std::thread           _thread;

    void
    run() {
        std::vector<std::pair<qb::io::tcp::socket, std::string>> peers;
        int                                                      requests = 0;
        while (!_stop) {
            if (auto socket = _listener.accept(); socket.is_open()) {
                static_cast<void>(socket.set_nonblocking(true));
                peers.emplace_back(std::move(socket), std::string());
                ++_connections;
            }
            for (auto &[socket, input] : peers) {
                char      buffer[2048];
                const int n = socket.is_open() ? socket.read(buffer, sizeof(buffer)) : -1;
                if (n <= 0)
                    continue;
                input.append(buffer, static_cast<std::size_t>(n));
                for (auto end = input.find("\r\n\r\n"); end != std::string::npos; end = input.find("\r\n\r\n")) {
                    input.erase(0, end + 4);
                    const bool        first  = requests++ == 0;
                    const std::string answer = first ? _first : "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong";
                    static_cast<void>(socket.write(answer.data(), answer.size()));
                    if (first && _ends)
                        static_cast<void>(::shutdown(socket.native_handle(), QB_SD_SEND));
                }
            }
            std::this_thread::sleep_for(1ms);
        }
    }

public:
    Peer(std::string first, bool const ends)
        : _first(std::move(first))
        , _ends(ends) {
        if (_listener.listen_v4(0, "127.0.0.1") != 0 || _listener.set_nonblocking(true) != 0)
            throw std::runtime_error("the peer cannot listen");
        _thread = std::thread([this] { run(); });
    }
    ~Peer() {
        _stop = true;
        _thread.join();
    }

    [[nodiscard]] std::uint16_t
    port() const {
        return _listener.local_endpoint().port();
    }
    [[nodiscard]] int
    connections() const {
        return _connections;
    }
};

struct How {
    bool head = false; ///< the form answers a HEAD
    bool ends = false; ///< the peer ends its side behind the form
};

/// What the client says of an answer: its status and its body, or that the client refused the response.
[[nodiscard]] std::string
said(qb::http::Response const &answer) {
    if (answer.failure == qb::http::client_errc::protocol)
        return "refused";
    if (answer.failure)
        return "failed: " + answer.failure.message();
    return std::to_string(answer.status().code()) + "[" + answer.body().template as<std::string>() + "]";
}

/// Sends a request answered with @p wire, then another one. @return both answers and the connections they took:
/// `200[hello] 200[pong] 1`.
[[nodiscard]] std::string
asked(std::string const &wire, How const how = {}) {
    qb::io::async::init();
    Peer       peer(wire, how.ends);
    auto       client = qb::http1::make_client("http://127.0.0.1:" + std::to_string(peer.port()) + "/");
    const auto send   = [&client](qb::http::method const method, char const *path) {
        return said(qb::http::run_sync(client->push_request(qb::http::Request{method, qb::io::uri(path)})));
    };
    client->set_request_timeout(k_budget);
    std::string all = send(how.head ? qb::http::method::HEAD : qb::http::method::GET, "/first");
    all += " " + send(qb::http::method::GET, "/second");
    all += " " + std::to_string(peer.connections());
    client->disconnect();
    client.reset();
    for (int turn = 0; turn < 20; ++turn)
        qb::io::async::run(EVRUN_NOWAIT);
    return all;
}

[[nodiscard]] std::string
reply(std::string const &fields, std::string const &body) {
    return "HTTP/1.1 200 OK\r\n" + fields + "\r\n" + body;
}

/// Another response, written behind the form in the same write.
const std::string k_behind = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nbehind";

constexpr std::string_view k_kept    = "200[hello] 200[pong] 1"; ///< the response, and its connection served the next request
constexpr std::string_view k_retired = "200[hello] 200[pong] 2"; ///< the response, and the next request took another connection
constexpr std::string_view k_denied  = "refused 200[pong] 2";    ///< the client refused the response, and its connection

} // namespace http1_message_delimiting_test

using namespace http1_message_delimiting_test;

// ---- DEL in the quoted value of a chunk extension -----------------------------------------------------------------------

// The value is a quoted-string (RFC 9112 §7.1.1): DEL is not in it (RFC 9110 §5.6.4), HTAB and the octets past 0x7f are.
TEST(Http1MessageDelimiting, TheServerRefusesDelInAQuotedChunkExtensionValue) {
    Exchange   exchange;
    const auto chunks = [](std::string const &value) {
        return "5;x=\"" + value + "\"\r\nhello\r\n0\r\n\r\n";
    };
    ASSERT_EQ(exchange.of(post(k_chunked, chunks("a \t\x80"))), k_both_served);
    ASSERT_EQ(exchange.of(post(k_chunked, chunks("a\x01"))), k_refused);
    EXPECT_EQ(exchange.of(post(k_chunked, chunks("a\x7f"))), k_refused);
    EXPECT_EQ(exchange.of(post(k_length + k_chunked, chunks("a\x7f"))), k_refused);
}

TEST(Http1MessageDelimiting, TheClientRefusesDelInAQuotedChunkExtensionValue) {
    const auto chunks = [](std::string const &value) {
        return "5;x=\"" + value + "\"\r\nhello\r\n0\r\n\r\n";
    };
    ASSERT_EQ(asked(reply(k_chunked, chunks("a \t\x80"))), k_kept);
    ASSERT_EQ(asked(reply(k_chunked, chunks("a\x01"))), k_denied);
    EXPECT_EQ(asked(reply(k_chunked, chunks("a\x7f"))), k_denied);
    EXPECT_EQ(asked(reply(k_chunked, chunks("a\x7f")) + k_behind), k_denied);
    EXPECT_EQ(asked(reply(k_length + k_chunked, chunks("a\x7f"))), k_denied);
}

// ---- HTAB around a Content-Length ---------------------------------------------------------------------------------------

// HTAB is whitespace around a field value, as SP is (RFC 9110 §5.6.3): the length is read, and nothing but it.
TEST(Http1MessageDelimiting, TheServerReadsAContentLengthBetweenTabs) {
    Exchange exchange;
    ASSERT_EQ(exchange.of(post("Content-Length: 5\r\n", "hello")), k_both_served);
    ASSERT_EQ(exchange.of(post("Content-Length: 5x\r\n", "hello")), k_refused);
    for (std::string const value : {"\t5", "5\t", "\t5\t", " \t5 \t "})
        EXPECT_EQ(exchange.of(post("Content-Length:" + value + "\r\n", "hello")), k_both_served) << value;
    for (std::string const value : {"5\t6", "\t", "5\t,\t6"})
        EXPECT_EQ(exchange.of(post("Content-Length:" + value + "\r\n", "hello")), k_refused) << value;
    EXPECT_EQ(exchange.of(post("Content-Length:\t5\t\r\n" + k_chunked, k_chunks)), k_refused);
    EXPECT_EQ(exchange.of(post(k_chunked + "Content-Length:\t5\t\r\n", k_chunks)), k_refused);
}

TEST(Http1MessageDelimiting, TheClientReadsAContentLengthBetweenTabs) {
    ASSERT_EQ(asked(reply("Content-Length: 5\r\n", "hello")), k_kept);
    ASSERT_EQ(asked(reply("Content-Length: 5x\r\n", "hello")), k_denied);
    for (std::string const value : {"\t5", "5\t", "\t5\t", " \t5 \t "})
        EXPECT_EQ(asked(reply("Content-Length:" + value + "\r\n", "hello")), k_kept) << value;
    for (std::string const value : {"5\t6", "\t"})
        EXPECT_EQ(asked(reply("Content-Length:" + value + "\r\n", "hello") + k_behind), k_denied) << value;
    EXPECT_EQ(asked(reply("Content-Length:\t5\t\r\n" + k_chunked, k_chunks)), k_denied);
    EXPECT_EQ(asked(reply(k_chunked + "Content-Length:\t5\t\r\n", k_chunks)), k_denied);
}

// ---- the end of a status line -------------------------------------------------------------------------------------------

// CR LF ends a status line (RFC 9112 §4). A LF alone does not, nor a CR alone.
TEST(Http1MessageDelimiting, TheClientRefusesAStatusLineEndedByALoneLfOrALoneCr) {
    for (std::string const line : {"HTTP/1.1 200 OK", "HTTP/1.1 200 ", "HTTP/1.1 200"}) {
        ASSERT_EQ(asked(line + "\r\n" + k_length + "\r\nhello"), k_kept) << line;
        ASSERT_EQ(asked(line + "\r\n" + k_length + k_length + "\r\nhello"), k_denied) << line; // a length given twice
        for (std::string const end : {"\n", "\r"}) {
            EXPECT_EQ(asked(line + end + k_length + "\r\nhello"), k_denied) << line << (end == "\n" ? " LF" : " CR");
            EXPECT_EQ(asked(line + end + k_length + "\r\nhello" + k_behind), k_denied) << line << (end == "\n" ? " LF" : " CR");
            EXPECT_EQ(asked(line + end + k_length + k_chunked + "\r\n" + k_chunks), k_denied) << line << (end == "\n" ? " LF" : " CR");
        }
    }
}

// Two CR do not end it either: the second is not the LF the first one announces.
TEST(Http1MessageDelimiting, TheClientRefusesAStatusLineEndedByTwoCr) {
    for (std::string const line : {"HTTP/1.1 200 OK", "HTTP/1.1 200"}) {
        ASSERT_EQ(asked(line + "\r\n" + k_length + "\r\nhello"), k_kept) << line;
        ASSERT_EQ(asked(line + "\r\r\n" + k_length + "\r\nhello"), k_denied) << line;
        EXPECT_EQ(asked(line + "\r\r" + k_length + "\r\nhello"), k_denied) << line;
        EXPECT_EQ(asked(line + "\r\r" + k_length + "\r\nhello" + k_behind), k_denied) << line;
        EXPECT_EQ(asked(line + "\r\r" + k_chunked + "\r\n" + k_chunks), k_denied) << line;
        EXPECT_EQ(asked(line + "\r\r" + k_length + k_chunked + "\r\n" + k_chunks), k_denied) << line;
        EXPECT_EQ(asked(line + "\r\r\r\nhello", How{.ends = true}), k_denied) << line;
    }
}

// ---- whitespace behind `Connection: close` ------------------------------------------------------------------------------

// Whitespace behind the option is not in it, HTAB or SP (RFC 9110 §5.6.3): the message is the last of its connection.
TEST(Http1MessageDelimiting, TheServerEndsTheConnectionAtACloseFollowedByWhitespace) {
    Exchange exchange;
    ASSERT_EQ(exchange.of(post("Connection: keep-alive\r\n" + k_length, "hello")), k_both_served);
    ASSERT_EQ(exchange.of(post("Connection: close\r\n" + k_length, "hello")), k_first_served);
    for (std::string const value : {"close\t", "\tclose\t", "close \t", "close ", "close   ", "close\t, te", "te,\tclose\t"}) {
        EXPECT_EQ(exchange.of(post("Connection: " + value + "\r\n" + k_length, "hello")), k_first_served) << value;
        EXPECT_EQ(exchange.of(post("Connection: " + value + "\r\n" + k_chunked, k_chunks)), k_first_served) << value;
        EXPECT_EQ(exchange.of(post("Connection: " + value + "\r\n" + k_length + k_chunked, k_chunks)), k_refused) << value;
    }
}

TEST(Http1MessageDelimiting, TheClientRetiresTheConnectionAtACloseFollowedByWhitespace) {
    ASSERT_EQ(asked(reply("Connection: keep-alive\r\n" + k_length, "hello")), k_kept);
    ASSERT_EQ(asked(reply("Connection: close\r\n" + k_length, "hello")), k_retired);
    for (std::string const value : {"close\t", "\tclose\t", "close \t", "close ", "close   ", "close\t, te", "te,\tclose\t"}) {
        EXPECT_EQ(asked(reply("Connection: " + value + "\r\n" + k_length, "hello")), k_retired) << value;
        EXPECT_EQ(asked(reply("Connection: " + value + "\r\n" + k_length, "hello") + k_behind), k_retired) << value;
    }
    EXPECT_EQ(asked(reply("Connection: close\t\r\n" + k_length + k_chunked, k_chunks)), k_denied);
}

// A `close` behind which whitespace, then another word, stand is read as the option: the message is the last one. A word
// that only begins like it is not, nor one whitespace parts from it on its left.
TEST(Http1MessageDelimiting, TheServerEndsTheConnectionAtACloseFollowedByWhitespaceAndAnotherWord) {
    Exchange exchange;
    ASSERT_EQ(exchange.of(post("Connection: close\r\n" + k_length, "hello")), k_first_served);
    for (std::string const value : {"closefoo", "foo close", "keep-alive foo"})
        ASSERT_EQ(exchange.of(post("Connection: " + value + "\r\n" + k_length, "hello")), k_both_served) << value;
    for (std::string const value : {"close foo", "close   foo", "close\tfoo", "close foo, bar", "foo, close bar"}) {
        EXPECT_EQ(exchange.of(post("Connection: " + value + "\r\n" + k_length, "hello")), k_first_served) << value;
        EXPECT_EQ(exchange.of(post("Connection: " + value + "\r\n" + k_chunked, k_chunks)), k_first_served) << value;
        EXPECT_EQ(exchange.of(post("Connection: " + value + "\r\n" + k_length + k_chunked, k_chunks)), k_refused) << value;
    }
}

TEST(Http1MessageDelimiting, TheClientRetiresTheConnectionAtACloseFollowedByWhitespaceAndAnotherWord) {
    ASSERT_EQ(asked(reply("Connection: close\r\n" + k_length, "hello")), k_retired);
    for (std::string const value : {"closefoo", "foo close", "keep-alive foo"})
        ASSERT_EQ(asked(reply("Connection: " + value + "\r\n" + k_length, "hello")), k_kept) << value;
    for (std::string const value : {"close foo", "close   foo", "close\tfoo", "close foo, bar", "foo, close bar"}) {
        EXPECT_EQ(asked(reply("Connection: " + value + "\r\n" + k_length, "hello")), k_retired) << value;
        EXPECT_EQ(asked(reply("Connection: " + value + "\r\n" + k_length, "hello") + k_behind), k_retired) << value;
    }
}

// ---- whitespace behind `Connection: keep-alive` in HTTP/1.0 -------------------------------------------------------------

// An HTTP/1.0 message is the last of its connection unless it names `keep-alive` (RFC 9112 §9.3). Whitespace around the
// option is not in it; another word behind that whitespace makes it another option.
TEST(Http1MessageDelimiting, TheServerKeepsAnHttp10ConnectionAtAKeepAliveBetweenTabs) {
    Exchange   exchange;
    const auto old = [](std::string const &fields) {
        return "POST /up HTTP/1.0\r\nHost: a\r\n" + fields + k_length + "\r\nhello";
    };
    ASSERT_EQ(exchange.of(old("")), k_first_served);
    ASSERT_EQ(exchange.of(old("Connection: keep-alive\r\n")), k_both_served);
    for (std::string const value : {"keep-alive\t", "\tkeep-alive \t", "te,\tkeep-alive\t"})
        EXPECT_EQ(exchange.of(old("Connection: " + value + "\r\n")), k_both_served) << value;
    for (std::string const value : {"keep-alivex", "keep-alive foo", "keep-alive\tfoo"})
        EXPECT_EQ(exchange.of(old("Connection: " + value + "\r\n")), k_first_served) << value;
}

TEST(Http1MessageDelimiting, TheClientKeepsAnHttp10ConnectionAtAKeepAliveBetweenTabs) {
    const auto old = [](std::string const &fields) {
        return "HTTP/1.0 200 OK\r\n" + fields + k_length + "\r\nhello";
    };
    ASSERT_EQ(asked(old("")), k_retired);
    ASSERT_EQ(asked(old("Connection: keep-alive\r\n")), k_kept);
    for (std::string const value : {"keep-alive\t", "\tkeep-alive \t", "te,\tkeep-alive\t"})
        EXPECT_EQ(asked(old("Connection: " + value + "\r\n")), k_kept) << value;
    for (std::string const value : {"keep-alivex", "keep-alive foo", "keep-alive\tfoo"})
        EXPECT_EQ(asked(old("Connection: " + value + "\r\n")), k_retired) << value;
}

// ---- a Transfer-Encoding with no value ----------------------------------------------------------------------------------

// It names no coding, and does not end a message: refused alone, and beside a length, whichever comes first.
TEST(Http1MessageDelimiting, TheServerRefusesATransferEncodingWithNoValue) {
    Exchange exchange;
    ASSERT_EQ(exchange.of(post(k_chunked, k_chunks)), k_both_served);
    ASSERT_EQ(exchange.of(post(k_length + k_chunked, k_chunks)), k_refused);
    for (std::string const value : {"", " ", "\t"}) {
        const std::string empty = "Transfer-Encoding:" + value + "\r\n";
        EXPECT_EQ(exchange.of(post(empty, "")), k_refused) << '[' << value << ']';
        EXPECT_EQ(exchange.of(post(empty + k_length, "hello")), k_refused) << '[' << value << ']';
        EXPECT_EQ(exchange.of(post(k_length + empty, "hello")), k_refused) << '[' << value << ']';
        EXPECT_EQ(exchange.of("GET /now HTTP/1.1\r\nHost: a\r\n" + empty + "\r\n"), k_refused) << '[' << value << ']';
    }
}

TEST(Http1MessageDelimiting, TheClientRefusesATransferEncodingWithNoValue) {
    ASSERT_EQ(asked(reply(k_chunked, k_chunks)), k_kept);
    ASSERT_EQ(asked(reply(k_length + k_chunked, k_chunks)), k_denied);
    for (std::string const value : {"", " ", "\t"}) {
        const std::string empty = "Transfer-Encoding:" + value + "\r\n";
        EXPECT_EQ(asked(reply(empty, "hello"), How{.ends = true}), k_denied) << '[' << value << ']';
        EXPECT_EQ(asked(reply(empty + k_length, "hello")), k_denied) << '[' << value << ']';
        EXPECT_EQ(asked(reply(empty + k_length, "hello") + k_behind), k_denied) << '[' << value << ']';
        EXPECT_EQ(asked(reply(k_length + empty, "hello")), k_denied) << '[' << value << ']';
    }
}

// And beside another line that names `chunked`, whichever comes first: each line has a value, or the message is refused.
TEST(Http1MessageDelimiting, TheServerRefusesATransferEncodingWithNoValueBesideAChunkedOne) {
    Exchange          exchange;
    const std::string empty = "Transfer-Encoding:\r\n";
    ASSERT_EQ(exchange.of(post(k_chunked, k_chunks)), k_both_served);
    ASSERT_EQ(exchange.of(post(k_chunked + k_chunked, k_chunks)), k_refused);
    EXPECT_EQ(exchange.of(post(empty + k_chunked, k_chunks)), k_refused);
    EXPECT_EQ(exchange.of(post(k_chunked + empty, k_chunks)), k_refused);
    EXPECT_EQ(exchange.of(post(empty + k_chunked + k_length, k_chunks)), k_refused);
}

TEST(Http1MessageDelimiting, TheClientRefusesATransferEncodingWithNoValueBesideAChunkedOne) {
    const std::string empty = "Transfer-Encoding:\r\n";
    ASSERT_EQ(asked(reply(k_chunked, k_chunks)), k_kept);
    ASSERT_EQ(asked(reply(k_chunked + k_chunked, k_chunks)), k_denied);
    EXPECT_EQ(asked(reply(empty + k_chunked, k_chunks)), k_denied);
    EXPECT_EQ(asked(reply(k_chunked + empty, k_chunks)), k_denied);
    EXPECT_EQ(asked(reply(empty + k_chunked, k_chunks) + k_behind), k_denied);
}

// And on a response that has no body whatever it names: the line is refused where it is read, before the response ends.
TEST(Http1MessageDelimiting, TheClientRefusesATransferEncodingWithNoValueOnAResponseWithoutABody) {
    const std::string empty = "Transfer-Encoding:\r\n";
    ASSERT_EQ(asked(reply(k_length, ""), How{.head = true}), "200[] 200[pong] 1");
    ASSERT_EQ(asked("HTTP/1.1 204 No Content\r\n\r\n"), "204[] 200[pong] 1");
    ASSERT_EQ(asked("HTTP/1.1 304 Not Modified\r\n\r\n"), "304[] 200[pong] 1");
    ASSERT_EQ(asked("HTTP/1.1 103 Early Hints\r\n\r\n" + reply(k_length, "hello")), k_kept);
    ASSERT_EQ(asked(reply("Content-Length: 5x\r\n", ""), How{.head = true}), k_denied);
    EXPECT_EQ(asked(reply(empty, ""), How{.head = true}), k_denied);
    EXPECT_EQ(asked("HTTP/1.1 204 No Content\r\n" + empty + "\r\n"), k_denied);
    EXPECT_EQ(asked("HTTP/1.1 304 Not Modified\r\n" + empty + "\r\n"), k_denied);
    EXPECT_EQ(asked("HTTP/1.1 103 Early Hints\r\n" + empty + "\r\n" + reply(k_length, "hello")), k_denied);
}

// ---- HTAB around a Transfer-Encoding ------------------------------------------------------------------------------------

// The coding is read between HTAB as between SP, and nothing but it: the chunks delimit the body.
TEST(Http1MessageDelimiting, TheServerReadsATransferEncodingBetweenTabs) {
    Exchange exchange;
    ASSERT_EQ(exchange.of(post("Transfer-Encoding: chunked\r\n", k_chunks)), k_both_served);
    ASSERT_EQ(exchange.of(post("Transfer-Encoding: chunkedx\r\n", k_chunks)), k_refused);
    for (std::string const value : {"\tchunked", "chunked\t", "\tchunked\t", " \tchunked \t "})
        EXPECT_EQ(exchange.of(post("Transfer-Encoding:" + value + "\r\n", k_chunks)), k_both_served) << value;
    for (std::string const value : {"chunked\tx", "chunked\t, gzip", "chunked\t,\tchunked"})
        EXPECT_EQ(exchange.of(post("Transfer-Encoding:" + value + "\r\n", k_chunks)), k_refused) << value;
    EXPECT_EQ(exchange.of(post(k_length + "Transfer-Encoding:\tchunked\t\r\n", k_chunks)), k_refused);
    EXPECT_EQ(exchange.of(post("Transfer-Encoding:\tchunked\t\r\n" + k_length, k_chunks)), k_refused);
}

TEST(Http1MessageDelimiting, TheClientReadsATransferEncodingBetweenTabs) {
    ASSERT_EQ(asked(reply("Transfer-Encoding: chunked\r\n", k_chunks)), k_kept);
    ASSERT_EQ(asked(reply("Transfer-Encoding: chunkedx\r\n", k_chunks)), k_denied);
    for (std::string const value : {"\tchunked", "chunked\t", "\tchunked\t", " \tchunked \t "})
        EXPECT_EQ(asked(reply("Transfer-Encoding:" + value + "\r\n", k_chunks)), k_kept) << value;
    for (std::string const value : {"chunked\tx", "chunked\t, gzip", "chunked\t,\tchunked"})
        EXPECT_EQ(asked(reply("Transfer-Encoding:" + value + "\r\n", k_chunks) + k_behind), k_denied) << value;
    EXPECT_EQ(asked(reply(k_length + "Transfer-Encoding:\tchunked\t\r\n", k_chunks)), k_denied);
    EXPECT_EQ(asked(reply("Transfer-Encoding:\tchunked\t\r\n" + k_length, k_chunks)), k_denied);
}

// ---- a request line with no version -------------------------------------------------------------------------------------

// Ended by CR LF it is an HTTP/0.9 one, of a version this server does not serve: 505. Ended by a LF alone it is no request
// line: 400, whatever follows it, as one that names its version is.
TEST(Http1MessageDelimiting, TheServerAnswers400ToARequestLineWithNoVersionEndedByALoneLf) {
    Exchange exchange;
    ASSERT_EQ(exchange.of("GET /now HTTP/1.1\r\nHost: a\r\n\r\n"), "200 200 /now[] /next[]");
    ASSERT_EQ(exchange.of("GET /now HTTP/1.1\nHost: a\r\n\r\n"), k_refused);
    ASSERT_EQ(exchange.of("GET /now\r\nHost: a\r\n\r\n"), "505");
    for (std::string const rest : {"\r\n", "\n", "Host: a\r\n\r\n"})
        EXPECT_EQ(exchange.of("GET /now\n" + rest), k_refused) << rest;
    EXPECT_EQ(exchange.of("POST /up\nHost: a\r\n" + k_length + "\r\nhello"), k_refused);
    EXPECT_EQ(exchange.of("POST /up\nHost: a\r\n" + k_chunked + "\r\n" + k_chunks), k_refused);
    EXPECT_EQ(exchange.of("POST /up\nHost: a\r\n" + k_length + k_chunked + "\r\n" + k_chunks), k_refused);
}
