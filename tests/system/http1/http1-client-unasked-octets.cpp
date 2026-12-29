/**
 * @file qbm/http/tests/system/http1/http1-client-unasked-octets.cpp
 * @brief The octets a server sends when no request waits for a response, as the HTTP/1.1 client reads them (Huly QB-1471).
 *
 * This client writes a request once the response before it is complete, and never sooner: the octets it receives while none
 * waits answer nothing. RFC 9112 leaves no choice on what they are not -- neither a separate response (§6.3) nor a valid one
 * on a connection with no outstanding request (§9.2) -- and one on what becomes of the connection: closed (§9.2, a SHOULD),
 * or kept and the octets dropped (§6.3, a MAY). Where the message ends is in doubt by then, so the rule here is the first:
 *
 *   - the response that is complete goes to its request, whole and as it is;
 *   - the connection is retired, and what waits, or is pushed later, goes over a new one;
 *   - the end-of-line octets §2.2 lets a reader skip are the exception §9.2 makes: the connection serves on.
 *
 * What a protocol the server switched to, or a response the connection's close delimits, has behind its header section is no
 * such octet: a case each says whose it is.
 *
 * The peer runs on the test's own thread, a turn of it between two turns of the client's loop: what it writes, and before
 * which request, is the case's to say. A case names every answer, then every request the peer read with the connection it
 * came on: `200[/a] 200[/b] | 1:/a 2:/b`. The peer answers a request with its path, so that an answer names its request.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */

#include <chrono>
#include <cstddef>
#include <functional>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include <qb/io/async.h>
#include <qb/io/system/sys__socket.h>
#include <qb/io/tcp/listener.h>
#include <qb/io/tcp/socket.h>
#include <qbm/http/http.h>
#ifdef QB_HAS_SSL
#include <qbm/http/ws.h>
#endif

using namespace std::chrono_literals;

namespace http1_client_unasked_octets_test {

using steady = std::chrono::steady_clock;

/// The wall no wait reaches: only a hang does.
constexpr auto k_budget = 10s;

[[nodiscard]] std::string
response(std::string const &body, std::string const &status = "200 OK") {
    return "HTTP/1.1 " + status + "\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
}

[[nodiscard]] std::string
chunked(std::string const &body) {
    return "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + std::to_string(body.size()) + "\r\n" + body + "\r\n0\r\n\r\n";
}

/// The response no request asked for.
const std::string k_unasked = response("unasked");

/// A server that writes what the case says, turned by the case.
class Peer {
    struct Connection {
        qb::io::tcp::socket socket;
        std::string         input;
        bool                over = false; ///< the client closed it
    };
    qb::io::tcp::listener              _listener;
    std::vector<Connection>            _connections;
    std::map<std::string, std::string> _script; ///< path -> what is written behind its request, in one write
    std::string                        _rest;   ///< what the first connection is written as the next request is read
    std::string                        _seen;
    std::string                        _closing; ///< the path whose answer ends the connection

    static void
    put(Connection &to, std::string const &wire) {
        static_cast<void>(to.socket.write(wire.data(), wire.size())); // the client may have closed it: that is its answer
    }

    void
    read(std::size_t const index) {
        auto     &from = _connections[index];
        char      buffer[4096];
        const int n = from.over ? -1 : from.socket.read(buffer, sizeof(buffer));
        from.over   = from.over || n == 0 || (n < 0 && !qb::io::socket::not_recv_error(qb::io::socket::get_last_errno()));
        if (n > 0)
            from.input.append(buffer, static_cast<std::size_t>(n));
        for (auto end = from.input.find("\r\n\r\n"); end != std::string::npos; end = from.input.find("\r\n\r\n")) {
            const auto head = from.input.substr(0, end + 4);
            from.input.erase(0, end + 4);
            const auto path = head.substr(head.find('/'), head.find(" HTTP/") - head.find('/'));
            _seen += (_seen.empty() ? "" : " ") + std::to_string(index + 1) + ":" + path;
            if (const auto rest = std::exchange(_rest, {}); !rest.empty() && _seen != "1:" + path)
                put(_connections.front(), rest);
            else
                _rest = rest;
            const auto scripted = _script.find(path);
            put(from, scripted == _script.end() ? response(path) : scripted->second);
            if (path == _closing)
                static_cast<void>(::shutdown(from.socket.native_handle(), QB_SD_SEND));
            if (on_request)
                on_request(head);
        }
    }

public:
    std::function<void(std::string const &)> on_request; ///< called with the header section of each request read

    Peer() {
        if (_listener.listen_v4(0, "127.0.0.1") != 0 || _listener.set_nonblocking(true) != 0)
            throw std::runtime_error("the peer cannot listen");
    }

    /// Writes @p wire, in one write, behind the request of @p path, in place of the answer that names it.
    Peer &
    answers(std::string const &path, std::string wire) {
        _script[path] = std::move(wire);
        return *this;
    }
    /// Ends its side behind the answer to @p path.
    Peer &
    closes_after(std::string path) {
        _closing = std::move(path);
        return *this;
    }
    /// Writes @p wire on the first connection once a second request was read, before that request is answered.
    Peer &
    then(std::string wire) {
        _rest = std::move(wire);
        return *this;
    }
    /// Writes @p wire on the last connection, now.
    void
    write(std::string const &wire) {
        put(_connections.back(), wire);
    }

    void
    turn() {
        if (auto socket = _listener.accept(); socket.is_open()) {
            static_cast<void>(socket.set_nonblocking(true));
            _connections.push_back(Connection{std::move(socket), {}});
        }
        for (std::size_t i = 0; i < _connections.size(); ++i)
            read(i);
    }

    /// Whether the client closed the last connection.
    [[nodiscard]] bool
    left() const noexcept {
        return _connections.back().over;
    }
    [[nodiscard]] std::string const &
    seen() const noexcept {
        return _seen;
    }
    [[nodiscard]] std::string
    url(std::string_view const scheme) const {
        return std::string(scheme) + "://127.0.0.1:" + std::to_string(_listener.local_endpoint().port()) + "/";
    }
};

/// Turns the peer and the loop until @p done, or the budget. @return whether it was done.
template <typename Done>
bool
turn_until(Peer &peer, Done const &done) {
    const auto deadline = steady::now() + k_budget;
    while (!done()) {
        if (steady::now() > deadline)
            return false;
        peer.turn();
        qb::io::async::run(EVRUN_NOWAIT);
        std::this_thread::sleep_for(100us);
    }
    return true;
}

/// One client on one peer, and the answers it gives in the order of the pushes.
class Exchange {
    Peer                              &_peer;
    std::shared_ptr<qb::http1::Client> _client;
    std::vector<std::string>           _answers;
    std::size_t                        _answered = 0;

    [[nodiscard]] static std::string
    said(qb::http::Response const &answer) {
        if (answer.failure)
            return answer.failure == qb::http::client_errc::unavailable ? "unsent" : "failed";
        return std::to_string(answer.status().code()) + "[" + answer.body().template as<std::string>() + "]";
    }

public:
    std::function<void(std::string const &)> on_answer; ///< called with each answer, inside the client's callback

    explicit Exchange(Peer &peer)
        : _peer(peer) {
        qb::io::async::init();
        _client = qb::http1::make_client(peer.url("http"));
        _client->set_request_timeout(k_budget);
    }
    ~Exchange() {
        on_answer = nullptr;
        _client->disconnect();
        _client.reset();
        for (int turn = 0; turn < 20; ++turn)
            qb::io::async::run(EVRUN_NOWAIT);
    }
    Exchange(Exchange const &)            = delete;
    Exchange &operator=(Exchange const &) = delete;

    [[nodiscard]] qb::http1::Client &
    client() noexcept {
        return *_client;
    }

    Exchange &
    push(std::string const &path, qb::http::method const method = qb::http::method::GET) {
        const auto index = _answers.size();
        _answers.emplace_back("none");
        _client->push_request(qb::http::Request{method, qb::io::uri(path)}, [this, index](qb::http::Response answer) {
            _answers[index] = said(answer);
            ++_answered;
            if (on_answer)
                on_answer(_answers[index]);
        });
        return *this;
    }

    /// Runs until every request pushed has its answer. @return the answers, then the requests by connection.
    [[nodiscard]] std::string
    all() {
        static_cast<void>(turn_until(_peer, [this] { return _answered == _answers.size(); }));
        std::string text;
        for (auto const &answer : _answers)
            text += answer + " ";
        return text + "| " + _peer.seen();
    }

    /// Runs the turns that what the peer wrote takes to be read, many times over: the next one reads it, on the loopback.
    void
    settle() {
        for (int turn = 0; turn < 50; ++turn) {
            _peer.turn();
            qb::io::async::run(EVRUN_NOWAIT);
            std::this_thread::sleep_for(100us);
        }
    }

    /// Whether the client gives its connection up by itself, with no request to have it do so.
    [[nodiscard]] bool
    gives_its_connection_up() {
        for (int wait = 0; wait < 10 && (_client->is_connected() || !_peer.left()); ++wait)
            settle();
        return !_client->is_connected() && _peer.left();
    }
};

constexpr std::string_view k_on_a_new_one = "200[/a] 200[/b] | 1:/a 2:/b"; ///< each its answer, the second over a new connection
constexpr std::string_view k_on_the_same  = "200[/a] 200[/b] | 1:/a 1:/b"; ///< each its answer, on one connection

/// What stands behind a complete response without being an end of line, by name.
const std::vector<std::pair<std::string, std::string>> k_octets = {
    {"a response", k_unasked},
    {"two responses", k_unasked + k_unasked},
    {"a chunked response", chunked("unasked")},
    {"an empty line, then a response", "\r\n" + k_unasked},
    {"an interim response", "HTTP/1.1 103 Early Hints\r\n\r\n"},
    {"one letter", "H"},
    {"a word", "unasked"},
    {"octets of no text", std::string("\x16\x03\x01\x00\x05", 5)},
    {"a space", " "},
};

} // namespace http1_client_unasked_octets_test

using namespace http1_client_unasked_octets_test;

// ---- octets behind a complete response -----------------------------------------------------------------------------------

// Two requests are queued, the second sent as the first is answered: the octets that came with that answer were there before
// it. They are none of its answer, whether they read as a response or as nothing at all.
TEST(Http1ClientUnaskedOctets, OctetsBehindAResponseAnswerNoRequestThatWaited) {
    for (auto const &[name, octets] : k_octets) {
        Peer peer;
        peer.answers("/a", response("/a") + octets);
        EXPECT_EQ(Exchange(peer).push("/a").push("/b").all(), k_on_a_new_one) << name;
    }
    Peer peer; // each connection that goes that way takes its own request with it, and no more
    peer.answers("/a", response("/a") + k_unasked).answers("/b", response("/b") + k_unasked);
    EXPECT_EQ(Exchange(peer).push("/a").push("/b").push("/c").push("/d").all(), "200[/a] 200[/b] 200[/c] 200[/d] | 1:/a 2:/b 3:/c 3:/d");
}

// Nothing waits as they come: the connection goes at once, with no request to tell it, and the next one takes another.
TEST(Http1ClientUnaskedOctets, OctetsBehindAResponseEndAConnectionNoRequestWaitsFor) {
    for (auto const &[name, octets] : k_octets) {
        Peer peer;
        peer.answers("/a", response("/a") + octets);
        Exchange exchange(peer);
        ASSERT_EQ(exchange.push("/a").all(), "200[/a] | 1:/a") << name;
        EXPECT_TRUE(exchange.gives_its_connection_up()) << name;
        EXPECT_EQ(exchange.push("/b").all(), k_on_a_new_one) << name;
    }
}

// The program pushes the next request from the callback of the answer, where the response before it is complete.
TEST(Http1ClientUnaskedOctets, OctetsBehindAResponseAnswerNoRequestItsCallbackPushes) {
    for (auto const &[name, octets] : k_octets) {
        Peer peer;
        peer.answers("/a", response("/a") + octets);
        Exchange exchange(peer);
        exchange.on_answer = [&exchange](std::string const &answer) {
            if (answer == "200[/a]")
                exchange.push("/b");
        };
        EXPECT_EQ(exchange.push("/a").all(), k_on_a_new_one) << name;
    }
}

// The members of a batch are requests that wait, each answered at its place.
TEST(Http1ClientUnaskedOctets, OctetsBehindAResponseAnswerNoMemberOfABatch) {
    Peer peer;
    peer.answers("/a", response("/a") + k_unasked);
    Exchange                       exchange(peer);
    std::vector<qb::http::Request> batch;
    for (auto const *path : {"/a", "/b", "/c"})
        batch.push_back(qb::http::Request{qb::http::method::GET, qb::io::uri(path)});
    std::string answers;
    exchange.client().push_requests(std::move(batch), [&answers](std::vector<qb::http::Response> members) {
        for (auto const &member : members)
            answers += member.body().template as<std::string>() + " ";
    });
    ASSERT_TRUE(turn_until(peer, [&answers] { return !answers.empty(); }));
    EXPECT_EQ(answers, "/a /b /c ");
    EXPECT_EQ(peer.seen(), "1:/a 2:/b 2:/c");
}

// The response nobody asked for comes in two pieces, its end once the next request was written: what began before that
// request is not its answer. Cut in its status line, in a field, before its body and inside it, chunked too.
TEST(Http1ClientUnaskedOctets, AResponseBegunBeforeTheNextRequestWasWrittenIsNotItsAnswer) {
    for (std::string const &unasked : {k_unasked, chunked("unasked")}) {
        const auto head = unasked.find("\r\n\r\n") + 4;
        for (std::size_t const cut : {std::size_t{1}, std::size_t{12}, std::size_t{24}, head, head + 5}) {
            for (bool const waits : {true, false}) {
                Peer peer;
                peer.answers("/a", response("/a") + unasked.substr(0, cut)).then(unasked.substr(cut));
                Exchange exchange(peer);
                exchange.push("/a");
                if (!waits)
                    static_cast<void>(exchange.all());
                EXPECT_EQ(exchange.push("/b").all(), k_on_a_new_one)
                    << unasked.substr(0, cut) << "\n-- cut there, the next request " << (waits ? "waiting" : "pushed later");
            }
        }
    }
}

// Behind an interim response comes the final one, its request's (RFC 9110 §15.2); behind the final one, nothing's.
TEST(Http1ClientUnaskedOctets, OctetsBehindTheFinalResponseAnswerNoRequest) {
    Peer peer;
    peer.answers("/a", "HTTP/1.1 103 Early Hints\r\n\r\n" + response("/a") + k_unasked);
    EXPECT_EQ(Exchange(peer).push("/a").push("/b").all(), k_on_a_new_one);
}

// A chunked response ends at the empty line behind its last chunk (RFC 9112 §7.1): what is behind that line is not in it.
TEST(Http1ClientUnaskedOctets, OctetsBehindAChunkedResponseAnswerNoRequest) {
    for (auto const &[name, octets] : k_octets) {
        Peer waiting;
        waiting.answers("/a", chunked("/a") + octets);
        EXPECT_EQ(Exchange(waiting).push("/a").push("/b").all(), k_on_a_new_one) << name;
        Peer peer;
        peer.answers("/a", chunked("/a") + octets);
        Exchange exchange(peer);
        ASSERT_EQ(exchange.push("/a").all(), "200[/a] | 1:/a") << name;
        EXPECT_TRUE(exchange.gives_its_connection_up()) << name;
        EXPECT_EQ(exchange.push("/b").all(), k_on_a_new_one) << name;
    }
}

// The answer to a HEAD, a 204 and a 304 end at their header section whatever it declares (RFC 9112 §6.3, item 1): the body a
// server writes there is nothing's, and the request that waits has its own answer.
TEST(Http1ClientUnaskedOctets, ABodyBehindAResponseThatHasNoneAnswersNoRequest) {
    struct Row {
        char const      *name;
        qb::http::method method;
        std::string      wire;
        std::string      said;
    };
    for (auto const &row : std::vector<Row>{
             {"HEAD, a length", qb::http::method::HEAD, response("hello"), "200[]"},
             {"HEAD, chunked", qb::http::method::HEAD, chunked("hello"), "200[]"},
             {"HEAD, a body that reads as a response", qb::http::method::HEAD, response(k_unasked), "200[]"},
             {"204", qb::http::method::GET, "HTTP/1.1 204 No Content\r\n\r\nhello", "204[]"},
             {"304", qb::http::method::GET, response("hello", "304 Not Modified"), "304[]"},
         }) {
        Peer waiting;
        waiting.answers("/a", row.wire);
        EXPECT_EQ(Exchange(waiting).push("/a", row.method).push("/b").all(), row.said + " 200[/b] | 1:/a 2:/b") << row.name;
        Peer peer;
        peer.answers("/a", row.wire);
        Exchange exchange(peer);
        ASSERT_EQ(exchange.push("/a", row.method).all(), row.said + " | 1:/a") << row.name;
        EXPECT_TRUE(exchange.gives_its_connection_up()) << row.name;
        EXPECT_EQ(exchange.push("/b").all(), row.said + " 200[/b] | 1:/a 2:/b") << row.name;
    }
}

// With automatic reconnection off the queue has no other connection to go to: the request that waited fails, as one that was
// never written (`client_errc::unavailable`), and no response is taken for its answer.
TEST(Http1ClientUnaskedOctets, WithoutReconnectionTheRequestThatWaitedFailsUnsent) {
    for (bool const behind : {false, true}) {
        Peer peer;
        peer.answers("/a", response("/a") + (behind ? k_unasked : ""));
        Exchange exchange(peer);
        bool     connected = false;
        exchange.client().set_auto_reconnect(false);
        exchange.client().connect([&connected](bool const up, std::string const &) { connected = up; });
        ASSERT_TRUE(turn_until(peer, [&connected] { return connected; }));
        EXPECT_EQ(exchange.push("/a").push("/b").all(), behind ? "200[/a] unsent | 1:/a" : k_on_the_same);
    }
}

// ---- octets on an idle connection ----------------------------------------------------------------------------------------

// The answer was taken, nothing waits, and octets come by themselves: the connection ends there, and the request pushed next
// takes another. So does one pushed on a connection that never served a request.
TEST(Http1ClientUnaskedOctets, OctetsOnAnIdleConnectionEndIt) {
    for (auto const &[name, octets] : k_octets) {
        Peer     peer;
        Exchange exchange(peer);
        ASSERT_EQ(exchange.push("/a").all(), "200[/a] | 1:/a") << name;
        exchange.settle();
        ASSERT_TRUE(exchange.client().is_connected()) << name;
        peer.write(octets);
        EXPECT_TRUE(exchange.gives_its_connection_up()) << name;
        EXPECT_EQ(exchange.push("/b").all(), k_on_a_new_one) << name;
    }
    Peer     peer;
    Exchange exchange(peer);
    bool     connected = false;
    exchange.client().connect([&connected](bool const up, std::string const &) { connected = up; });
    ASSERT_TRUE(turn_until(peer, [&connected] { return connected; }));
    exchange.settle();
    peer.write(k_unasked);
    EXPECT_TRUE(exchange.gives_its_connection_up());
    EXPECT_EQ(exchange.push("/a").all(), "200[/a] | 2:/a");
}

// They come cut in two, the next request written between the pieces: what began on an idle connection is not its answer.
TEST(Http1ClientUnaskedOctets, AResponseBegunOnAnIdleConnectionAnswersNoRequest) {
    for (std::string const &unasked : {k_unasked, chunked("unasked"), "\r\n" + k_unasked}) {
        const auto head = unasked.find("\r\n\r\n", 2) + 4;
        for (std::size_t const cut : {std::size_t{12}, head, head + 5}) {
            Peer peer;
            peer.then(unasked.substr(cut));
            Exchange exchange(peer);
            ASSERT_EQ(exchange.push("/a").all(), "200[/a] | 1:/a");
            exchange.settle();
            peer.write(unasked.substr(0, cut));
            exchange.settle();
            EXPECT_EQ(exchange.push("/b").all(), k_on_a_new_one) << unasked.substr(0, cut) << "\n-- cut there";
        }
    }
}

// ---- the connection that serves on ---------------------------------------------------------------------------------------

// Every request has its answer on one connection, each written once the answer before it is complete: held whole or by its
// half, an answer holds the next request back.
TEST(Http1ClientUnaskedOctets, RequestsThatWaitShareOneConnection) {
    Peer peer;
    peer.answers("/b", chunked("/b"))
        .answers("/c", "HTTP/1.1 204 No Content\r\n\r\n")
        .answers("/d", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n");
    EXPECT_EQ(Exchange(peer).push("/a").push("/b").push("/c").push("/d", qb::http::method::HEAD).push("/e").all(),
              "200[/a] 200[/b] 204[] 200[] 200[/e] | 1:/a 1:/b 1:/c 1:/d 1:/e"); // a HEAD's answer declares a length, and no body follows

    for (std::string const &wire : {response("/a"), chunked("/a")}) {
        for (std::size_t const half : {std::size_t{0}, wire.size() / 2, wire.size() - 1}) {
            Peer held;
            held.answers("/a", wire.substr(0, half));
            Exchange exchange(held);
            exchange.push("/a").push("/b");
            ASSERT_TRUE(turn_until(held, [&held] { return !held.seen().empty(); }));
            exchange.settle();
            EXPECT_EQ(held.seen(), "1:/a") << "a request was written before the answer ahead of it was complete";
            held.write(wire.substr(half));
            EXPECT_EQ(exchange.all(), k_on_the_same) << wire;
        }
    }
}

// An interim response is not the answer (RFC 9110 §15.2): what is behind it, the final response, is.
TEST(Http1ClientUnaskedOctets, AnInterimResponseLeavesTheFinalOneToItsRequest) {
    const std::string early = "HTTP/1.1 103 Early Hints\r\nLink: </s.css>\r\n\r\n";
    Peer              peer;
    peer.answers("/a", early + response("/a")).answers("/b", "HTTP/1.1 100 Continue\r\n\r\n" + early + chunked("/b"));
    EXPECT_EQ(Exchange(peer).push("/a").push("/b").push("/c").all(), "200[/a] 200[/b] 200[/c] | 1:/a 1:/b 1:/c");
}

// Ends of line behind a response are what a reader may skip (RFC 9112 §2.2), and leave its end in no doubt (§9.2): the
// connection serves on, whether they come with the response or by themselves.
TEST(Http1ClientUnaskedOctets, EndsOfLineBehindAResponseKeepTheConnection) {
    for (std::string const lines : {"\r\n", "\r\n\r\n", "\r\n\r\n\r\n"}) {
        for (std::string const &wire : {response("/a"), chunked("/a")}) {
            Peer waiting;
            waiting.answers("/a", wire + lines);
            EXPECT_EQ(Exchange(waiting).push("/a").push("/b").all(), k_on_the_same) << lines.size() << " octets, the next request waiting";
            Peer peer;
            peer.answers("/a", wire + lines);
            Exchange exchange(peer);
            ASSERT_EQ(exchange.push("/a").all(), "200[/a] | 1:/a");
            exchange.settle();
            peer.write(lines);
            exchange.settle();
            EXPECT_TRUE(exchange.client().is_connected()) << lines.size() << " octets, then as many";
            EXPECT_EQ(exchange.push("/b").all(), k_on_the_same) << lines.size() << " octets, the next request pushed later";
        }
    }
}

// ---- octets that are someone's -------------------------------------------------------------------------------------------

// With neither a length nor a coding the body runs to the end of the connection (RFC 9112 §6.3, item 8): what is behind the
// header section is all in it, a response included, and that connection serves nothing more.
TEST(Http1ClientUnaskedOctets, WhatFollowsTheHeadOfACloseDelimitedResponseIsItsBody) {
    Peer peer;
    peer.answers("/a", "HTTP/1.1 200 OK\r\n\r\nhello" + k_unasked).closes_after("/a");
    EXPECT_EQ(Exchange(peer).push("/a").push("/b").all(), "200[hello" + k_unasked + "] 200[/b] | 1:/a 2:/b");
}

// A 101 ends HTTP/1.1 on its connection (RFC 9110 §15.2.2): what is behind it belongs to the protocol the server switched
// to, which this client does not speak -- the switch is the answer, and the next request takes another connection.
TEST(Http1ClientUnaskedOctets, OctetsBehindASwitchAnswerNoRequest) {
    Peer peer;
    peer.answers("/a", "HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: other\r\n\r\n" + k_unasked);
    Exchange          exchange(peer);
    std::string       answer;
    qb::http::Request asks{qb::http::method::GET, qb::io::uri("/a")};
    asks.set_header("Connection", "upgrade");
    asks.set_header("Upgrade", "other");
    exchange.client().push_request(std::move(asks), [&answer](qb::http::Response got) { answer = std::to_string(got.status().code()); });
    EXPECT_EQ(exchange.push("/b").all(), "200[/b] | 1:/a 2:/b");
    EXPECT_EQ(answer, "101");
}

#ifdef QB_HAS_SSL // ws.h needs its digests

namespace http1_client_unasked_octets_test {

/// A WebSocket client that keeps what it is told.
class Listener : public qb::http::ws::WebSocket<Listener, qb::io::transport::tcp> {
public:
    std::string told;

    void
    on(connected &&) {
        told += "connected ";
    }
    void
    on(message &&event) {
        told += "[" + std::string(event.data, event.size) + "] ";
    }
    void
    on(error &&) {
        told += "error ";
    }
    void
    on(disconnected &&) {
        told += "disconnected ";
    }
};

} // namespace http1_client_unasked_octets_test

// And a WebSocket client speaks it: the frames a server writes behind its 101, in the same write, are delivered.
TEST(Http1ClientUnaskedOctets, FramesBehindAHandshakeAreTheWebSocketsOwn) {
    qb::io::async::init();
    Peer peer;
    peer.answers("/ws", "");
    peer.on_request = [&peer](std::string const &head) {
        // The one field of this request whose value is a 16-octet nonce in base64: 22 characters, then `==`.
        const auto  end  = head.find("==\r\n") + 2;
        std::string wire = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: ";
        wire += qb::protocol::detail::compute_accept_key(std::string_view(head).substr(end - 24, 24)) + "\r\n\r\n";
        peer.write(wire + "\x81\x03one" + "\x81\x03two");
    };
    Listener listener;
    listener.connect(qb::io::uri(peer.url("ws") + "ws"), k_budget);
    EXPECT_TRUE(turn_until(peer, [&listener] { return listener.told.find("[two]") != std::string::npos; }));
    EXPECT_EQ(listener.told, "connected [one] [two] ");
    listener.disconnect();
    static_cast<void>(turn_until(peer, [&listener] { return listener.told.find("disconnected") != std::string::npos; }));
}

#endif
