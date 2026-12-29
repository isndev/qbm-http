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
 * The same octets may still be on the socket when the next request goes: behind a read that came back full, or in a TLS record
 * of their own. The client reads them before that request leaves, and it goes over a new connection, as one never written. The
 * limit: a response that arrives after the next request has begun to leave cannot be told from its answer.
 *
 * The peer runs on the test's own thread, a turn of it between two turns of the client's loop: what it writes, and before
 * which request, is the case's to say. A case names every answer, then every request the peer read with the connection it
 * came on: `200[/a] 200[/b] | 1:/a 2:/b`. The peer answers a request with its path, so that an answer names its request. It
 * speaks TCP or TLS: a write is a record of its own there.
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
#include <type_traits>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include <qb/io/async.h>
#include <qb/io/system/sys__socket.h>
#include <qb/io/tcp/listener.h>
#include <qb/io/tcp/socket.h>
#include <qb/io/udp/socket.h>
#include <qbm/http/http.h>
#ifdef QB_HAS_SSL
#include <openssl/ssl.h>
#include <qb/io/tcp/ssl/listener.h>
#include <qbm/http/ws.h>

#include "../../shared/tls_identity.h"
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

/// Waits until what was written on the loopback has arrived: octets, the end of a stream, a connection to accept. A case says
/// what is on a socket as its loop turns, and macOS returns from a write before the other end can read it: it hands over what
/// the loopback carries later, in order. A datagram sent to oneself comes behind all of it. Four in a row: what an arrival has
/// sent in its turn, an acknowledgement and the octets that waited for it, comes too.
void
all_arrives() {
#ifdef __APPLE__
    static const auto mirror = [] {
        qb::io::udp::socket socket;
        if (!socket.init() || socket.bind_v4(0, "127.0.0.1") != 0)
            throw std::runtime_error("no datagram socket on the loopback");
        return socket;
    }();
    const auto itself = mirror.local_endpoint();
    for (int hop = 0; hop < 4; ++hop) {
        char octet = 0;
        if (mirror.write(&octet, 1, itself) == 1 && qb::io::socket::handle_read_ready(mirror.native_handle(), k_budget) > 0)
            static_cast<void>(qb::io::socket::recv(mirror.native_handle(), &octet, 1, 0));
    }
#endif
}

/// A server that writes what the case says, turned by the case, over the connections @p Listener accepts.
template <typename Listener>
class PeerOver {
    using Socket                = std::remove_cvref_t<decltype(std::declval<Listener &>().accept())>;
    static constexpr bool k_tls = Socket::is_secure();
    struct Connection {
        Socket      socket;
        std::string input;
        std::string output{};     ///< what the socket had no room for
        bool        over = false; ///< the client closed it
        bool        ends = false; ///< its side ends once the output has left, the handshake before it
    };
    Listener                           _listener;
    std::vector<Connection>            _connections;
    std::map<std::string, std::string> _script;         ///< path -> what is written behind its request, in one write
    std::map<std::string, std::string> _behind;         ///< path -> what is written behind that, in another
    std::map<std::string, bool>        _silent;         ///< the paths that get no answer
    std::string                        _rest;           ///< what the first connection is written as the next request is read
    std::string                        _greeting;       ///< what a connection is written as it is accepted
    bool                               _leaves = false; ///< it ends its side behind that
    std::string                        _seen;
    std::string                        _closing; ///< the path whose answer ends the connection

    static void
    flush(Connection &to) {
        while (!to.output.empty()) {
            const int n = to.socket.write(to.output.data(), to.output.size());
            if (n <= 0) {
                if (n < 0 && !qb::io::socket::not_send_error(qb::io::socket::get_last_errno()))
                    to.output.clear(); // the client closed it: that is its answer
                return;
            }
            to.output.erase(0, static_cast<std::size_t>(n));
        }
        if (std::exchange(to.ends, false))
            end_stream(to);
    }
    static void
    put(Connection &to, std::string const &wire) {
        to.output += wire;
        flush(to);
    }

    /// Ends this side of the stream: the TLS one with its alert, then the connection's.
    static void
    end_stream(Connection &to) {
#ifdef QB_HAS_SSL
        if constexpr (k_tls)
            static_cast<void>(SSL_shutdown(to.socket.ssl_handle()));
#endif
        static_cast<void>(::shutdown(to.socket.native_handle(), QB_SD_SEND));
    }

    void
    read(std::size_t const index) {
        auto &from = _connections[index];
        flush(from);
        char buffer[65536];
        for (int n = 1; n > 0 && !from.over;) {
            n         = from.socket.read(buffer, sizeof(buffer)); // 0: over TLS, nothing yet
            from.over = n < 0 && !qb::io::socket::not_recv_error(qb::io::socket::get_last_errno());
            if (n > 0)
                from.input.append(buffer, static_cast<std::size_t>(n));
        }
        for (auto end = from.input.find("\r\n\r\n"); end != std::string::npos; end = from.input.find("\r\n\r\n")) {
            const auto head = from.input.substr(0, end + 4);
            from.input.erase(0, end + 4);
            const auto path = head.substr(head.find('/'), head.find(" HTTP/") - head.find('/'));
            _seen += (_seen.empty() ? "" : " ") + std::to_string(index + 1) + ":" + path;
            if (const auto rest = std::exchange(_rest, {}); !rest.empty() && _seen != "1:" + path)
                put(_connections.front(), rest);
            else
                _rest = rest;
            if (_silent.count(path) != 0)
                continue;
            const auto scripted = _script.find(path);
            put(from, scripted == _script.end() ? response(path) : scripted->second);
            if (const auto more = _behind.find(path); more != _behind.end())
                put(from, more->second);
            if (path == _closing)
                end_stream(from);
            if (on_request)
                on_request(head);
        }
    }

public:
    std::function<void(std::string const &)> on_request; ///< called with the header section of each request read

    PeerOver() {
#ifdef QB_HAS_SSL
        if constexpr (k_tls) {
            static const qb::http::test::tls_identity identity("127.0.0.1");
            _listener.init(identity.context());
        }
#endif
        if (_listener.listen_v4(0, "127.0.0.1") != 0 || _listener.set_nonblocking(true) != 0)
            throw std::runtime_error("the peer cannot listen");
    }

    /// Writes @p wire, in one write, behind the request of @p path, in place of the answer that names it.
    PeerOver &
    answers(std::string const &path, std::string wire) {
        _script[path] = std::move(wire);
        return *this;
    }
    /// Writes @p wire behind the answer to @p path, in a write of its own.
    PeerOver &
    adds(std::string const &path, std::string wire) {
        _behind[path] = std::move(wire);
        return *this;
    }
    /// Reads the request of @p path, and never answers it.
    PeerOver &
    ignores(std::string const &path) {
        _silent[path] = true;
        return *this;
    }
    /// Writes @p wire on each connection as it accepts it, and @p ends its side there.
    PeerOver &
    greets(std::string wire, bool ends = false) {
        _greeting = std::move(wire);
        _leaves   = ends;
        return *this;
    }
    /// Ends its side behind the answer to @p path.
    PeerOver &
    closes_after(std::string path) {
        _closing = std::move(path);
        return *this;
    }
    /// Writes @p wire on the first connection once a second request was read, before that request is answered.
    PeerOver &
    then(std::string wire) {
        _rest = std::move(wire);
        return *this;
    }
    /// Writes @p wire on the last connection, now.
    void
    write(std::string const &wire) {
        put(_connections.back(), wire);
        all_arrives();
    }
    /// Ends the last connection's stream, now.
    void
    close() {
        end_stream(_connections.back());
        all_arrives();
    }
#ifdef QB_HAS_SSL
    /// Sends a TLS 1.3 session ticket on the last connection, now. @return whether it left.
    bool
    ticket() {
        auto *const ssl  = _connections.back().socket.ssl_handle();
        const bool  left = SSL_version(ssl) == TLS1_3_VERSION && SSL_new_session_ticket(ssl) == 1 && SSL_do_handshake(ssl) == 1;
        all_arrives();
        return left;
    }
#endif

    void
    turn() {
        all_arrives(); // the client's
        if (auto socket = _listener.accept(); socket.is_open()) {
            static_cast<void>(socket.set_nonblocking(true));
            _connections.push_back(Connection{std::move(socket), {}});
            _connections.back().ends = _leaves;
            put(_connections.back(), _greeting);
        }
        for (std::size_t i = 0; i < _connections.size(); ++i)
            read(i);
        all_arrives(); // its own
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
    [[nodiscard]] std::size_t
    accepted() const noexcept {
        return _connections.size();
    }
    [[nodiscard]] std::string
    url(std::string_view const scheme = k_tls ? "https" : "http") const {
        return std::string(scheme) + "://127.0.0.1:" + std::to_string(_listener.local_endpoint().port()) + "/";
    }
};

using Peer = PeerOver<qb::io::tcp::listener>;
#ifdef QB_HAS_SSL
using TlsPeer = PeerOver<qb::io::tcp::ssl::listener>;
#endif

/// Turns the peer and the loop until @p done, or the budget. @return whether it was done.
template <typename Server, typename Done>
bool
turn_until(Server &peer, Done const &done) {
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
template <typename Server>
class Exchange {
    Server                            &_peer;
    std::shared_ptr<qb::http1::Client> _client;
    std::vector<std::string>           _answers;
    std::size_t                        _answered = 0;

    [[nodiscard]] static std::string
    said(qb::http::Response const &answer) {
        if (answer.failure)
            return answer.failure == qb::http::client_errc::unavailable ? "unsent"
                   : answer.failure == qb::http::client_errc::timeout   ? "late"
                                                                        : "failed";
        return std::to_string(answer.status().code()) + "[" + answer.body().template as<std::string>() + "]";
    }

public:
    std::function<void(std::string const &)> on_answer; ///< called with each answer, inside the client's callback

    explicit Exchange(Server &peer)
        : _peer(peer) {
        qb::io::async::init();
        _client = qb::http1::make_client(peer.url());
        _client->set_verify_peer(false);
        _client->set_request_timeout(k_budget);
    }
    ~Exchange() {
        on_answer = nullptr;
        if (_client)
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

    /// Lets go of the client: this exchange holds the only share the program has.
    void
    drops_its_client() {
        _client.reset();
    }

    Exchange &
    push(std::string const &path, qb::http::method const method = qb::http::method::GET, std::string body = {}) {
        const auto index = _answers.size();
        _answers.emplace_back("none");
        qb::http::Request request{method, qb::io::uri(path)};
        request.body() = std::move(body);
        _client->push_request(std::move(request), [this, index](qb::http::Response answer) {
            _answers[index] = said(answer);
            ++_answered;
            if (on_answer)
                on_answer(std::string(_answers[index])); // a copy: a push it makes moves the answers
        });
        return *this;
    }

    /// How many times a callback was called.
    [[nodiscard]] std::size_t
    answered() const noexcept {
        return _answered;
    }

    /// Runs until every request pushed has its answer. @return the answers, then the requests by connection.
    [[nodiscard]] std::string
    all() {
        static_cast<void>(turn_until(_peer, [this] { return _answered >= _answers.size(); }));
        return told();
    }
    /// The answers there are, then the requests by connection.
    [[nodiscard]] std::string
    told() const {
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

/// Runs @p run on a peer of each transport this build has.
template <typename Case>
void
over_each_transport(Case const &run) {
    {
        SCOPED_TRACE("TCP");
        Peer peer;
        run(peer);
    }
#ifdef QB_HAS_SSL
    {
        SCOPED_TRACE("TLS");
        TlsPeer peer;
        run(peer);
    }
#endif
}

constexpr std::string_view k_on_a_new_one = "200[/a] 200[/b] | 1:/a 2:/b"; ///< each its answer, the second over a new connection
constexpr std::string_view k_on_the_same  = "200[/a] 200[/b] | 1:/a 1:/b"; ///< each its answer, on one connection

/// A case that is the same over every transport.
template <typename Server>
class Http1ClientUnaskedOctetsOver : public testing::Test {};

#ifdef QB_HAS_SSL
using Peers = testing::Types<Peer, TlsPeer>;
#else
using Peers = testing::Types<Peer>;
#endif

struct TransportName {
    template <typename Server>
    static std::string
    GetName(int) {
        return std::is_same_v<Server, Peer> ? "TCP" : "TLS";
    }
};

TYPED_TEST_SUITE(Http1ClientUnaskedOctetsOver, Peers, TransportName);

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
TYPED_TEST(Http1ClientUnaskedOctetsOver, OctetsBehindAResponseAnswerNoRequestThatWaited) {
    using Peer = TypeParam;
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
TYPED_TEST(Http1ClientUnaskedOctetsOver, OctetsBehindAResponseEndAConnectionNoRequestWaitsFor) {
    using Peer = TypeParam;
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
TYPED_TEST(Http1ClientUnaskedOctetsOver, OctetsBehindAResponseAnswerNoRequestItsCallbackPushes) {
    using Peer = TypeParam;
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
TYPED_TEST(Http1ClientUnaskedOctetsOver, OctetsBehindAResponseAnswerNoMemberOfABatch) {
    using Peer = TypeParam;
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
TYPED_TEST(Http1ClientUnaskedOctetsOver, AResponseBegunBeforeTheNextRequestWasWrittenIsNotItsAnswer) {
    using Peer = TypeParam;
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
TYPED_TEST(Http1ClientUnaskedOctetsOver, OctetsBehindTheFinalResponseAnswerNoRequest) {
    using Peer = TypeParam;
    Peer peer;
    peer.answers("/a", "HTTP/1.1 103 Early Hints\r\n\r\n" + response("/a") + k_unasked);
    EXPECT_EQ(Exchange(peer).push("/a").push("/b").all(), k_on_a_new_one);
}

// A chunked response ends at the empty line behind its last chunk (RFC 9112 §7.1): what is behind that line is not in it.
TYPED_TEST(Http1ClientUnaskedOctetsOver, OctetsBehindAChunkedResponseAnswerNoRequest) {
    using Peer = TypeParam;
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
TYPED_TEST(Http1ClientUnaskedOctetsOver, ABodyBehindAResponseThatHasNoneAnswersNoRequest) {
    using Peer = TypeParam;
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
TYPED_TEST(Http1ClientUnaskedOctetsOver, WithoutReconnectionTheRequestThatWaitedFailsUnsent) {
    using Peer = TypeParam;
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
TYPED_TEST(Http1ClientUnaskedOctetsOver, OctetsOnAnIdleConnectionEndIt) {
    using Peer = TypeParam;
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
TYPED_TEST(Http1ClientUnaskedOctetsOver, AResponseBegunOnAnIdleConnectionAnswersNoRequest) {
    using Peer = TypeParam;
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

// ---- octets the loop has not read when the next request goes -------------------------------------------------------------

// A read takes 65536 octets at most: a response that ends where it does leaves what is behind it on the socket, and the request
// that waits is written in the same pass. Around that length too, and over two reads.
TYPED_TEST(Http1ClientUnaskedOctetsOver, OctetsBehindAFullReadAnswerNoRequest) {
    using Peer = TypeParam;
    for (std::size_t const length : {std::size_t{65535}, std::size_t{65536}, std::size_t{65537}, std::size_t{100000}, std::size_t{131072}}) {
        std::string body(length, 'b');
        while (response(body).size() > length)
            body.pop_back();
        Peer peer;
        peer.answers("/a", response(body) + k_unasked).answers("/b", response(body) + k_unasked);
        Exchange   exchange(peer);
        const auto told = exchange.push("/a").push("/b").push("/c").all();
        EXPECT_EQ(peer.seen(), "1:/a 2:/b 3:/c") << length;
        EXPECT_TRUE(told == "200[" + body + "] 200[" + body + "] 200[/c] | " + peer.seen())
            << length << " octets: " << told.substr(told.size() - 60);
    }
}

#ifdef QB_HAS_SSL

// Over TLS a read takes one record: the octets of the next are on the socket as the answer is delivered, whatever its length. The
// request that waits is a GET, or a POST with its body: it was not written, and goes over a new connection, once.
TEST(Http1ClientUnaskedOctets, OctetsInTheNextRecordAnswerNoRequestThatWaited) {
    for (auto const &[name, octets] : k_octets) {
        for (auto const method : {qb::http::method::GET, qb::http::method::POST}) {
            TlsPeer peer;
            peer.adds("/a", octets);
            Exchange exchange(peer);
            EXPECT_EQ(exchange.push("/a").push("/b", method, method == qb::http::method::GET ? "" : "a body").all(), k_on_a_new_one) << name;
            exchange.settle();
            EXPECT_EQ(exchange.told(), k_on_a_new_one) << name; // nor twice, a turn later
            EXPECT_EQ(exchange.answered(), 2u) << name;
            EXPECT_EQ(exchange.client().get_stats(), std::make_tuple(std::uint64_t{2}, std::uint64_t{2}, std::uint64_t{0})) << name;
        }
    }
}

// The queue keeps its order: the one that was to go is still its first.
TEST(Http1ClientUnaskedOctets, OctetsInTheNextRecordLeaveTheQueueInItsOrder) {
    TlsPeer peer;
    peer.adds("/a", k_unasked).adds("/c", k_unasked);
    EXPECT_EQ(Exchange(peer).push("/a").push("/b").push("/c").push("/d").push("/e").all(),
              "200[/a] 200[/b] 200[/c] 200[/d] 200[/e] | 1:/a 2:/b 2:/c 3:/d 3:/e");
}

TEST(Http1ClientUnaskedOctets, OctetsInTheNextRecordAnswerNoRequestItsCallbackPushes) {
    for (auto const method : {qb::http::method::GET, qb::http::method::POST}) {
        TlsPeer peer;
        peer.adds("/a", k_unasked);
        Exchange exchange(peer);
        exchange.on_answer = [&exchange, method](std::string const &answer) {
            if (answer == "200[/a]")
                exchange.push("/b", method, method == qb::http::method::GET ? "" : "a body").push("/c");
        };
        EXPECT_EQ(exchange.push("/a").all(), "200[/a] 200[/b] 200[/c] | 1:/a 2:/b 2:/c");
    }
}

// The callback runs the loop itself, under which the connection reads nothing: the octets wait still as it returns. The client's
// turn may come there too, for a refusal to be heard: it does not write the request either.
TEST(Http1ClientUnaskedOctets, OctetsInTheNextRecordAnswerNoRequestPushedByACallbackThatRunsTheLoop) {
    for (bool const refused : {false, true}) {
        for (bool const before : {false, true}) {
            TlsPeer peer;
            peer.adds("/a", k_unasked);
            Exchange exchange(peer);
            exchange.on_answer = [&](std::string const &answer) {
                if (answer != "200[/a]")
                    return;
                if (refused)
                    exchange.push("http://127.0.0.1:2/c"); // of another origin
                if (before)
                    exchange.push("/b");
                for (int turn = 0; turn < 5; ++turn)
                    qb::io::async::run(EVRUN_NOWAIT);
                if (!before)
                    exchange.push("/b");
            };
            EXPECT_EQ(exchange.push("/a").all(), refused ? "200[/a] failed 200[/b] | 1:/a 2:/b" : k_on_a_new_one)
                << (before ? "pushed, then the loop run" : "the loop run, then pushed") << (refused ? ", a refusal heard there" : "");
        }
    }
}

// Another callback of the client runs the loop, and the answer comes under it: a connect heard, the timeout of a request that
// waited. The next request goes, with no deadline to end its wait: on that loop, its answer heard there, when a session ticket
// came behind the answer; over a new connection when a response did, which the client makes once no callback is on the stack. A
// refusal heard on the same turn changes nothing.
TEST(Http1ClientUnaskedOctets, OctetsInTheNextRecordReadUnderAnotherCallbackLeaveNoRequestWaiting) {
    for (int which = 0; which < 16; ++which) {
        bool const connects = which & 1, ticket = which & 2, refused = which & 4, stays = which & 8;
        SCOPED_TRACE(std::string(connects ? "a connect heard" : "a request timed out") + (ticket ? ", a ticket" : ", a response")
                     + (refused ? ", a refusal" : "") + (stays ? ", the callback stays" : ""));
        TlsPeer  peer;
        Exchange exchange(peer);
        bool     a = false, b = false;
        exchange.client().set_request_timeout(qb::duration::zero());
        const auto behind = [&] {
            if (ticket)
                EXPECT_TRUE(peer.ticket());
            else
                peer.write(k_unasked);
        };
        const auto runs_the_loop = [&] {
            EXPECT_TRUE(turn_until(peer, [&] { return stays && ticket ? b : a; }));
            for (int turn = 0; stays && turn < 20; ++turn)
                qb::io::async::run(EVRUN_NOWAIT);
        };
        exchange.on_answer = [&](std::string const &answer) {
            a = a || answer == "200[/a]";
            b = b || answer == "200[/b]";
            if (answer == "200[/a]" && refused)
                exchange.push("http://127.0.0.1:2/c"); // of another origin
            if (answer == "late") {
                peer.write(response("/a"));
                behind();
                runs_the_loop();
            }
        };
        if (connects) {
            peer.on_request = [&](std::string const &head) {
                if (head.starts_with("GET /a "))
                    behind();
            };
            ASSERT_TRUE(exchange.client().connect([&](bool, std::string const &) {
                exchange.push("/a").push("/b");
                runs_the_loop();
            }));
            ASSERT_TRUE(turn_until(peer, [&a] { return a; }));
        } else {
            peer.ignores("/a");
            exchange.push("/a").push("/b");
            ASSERT_TRUE(turn_until(peer, [&peer] { return peer.seen() == "1:/a"; }));
            exchange.client().set_request_timeout(20ms);
            exchange.push("/late");
            ASSERT_TRUE(turn_until(peer, [&a] { return a; }));
        }
        ASSERT_EQ(exchange.all(), std::string("200[/a] 200[/b] ") + (connects ? "" : "late ") + (refused ? "failed " : "")
                                      + (ticket ? "| 1:/a 1:/b" : "| 1:/a 2:/b"));
    }
}

TEST(Http1ClientUnaskedOctets, OctetsInTheNextRecordAnswerNoMemberOfABatch) {
    TlsPeer peer;
    peer.adds("/a", k_unasked);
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

namespace http1_client_unasked_octets_test {

/// Two requests, the second pushed once the first is answered. What it is handed is by value: its frame may outlive the case.
qb::io::async::task<void>
one_after_the_other(std::shared_ptr<qb::http1::Client> client, std::shared_ptr<std::string> told) {
    for (auto const *path : {"/a", "/b"}) {
        const auto answer = co_await client->push_request(qb::http::Request{qb::http::method::GET, qb::io::uri(path)});
        *told += answer.body().template as<std::string>() + " ";
    }
}

} // namespace http1_client_unasked_octets_test

TEST(Http1ClientUnaskedOctets, OctetsInTheNextRecordAnswerNoRequestACoroutinePushes) {
    qb::io::async::init();
    TlsPeer peer;
    peer.adds("/a", k_unasked);
    auto client = qb::http1::make_client(peer.url());
    client->set_verify_peer(false);
    client->set_request_timeout(k_budget);
    auto told = std::make_shared<std::string>();
    qb::io::async::coro_scheduler().spawn(one_after_the_other(client, told));
    static_cast<void>(turn_until(peer, [&told] { return told->size() >= 6; }));
    EXPECT_EQ(*told, "/a /b ");
    EXPECT_EQ(peer.seen(), "1:/a 2:/b");
    client->disconnect();
    for (int turn = 0; turn < 20; ++turn)
        qb::io::async::run(EVRUN_NOWAIT);
}

// With automatic reconnection off: each request that waited fails, once, as one that was never written.
TEST(Http1ClientUnaskedOctets, OctetsInTheNextRecordFailTheRequestsThatWaitedUnsentWithoutReconnection) {
    TlsPeer peer;
    peer.adds("/a", k_unasked);
    Exchange exchange(peer);
    bool     connected = false;
    exchange.client().set_auto_reconnect(false);
    exchange.client().connect([&connected](bool const up, std::string const &) { connected = up; });
    ASSERT_TRUE(turn_until(peer, [&connected] { return connected; }));
    EXPECT_EQ(exchange.push("/a").push("/b").push("/c").all(), "200[/a] unsent unsent | 1:/a");
    EXPECT_EQ(exchange.client().get_stats(), std::make_tuple(std::uint64_t{3}, std::uint64_t{1}, std::uint64_t{2}));
}

// A request put back keeps the deadline of its push: the peer accepts no other connection, or accepts it and does not answer.
TEST(Http1ClientUnaskedOctets, ARequestPutBackKeepsItsDeadline) {
    constexpr auto k_deadline = 600ms;
    for (bool const accepts : {false, true}) {
        TlsPeer peer;
        peer.adds("/a", k_unasked).ignores("/b");
        Exchange exchange(peer);
        ASSERT_EQ(exchange.push("/x").all(), "200[/x] | 1:/x"); // connected: what is timed below is the request alone
        exchange.client().set_request_timeout(k_deadline);
        const auto pushed = steady::now();
        exchange.push("/a").push("/b");
        ASSERT_TRUE(turn_until(peer, [&exchange] { return exchange.answered() == 2; }));
        while (exchange.answered() < 3 && steady::now() < pushed + k_budget) {
            if (accepts)
                peer.turn();
            qb::io::async::run(EVRUN_NOWAIT);
            std::this_thread::sleep_for(100us);
        }
        const auto took = steady::now() - pushed;
        EXPECT_EQ(exchange.told(), std::string("200[/x] 200[/a] late | 1:/x 1:/a") + (accepts ? " 2:/b" : ""));
        EXPECT_GE(took, k_deadline);
        EXPECT_LT(took, k_budget / 2);
    }
}

// What the program asks while the request waits for its turn stands: a disconnect() from the callback that pushed it, and the
// last share of the client let go there.
TEST(Http1ClientUnaskedOctets, AnEndAskedWhileTheNextRequestWaitsAnswersItOnce) {
    for (bool const drops : {false, true}) {
        TlsPeer peer;
        peer.adds("/a", k_unasked);
        Exchange exchange(peer);
        exchange.on_answer = [&exchange, drops](std::string const &answer) {
            if (answer != "200[/a]")
                return;
            exchange.push("/b");
            if (drops)
                exchange.drops_its_client();
            else
                exchange.client().disconnect();
        };
        EXPECT_EQ(exchange.push("/a").all(), "200[/a] unsent | 1:/a") << (drops ? "the client let go" : "disconnected");
        for (int turn = 0; turn < 50; ++turn) {
            peer.turn();
            qb::io::async::run(EVRUN_NOWAIT);
        }
        EXPECT_EQ(exchange.told(), "200[/a] unsent | 1:/a");
        EXPECT_EQ(exchange.answered(), 2u);
    }
}

// TLS 1.3 session tickets answer nothing and end nothing: one behind each answer, as the next request waits, then several on an
// idle connection, unread when a request is pushed. One connection serves them all.
TEST(Http1ClientUnaskedOctets, SessionTicketsKeepTheConnection) {
    TlsPeer peer;
    int     tickets = 0;
    peer.on_request = [&](std::string const &) {
        tickets += peer.ticket() ? 1 : 0;
    };
    Exchange exchange(peer);
    EXPECT_EQ(exchange.push("/a").push("/b").push("/c").push("/d").push("/e").all(),
              "200[/a] 200[/b] 200[/c] 200[/d] 200[/e] | 1:/a 1:/b 1:/c 1:/d 1:/e");
    EXPECT_EQ(tickets, 5);
    EXPECT_TRUE(peer.ticket());
    exchange.settle();
    EXPECT_TRUE(exchange.client().is_connected());
    EXPECT_TRUE(peer.ticket());
    EXPECT_EQ(exchange.push("/f").all(), "200[/a] 200[/b] 200[/c] 200[/d] 200[/e] 200[/f] | 1:/a 1:/b 1:/c 1:/d 1:/e 1:/f");
}

#endif

// Pushed on an idle connection, outside any answer: the octets came before the loop turned again, and the pass that would write
// the request reads them first. A 408 is what a server says as it gives an idle connection up, its end behind it.
TEST(Http1ClientUnaskedOctets, OctetsUnreadWhenARequestIsPushedAreNotItsAnswer) {
    for (std::string const &octets : {k_unasked, response("late", "408 Request Timeout")}) {
        for (bool const ends : {false, true}) {
            for (auto const method : {qb::http::method::GET, qb::http::method::POST}) {
                over_each_transport([&](auto &peer) {
                    Exchange exchange(peer);
                    ASSERT_EQ(exchange.push("/a").all(), "200[/a] | 1:/a");
                    exchange.settle();
                    peer.write(octets);
                    if (ends)
                        peer.close();
                    EXPECT_EQ(exchange.push("/b", method, method == qb::http::method::GET ? "" : "a body").all(), k_on_a_new_one)
                        << octets << (ends ? "\n-- then its end" : "");
                    EXPECT_EQ(exchange.client().get_stats(), std::make_tuple(std::uint64_t{2}, std::uint64_t{2}, std::uint64_t{0}));
                });
            }
        }
    }
}

// The end of the stream alone is no answer: what it finds active fails with the connection, as on HTTP/2 and HTTP/3, and what
// waits behind goes over a new one. Behind a response, then unread as a request is pushed.
TEST(Http1ClientUnaskedOctets, AnEndOfStreamBehindAResponseFailsTheNextRequestAlone) {
    over_each_transport([](auto &peer) {
        peer.closes_after("/a");
        const auto told = Exchange(peer).push("/a").push("/b").push("/c").all();
        EXPECT_EQ(told.substr(0, told.find('|')), "200[/a] failed 200[/c] ") << told;
    });
}

// Behind a read that came back full the client looks whether octets wait: the end is none, and the request leaves all the same.
TEST(Http1ClientUnaskedOctets, AnEndOfStreamBehindAFullReadHoldsNoRequestBack) {
    std::string body(65536, 'b');
    while (response(body).size() > 65536)
        body.pop_back();
    Peer peer;
    peer.answers("/a", response(body)).closes_after("/a");
    EXPECT_EQ(Exchange(peer).push("/a").push("/b").push("/c").all(), "200[" + body + "] failed 200[/c] | 1:/a 1:/b 2:/c");
}

TEST(Http1ClientUnaskedOctets, AnEndOfStreamUnreadWhenARequestIsPushedFailsItAlone) {
    over_each_transport([](auto &peer) {
        Exchange exchange(peer);
        ASSERT_EQ(exchange.push("/a").all(), "200[/a] | 1:/a");
        exchange.settle();
        peer.close();
        EXPECT_EQ(exchange.push("/b").push("/c").all(), "200[/a] failed 200[/c] | 1:/a 2:/c");
    });
}

// The first request of a connection follows no answer: what the server says as it accepts the connection -- a 503, a 408 -- goes to
// that request, as before, which is not written then, and the next request takes a connection of its own. Taken for no answer, it
// would be asked again of a server that says it again, without end.
TEST(Http1ClientUnaskedOctets, WhatAServerSaysAsItAcceptsAConnectionAnswersItsFirstRequest) {
    Peer peer;
    peer.greets(response("busy", "503 Service Unavailable"));
    EXPECT_EQ(Exchange(peer).push("/a").push("/b").all(), "503[busy] 503[busy] | ");
    EXPECT_EQ(peer.accepted(), 2u);
}

// A server that says the same on every connection it accepts, then ends it: each request has that for its answer -- the 503 it is,
// or the failure of what is no response --, and each connection ends one request. No request is put back, and none is asked again.
TEST(Http1ClientUnaskedOctets, AServerThatSpeaksFirstOnEveryConnectionEndsOneRequestEach) {
    std::string const busy   = "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 4\r\n\r\nbusy";
    std::string const banner = "SSH-2.0-OpenSSH_9.6\r\n";
    for (auto const &[greeting, answers] : {std::pair{busy, "503[busy] 503[busy] 503[busy] |"}, std::pair{banner, "failed failed failed |"}}) {
        for (bool const ends : {true, false}) {
            over_each_transport([&](auto &peer) {
                peer.greets(greeting, ends);
                const auto told = Exchange(peer).push("/a").push("/b").push("/c").all();
                EXPECT_EQ(told.substr(0, told.find('|') + 1), answers) << greeting << (ends ? "then its end" : "alone");
                EXPECT_EQ(peer.accepted(), 3u) << greeting << (ends ? "then its end" : "alone");
            });
        }
    }
}

// The same on a connection no request waits for: it is retired, and a request pushed later takes one connection, which answers it.
TEST(Http1ClientUnaskedOctets, OctetsOnAConnectionThatCarriedNothingCostOneConnection) {
    over_each_transport([](auto &peer) {
        peer.greets(response("busy", "503 Service Unavailable"));
        Exchange exchange(peer);
        ASSERT_TRUE(exchange.client().connect([](bool, std::string const &) {}));
        exchange.settle();
        EXPECT_FALSE(exchange.client().is_connected());
        EXPECT_EQ(peer.accepted(), 1u);
        EXPECT_EQ(exchange.push("/a").all(), "503[busy] | ");
        exchange.settle();
        EXPECT_EQ(peer.accepted(), 2u);
    });
}

// An answer, then a response no request asked for, on every connection: each has its own answer, over one connection at most.
TEST(Http1ClientUnaskedOctets, AServerThatAddsAResponseToEachAnswerCostsAConnectionEach) {
    for (bool const together : {true, false}) {
        over_each_transport([together](auto &peer) {
            for (std::string const path : {"/a", "/b", "/c", "/d", "/e"}) {
                if (together)
                    peer.answers(path, response(path) + k_unasked);
                else
                    peer.adds(path, k_unasked);
            }
            const auto told = Exchange(peer).push("/a").push("/b").push("/c").push("/d").push("/e").all();
            EXPECT_EQ(told.substr(0, told.find('|') + 1), "200[/a] 200[/b] 200[/c] 200[/d] 200[/e] |") << (together ? "one write" : "two");
            EXPECT_LE(peer.accepted(), 5u) << (together ? "one write" : "two");
        });
    }
}

// An interim response there is no answer yet: the request leaves, and has its own.
TEST(Http1ClientUnaskedOctets, AnInterimResponseBeforeTheFirstRequestLeavesItWritten) {
    over_each_transport([](auto &peer) {
        peer.greets("HTTP/1.1 103 Early Hints\r\n\r\n");
        EXPECT_EQ(Exchange(peer).push("/a").push("/b").all(), "200[/a] 200[/b] | 1:/a 2:/b");
    });
}

// ---- the connection that serves on ---------------------------------------------------------------------------------------

// Five requests that wait, and five pushed each from the callback of the answer before it: one connection, over either transport.
TEST(Http1ClientUnaskedOctets, AKeepAliveSeriesStaysOnItsConnection) {
    over_each_transport([](auto &peer) {
        EXPECT_EQ(Exchange(peer).push("/a").push("/b").push("/c").push("/d").push("/e").all(),
                  "200[/a] 200[/b] 200[/c] 200[/d] 200[/e] | 1:/a 1:/b 1:/c 1:/d 1:/e");
        EXPECT_EQ(peer.accepted(), 1u);
    });
    over_each_transport([](auto &peer) {
        Exchange exchange(peer);
        exchange.on_answer = [&exchange](std::string const &) {
            if (const auto next = exchange.answered(); next < 5)
                exchange.push("/" + std::string(1, static_cast<char>('a' + next)));
        };
        EXPECT_EQ(exchange.push("/a").all(), "200[/a] 200[/b] 200[/c] 200[/d] 200[/e] | 1:/a 1:/b 1:/c 1:/d 1:/e");
        EXPECT_EQ(peer.accepted(), 1u);
    });
    std::string const body(65536 - response(std::string(65000, 'b')).size() + 65000, 'b'); // and one that a full read ends
    Peer              peer;
    peer.answers("/a", response(body));
    const auto told = Exchange(peer).push("/a").push("/b").all();
    EXPECT_EQ(told.substr(told.find(']')), "] 200[/b] | 1:/a 1:/b");
}

// A server may answer an upload before it has read it all (RFC 9110 §15.5.14, a 413): octets of that request have left, the answer
// is its own. The rest of it is written, then the next request, on the same connection.
TEST(Http1ClientUnaskedOctets, AnAnswerToARequestHalfWrittenIsItsAnswer) {
    over_each_transport([](auto &peer) {
        peer.answers("/a", response("too large", "413 Content Too Large"));
        EXPECT_EQ(Exchange(peer).push("/a", qb::http::method::POST, std::string(4 * 1024 * 1024, 'x')).push("/b").push("/c").all(),
                  "413[too large] 200[/b] 200[/c] | 1:/a 1:/b 1:/c");
    });
}

// Every request has its answer on one connection, each written once the answer before it is complete: held whole or by its
// half, an answer holds the next request back.
TYPED_TEST(Http1ClientUnaskedOctetsOver, RequestsThatWaitShareOneConnection) {
    using Peer = TypeParam;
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
TYPED_TEST(Http1ClientUnaskedOctetsOver, AnInterimResponseLeavesTheFinalOneToItsRequest) {
    using Peer              = TypeParam;
    const std::string early = "HTTP/1.1 103 Early Hints\r\nLink: </s.css>\r\n\r\n";
    Peer              peer;
    peer.answers("/a", early + response("/a")).answers("/b", "HTTP/1.1 100 Continue\r\n\r\n" + early + chunked("/b"));
    EXPECT_EQ(Exchange(peer).push("/a").push("/b").push("/c").all(), "200[/a] 200[/b] 200[/c] | 1:/a 1:/b 1:/c");
}

// Ends of line behind a response are what a reader may skip (RFC 9112 §2.2), and leave its end in no doubt (§9.2): the
// connection serves on, whether they come with the response or by themselves.
TYPED_TEST(Http1ClientUnaskedOctetsOver, EndsOfLineBehindAResponseKeepTheConnection) {
    using Peer = TypeParam;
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

// They begin no response either: whether the next one may have a body -- a HEAD's has none -- and how long that body may be are
// this request's to say, not those of the one answered before them (Huly QB-1481).
TYPED_TEST(Http1ClientUnaskedOctetsOver, EndsOfLineBehindAResponseSayNothingOfTheNextOne) {
    using Peer                 = TypeParam;
    constexpr auto    get      = qb::http::method::GET;
    constexpr auto    head     = qb::http::method::HEAD;
    const std::string bodiless = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n"; // what a HEAD is answered
    for (std::string const lines : {"\r\n", "\n", "\r\n\r\n"}) {
        for (bool const later : {false, true}) {
            SCOPED_TRACE(std::to_string(lines.size()) + (later ? " octets, by themselves" : " octets, with the response"));
            const auto pair = [&](qb::http::method const first, qb::http::method const second) {
                Peer peer;
                peer.answers("/a", (first == head ? bodiless : response("/a")) + (later ? "" : lines));
                peer.answers("/b", second == head ? bodiless : response("/b"));
                Exchange exchange(peer);
                exchange.client().set_request_timeout(1s); // a body that never comes ends the wait there
                exchange.push("/a", first);
                if (later) {
                    if (const auto told = exchange.all(); peer.accepted() == 0)
                        return told;
                    peer.write(lines);
                    exchange.settle();
                }
                return exchange.push("/b", second).all();
            };
            EXPECT_EQ(pair(get, head), "200[/a] 200[] | 1:/a 1:/b");
            EXPECT_EQ(pair(head, get), "200[] 200[/b] | 1:/a 1:/b");
            EXPECT_EQ(pair(head, head), "200[] 200[] | 1:/a 1:/b");
        }
        Peer peer;
        peer.answers("/a", response("/a") + lines).answers("/b", response("a longer body"));
        Exchange exchange(peer);
        exchange.client().set_max_body_size(2);
        ASSERT_EQ(exchange.push("/a").all(), "200[/a] | 1:/a");
        exchange.settle();
        exchange.client().set_max_body_size(64);
        EXPECT_EQ(exchange.push("/b").all(), "200[/a] 200[a longer body] | 1:/a 1:/b") << lines.size() << " octets, then a larger limit";
    }
}

// ---- octets that are someone's -------------------------------------------------------------------------------------------

// With neither a length nor a coding the body runs to the end of the connection (RFC 9112 §6.3, item 8): what is behind the
// header section is all in it, a response included, and that connection serves nothing more.
TYPED_TEST(Http1ClientUnaskedOctetsOver, WhatFollowsTheHeadOfACloseDelimitedResponseIsItsBody) {
    using Peer = TypeParam;
    Peer peer;
    peer.answers("/a", "HTTP/1.1 200 OK\r\n\r\nhello" + k_unasked).closes_after("/a");
    EXPECT_EQ(Exchange(peer).push("/a").push("/b").all(), "200[hello" + k_unasked + "] 200[/b] | 1:/a 2:/b");
}

// A 101 ends HTTP/1.1 on its connection (RFC 9110 §15.2.2): what is behind it belongs to the protocol the server switched
// to, which this client does not speak -- the switch is the answer, and the next request takes another connection.
TYPED_TEST(Http1ClientUnaskedOctetsOver, OctetsBehindASwitchAnswerNoRequest) {
    using Peer = TypeParam;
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
