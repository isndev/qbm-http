/**
 * @file qbm/http/tests/system/http1/http1-unclean-end.cpp
 * @brief HTTP/1.1 reads how its connection ended: a reset, the loop's kill or a TLS close with no close_notify is no
 *        clean end, and concludes nothing a clean end would (Huly QB-1284).
 *
 * qb-io ends an object with `event::disconnected{reason, error_code}`, and reason 0 is the peer's end -- a FIN, and also
 * a read that failed (a reset: ECONNRESET), a write the socket refused and a watcher its loop killed (EBADF), each with
 * its error; a TLS stream whose peer closed it without its `close_notify` ends with reason 0 and no error at all. Two
 * conclusions were drawn from the reason alone.
 *
 * The clients. A response with neither Content-Length nor Transfer-Encoding ends where its connection ends (RFC 9112
 * §6.3). RFC 9112 leaves it incomplete when the connection reports an error at its close (§8), and over TLS holds it
 * complete only once the peer's closure alert was read (§9.8). The HTTP/1.1 clients delivered the body buffered so far as a complete 200 at any
 * end of reason 0. A peer on its own thread answers one request with the head of such a response and the first part of
 * its body, then ends the connection: a FIN (after its `close_notify` over TLS), a reset, a TLS close with no
 * `close_notify` -- or it holds the connection while the test closes the client's descriptor behind it under the poll
 * backend, which the loop's next pass kills (a Release build on POSIX only: libev asserts there in a build with
 * assertions, as qb-io's own kill cases are). Each HTTP/1.1 client reads it: the persistent `qb::http1::Client`, the
 * one-shot verb with a callback and the same verb awaited (`run_sync`, what `co_await qb::http::GET` runs). A raw qb-io
 * client reads the same ends first and records what qb-io tells: the precondition of the cases.
 *
 * The clients run over the four HTTP/1.1 paths -- the persistent client, the one-shot verb, the same verb awaited, the
 * redirect follower --, with the truncation check on (the default) and given up (`ignore_tls_truncation`: a TLS end
 * without close_notify then ends the body, a reset or the loop's kill still cut it). Every reset waits until the client
 * has read what the case says it read (`ReadWatcher`: its socket holds nothing unread): Windows drops, at a reset, what
 * the application has not read yet. A failure that names its error is held on its own too: a declared-length body a
 * reset cut, and a request a reset ended before any response.
 *
 * The server. A session that answered its last request `Connection: close` reported `ResponseTransmitted` at the end of
 * reason 0 that follows, a reset under the delivery of that response included: a response never written was told as
 * transmitted. `ResponseTransmitted` means the whole response was written to the socket; the case keeps a send buffer
 * small enough that it cannot be, and asserts the session still had output queued. What the session's event carries
 * (`error_code`) for a peer's FIN, a peer's reset and the application's disconnect(), and its default log line.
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
#include <iostream>
#include <memory>
#include <random>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>

#include <gtest/gtest.h>

#include <qb/io/async.h>
#include <qb/io/async/tcp/connector.h>
#include <qb/io/protocol/text.h>
#include <qb/io/system/sys__socket.h>
#include <qb/io/tcp/listener.h>
#include <qb/io/tcp/socket.h>
#include <qbm/http/http.h>
#include <qbm/http/redirect.h>

#include "../../shared/loopback_server.h"

#if QB_HAS_SSL
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <qb/io/tcp/ssl/listener.h>
#include <qb/io/tcp/ssl/socket.h>

#include "../../shared/ssl_test_resource.h"
#endif

#if !defined(_WIN32)
#include <sys/ioctl.h> // FIONREAD: what the client has not read yet (the kill cases)
#include <unistd.h>    // ::close
#endif

using namespace std::chrono_literals;

namespace http1_unclean_end_test {

using steady = std::chrono::steady_clock;

/// The head of the response: no length, no coding -- its body ends with the connection (RFC 9112 §6.3).
constexpr std::string_view HEAD = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n";
/// The part of its body the peer writes before the connection ends.
constexpr std::string_view PIECE = "first-half;";
/// The head of a response that declares its length -- 64 octets, of which the peer writes PIECE alone.
constexpr std::string_view DECLARED_HEAD = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 64\r\n\r\n";

/// How the peer ends the connection once HEAD and PIECE are written.
enum class End {
    clean, ///< a FIN -- over TLS after its close_notify: the body is whole
    reset, ///< an RST: a close with a linger of zero and no shutdown first
    bare,  ///< over TLS, a FIN without the close_notify: the stream was cut (RFC 9112 §9.8)
    kill,  ///< none: the peer holds the connection, and the client's loop kills its watcher
    /// over TLS, its close_notify, then an RST: the alert says the stream is whole before the reset
    notify_then_reset,
    /// over TLS, a FIN without the close_notify, its sending side alone: it then reads the client's end
    bare_half,
};

[[nodiscard]] inline const char *
name(End end) {
    switch (end) {
        case End::clean:
            return "clean";
        case End::reset:
            return "reset";
        case End::bare:
            return "bare";
        case End::kill:
            return "kill";
        case End::notify_then_reset:
            return "notify_then_reset";
        case End::bare_half:
            return "bare_half";
    }
    return "?";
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

/**
 * @brief The peer: on its own thread, accepts ONE connection, reads a request's header section, writes HEAD and PIECE
 *        whole, then ends the connection as told. No call blocks: every socket is non-blocking and polled, under a
 *        deadline -- a client that never comes ends the thread.
 */
class Peer {
public:
    Peer(bool const tls, End const end, std::string_view const head = HEAD, std::string_view const piece = PIECE)
        : _tls(tls)
        , _end(end)
        , _response(std::string(head) + std::string(piece)) {
        if (_tls) {
#if QB_HAS_SSL
            _tls_listener.init(qb::io::ssl::Context::server(qb::http::test::ssl_cert_path(), qb::http::test::ssl_key_path()));
            if (_tls_listener.listen_v4(0, "127.0.0.1") != 0 || _tls_listener.set_nonblocking(true) != 0)
                throw std::runtime_error("peer: TLS listen failed");
            port    = _tls_listener.local_endpoint().port();
            _thread = std::thread([this] { serve_tls(); });
#else
            throw std::runtime_error("peer: TLS without QB_HAS_SSL");
#endif
        } else {
            if (_listener.listen_v4(0, "127.0.0.1") != 0 || _listener.set_nonblocking(true) != 0)
                throw std::runtime_error("peer: listen failed");
            port    = _listener.local_endpoint().port();
            _thread = std::thread([this] { serve_plain(); });
        }
    }

    ~Peer() {
        release = true;
        _thread.join();
    }

    Peer(Peer const &)            = delete;
    Peer &operator=(Peer const &) = delete;

    [[nodiscard]] std::string
    url() const {
        return std::string(_tls ? "https" : "http") + "://127.0.0.1:" + std::to_string(port) + "/cut";
    }

    std::uint16_t              port = 0;
    std::atomic<bool>          written{false}; ///< HEAD and PIECE were written whole
    std::atomic<bool>          ended{false};   ///< the connection was ended as told
    std::atomic<std::uint16_t> client_port{0}; ///< the client's own port on the connection
    std::atomic<bool>          release{false}; ///< the test is done: a held connection ends
    /// The client has read everything the peer wrote (`ReadWatcher`): a reset waits for it -- Windows drops, at a
    /// reset, what the application has not read yet, and the case's premise is that the client read the head.
    std::atomic<bool> client_read{false};

    /// Whether the peer's end waits for `client_read`: a reset after something written.
    [[nodiscard]] bool
    waits_for_read() const noexcept {
        return (_end == End::reset || _end == End::notify_then_reset) && !_response.empty();
    }
    /// `bare_half`: how the client ended the connection after the peer's half-close -- "fin" (an EOF), "reset" (the read
    /// failed), "none" (nothing until the deadline) -- and the octets it wrote into it first. Read once `ended` is true.
    std::string after;
    std::size_t after_octets = 0;
    std::string tls_after; ///< `bare_half`: how the client's TLS stream ended, read through the peer's session first

private:
    void
    serve_plain() {
        const auto deadline = steady::now() + 10s;
        while (!release && steady::now() < deadline) {
            qb::io::tcp::socket socket = _listener.accept();
            if (!socket.is_open()) {
                std::this_thread::sleep_for(1ms);
                continue;
            }
            static_cast<void>(socket.set_nonblocking(true));
            serve(socket, deadline);
            return;
        }
    }

#if QB_HAS_SSL
    void
    serve_tls() {
        const auto deadline = steady::now() + 10s;
        while (!release && steady::now() < deadline) {
            qb::io::tcp::ssl::socket socket;
            if (_tls_listener.accept(socket) != 0 || !socket.is_open()) {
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
            serve(socket, deadline);
            return;
        }
    }
#endif

    template <typename Socket>
    void
    serve(Socket &socket, steady::time_point const deadline) {
        client_port = socket.peer_endpoint().port();
        std::string request;
        while (request.find("\r\n\r\n") == std::string::npos && !release && steady::now() < deadline) {
            char      buffer[1024];
            const int n = socket.read(buffer, sizeof(buffer));
            if (n > 0)
                request.append(buffer, static_cast<std::size_t>(n));
            else
                std::this_thread::sleep_for(1ms);
        }
        const std::string &response = _response;
        std::size_t        sent     = 0;
        while (sent < response.size() && !release && steady::now() < deadline) {
            const int n = socket.write(response.data() + sent, response.size() - sent);
            if (n > 0)
                sent += static_cast<std::size_t>(n);
            else
                std::this_thread::sleep_for(1ms);
        }
        written = sent == response.size();
        while (waits_for_read() && !client_read && !release && steady::now() < deadline)
            std::this_thread::sleep_for(1ms);
        switch (_end) {
            case End::clean:
                static_cast<void>(socket.disconnect()); // over TLS its close_notify first, then the FIN
                break;
            case End::bare:
                if constexpr (requires { socket.quiet_shutdown(); })
                    socket.quiet_shutdown(); // no close_notify, now or from the disconnect
                static_cast<void>(socket.disconnect());
                break;
            case End::reset: {
                struct linger hard{};
                hard.l_onoff  = 1;
                hard.l_linger = 0;
                static_cast<void>(socket.set_optval(SOL_SOCKET, SO_LINGER, hard));
                socket.close(QB_SD_NONE); // no shutdown first: an RST alone
                break;
            }
            case End::kill:
                while (!release && steady::now() < deadline)
                    std::this_thread::sleep_for(1ms);
                static_cast<void>(socket.disconnect());
                break;
            case End::notify_then_reset: {
                if constexpr (requires { socket.close_notify(); })
                    static_cast<void>(socket.close_notify()); // the alert, written: then the RST
                struct linger hard{};
                hard.l_onoff  = 1;
                hard.l_linger = 0;
                static_cast<void>(socket.set_optval(SOL_SOCKET, SO_LINGER, hard));
                socket.close(QB_SD_NONE);
                break;
            }
            case End::bare_half:
                if constexpr (requires { socket.quiet_shutdown(); })
                    socket.quiet_shutdown();
                static_cast<void>(::shutdown(socket.native_handle(), QB_SD_SEND)); // the FIN, no alert; receiving stays open
#if QB_HAS_SSL
                if constexpr (requires { socket.ssl_handle(); })
                    read_the_clients_tls_end(socket.ssl_handle(), deadline);
#endif
                read_the_clients_end(socket.native_handle(), deadline);
                static_cast<void>(socket.disconnect());
                break;
        }
        ended = true;
    }

#if QB_HAS_SSL
    /// Reads the client's TLS stream to its end, through the peer's own session: its close_notify ("close_notify"), an
    /// alert or an error OpenSSL names (its reason string: "unexpected eof while reading" for a TCP end with no alert),
    /// or the deadline ("none"). What follows on the socket is read raw after it (`read_the_clients_end()`).
    void
    read_the_clients_tls_end(SSL *const session, steady::time_point const deadline) {
        tls_after = "none";
        while (session && !release && steady::now() < deadline) {
            char buffer[512];
            ERR_clear_error();
            const int n = SSL_read(session, buffer, static_cast<int>(sizeof(buffer)));
            if (n > 0)
                continue; // application data after the cut: counted by nobody, the case asserts on the end alone
            const int error = SSL_get_error(session, n);
            if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE) {
                std::this_thread::sleep_for(1ms);
                continue;
            }
            if (error == SSL_ERROR_ZERO_RETURN) {
                tls_after = "close_notify";
            } else {
                const unsigned long first = ERR_peek_error();
                const char *const   text  = first ? ERR_reason_error_string(first) : nullptr;
                tls_after                 = text ? text : "SSL_get_error " + std::to_string(error);
            }
            return;
        }
    }
#endif

    /// Reads the raw socket until the client's end: an EOF ("fin"), a failed read ("reset"), or the deadline ("none").
    void
    read_the_clients_end(::socket_type const handle, steady::time_point const deadline) {
        after = "none";
        while (!release && steady::now() < deadline) {
            char       buffer[512];
            const auto n = ::recv(handle, buffer, static_cast<int>(sizeof(buffer)), 0);
            if (n > 0) {
                after_octets += static_cast<std::size_t>(n);
            } else if (n == 0) {
                after = "fin";
                return;
            } else if (!qb::io::socket::not_recv_error(qb::io::socket::get_last_errno())) {
                after = "reset";
                return;
            } else {
                std::this_thread::sleep_for(1ms);
            }
        }
    }

    bool const            _tls;
    End const             _end;
    std::string const     _response; ///< what the peer writes before its end: a head and the part of a body
    qb::io::tcp::listener _listener;
#if QB_HAS_SSL
    qb::io::tcp::ssl::listener _tls_listener;
#endif
    std::thread _thread; // last: started once every member it reads is built
};

/// What a client handed the application.
struct Outcome {
    int                count  = 0;
    int                status = 0;
    std::string        body;
    qb::http::Response response;

    void
    take(qb::http::Response &&answer) {
        ++count;
        status   = answer.status().code();
        body     = answer.body().template as<std::string>();
        response = std::move(answer);
    }

    [[nodiscard]] std::string
    text() const {
        return std::to_string(count) + " answer(s), status " + std::to_string(status) + ", body \"" + body + "\"";
    }
};

/// The three HTTP/1.1 clients.
enum class Client {
    persistent, ///< `qb::http1::Client`, a request pushed with a callback
    one_shot,   ///< `qb::http::GET(request, callback, timeout, verify_peer)`
    awaited,    ///< `qb::http::GET(request, timeout, verify_peer)` driven by `run_sync`, as a coroutine awaits it
    redirected, ///< `qb::http::GET(request, callback, timeout, verify_peer, RedirectOptions)`, the redirect follower's hop
};

[[nodiscard]] inline const char *
name(Client client) {
    switch (client) {
        case Client::persistent:
            return "persistent";
        case Client::one_shot:
            return "one_shot";
        case Client::awaited:
            return "awaited";
        case Client::redirected:
            return "redirected";
    }
    return "?";
}

/// A case's name: the client it runs.
[[nodiscard]] inline std::string
param_name(::testing::TestParamInfo<Client> const &info) {
    return name(info.param);
}

/**
 * @brief Closes the client's own descriptor of the peer's connection behind it once the client has read everything the
 *        peer wrote -- the descriptor found by its two ports --, from a timer of the client's loop: the loop's next pass
 *        finds it closed and kills its watcher (poll's POLLNVAL). POSIX only.
 */
class Killer {
public:
    explicit Killer(Peer &peer)
        : _peer(peer)
        , _timer(qb::io::async::listener::current.loop()) {
        _timer.set<Killer, &Killer::tick>(this);
        _timer.start(0.002, 0.002);
    }

    ~Killer() {
        _timer.stop();
    }

    Killer(Killer const &)            = delete;
    Killer &operator=(Killer const &) = delete;

    int  closed = -1;    ///< the descriptor it closed
    bool read   = false; ///< the client had read everything the peer wrote when it closed it

private:
    void
    tick(ev::timer &, int) {
#if !defined(_WIN32)
        if (closed >= 0 || !_peer.written || _peer.client_port == 0)
            return;
        if (_found < 0) {
            for (int fd = 3; fd < 4096 && _found < 0; ++fd) {
                if (qb::io::socket::local_endpoint(static_cast<::socket_type>(fd)).port() == _peer.client_port
                    && qb::io::socket::peer_endpoint(static_cast<::socket_type>(fd)).port() == _peer.port)
                    _found = fd;
            }
            if (_found < 0)
                return;
        }
        int unread = -1;
        if (::ioctl(_found, FIONREAD, &unread) != 0 || unread != 0)
            return; // the client reads it in a pass to come
        read   = true;
        closed = _found;
        ::close(_found); // the number stays free until the client's end: nothing else on this thread opens one meanwhile
        _timer.stop();
#endif
    }

    Peer     &_peer;
    ev::timer _timer;
    int       _found = -1;
};

/// The client's own socket of the peer's connection, found among the process's descriptors by its two ports (POSIX
/// numbers; Windows handles, multiples of four); the invalid socket when none matches.
[[nodiscard]] inline ::socket_type
find_client_socket(std::uint16_t const client_port, std::uint16_t const peer_port) {
#ifdef _WIN32
    for (std::uintptr_t handle = 4; handle < 0x10000; handle += 4) {
#else
    for (int handle = 3; handle < 4096; ++handle) {
#endif
        const auto socket = static_cast<::socket_type>(handle);
        if (qb::io::socket::local_endpoint(socket).port() == client_port && qb::io::socket::peer_endpoint(socket).port() == peer_port)
            return socket;
    }
    return qb::io::inet::invalid_socket;
}

/// The octets @p socket holds that its application has not read (FIONREAD); -1 when it cannot say.
[[nodiscard]] inline long
unread_octets(::socket_type const socket) {
#ifdef _WIN32
    u_long unread = 0;
    return ::ioctlsocket(socket, FIONREAD, &unread) == 0 ? static_cast<long>(unread) : -1;
#else
    int unread = 0;
    return ::ioctl(socket, FIONREAD, &unread) == 0 ? unread : -1;
#endif
}

/**
 * @brief The fixture's handshake before a reset: on a timer of the client's loop, once the peer has written, finds the
 *        client's socket and tells the peer (`Peer::client_read`) when it holds nothing unread -- the client read the
 *        head and the part of the body. Constructed by a case whose peer waits for it (`Peer::waits_for_read()`).
 */
class ReadWatcher {
public:
    explicit ReadWatcher(Peer &peer)
        : _peer(peer)
        , _timer(qb::io::async::listener::current.loop()) {
        _timer.set<ReadWatcher, &ReadWatcher::tick>(this);
        _timer.start(0.002, 0.002);
    }

    ~ReadWatcher() {
        _timer.stop();
    }

    ReadWatcher(ReadWatcher const &)            = delete;
    ReadWatcher &operator=(ReadWatcher const &) = delete;

private:
    void
    tick(ev::timer &, int) {
        if (_peer.client_read || !_peer.written || _peer.client_port == 0)
            return;
        if (_found == qb::io::inet::invalid_socket)
            _found = find_client_socket(_peer.client_port, _peer.port);
        if (_found == qb::io::inet::invalid_socket || unread_octets(_found) != 0)
            return; // the client reads it in a pass to come
        _peer.client_read = true;
        _timer.stop();
    }

    Peer         &_peer;
    ev::timer     _timer;
    ::socket_type _found = qb::io::inet::invalid_socket;
};

/// A ReadWatcher when @p peer's end waits for one.
[[nodiscard]] inline std::unique_ptr<ReadWatcher>
watch_reads(Peer &peer) {
    return peer.waits_for_read() ? std::make_unique<ReadWatcher>(peer) : nullptr;
}

/// The persistent client's request, answered through its callback.
inline Outcome
fetch_persistent(Peer &peer, bool const kill, bool const ignore) {
    Outcome outcome; // declared before the client: its destructor answers a callback it still holds
    {
        auto client = qb::http1::make_client(peer.url());
        client->set_request_timeout(5s);
        client->set_verify_peer(false); // the test's self-signed identity
        client->set_ignore_tls_truncation(ignore);
        const auto              reads = watch_reads(peer);
        std::unique_ptr<Killer> killer;
        if (kill)
            killer = std::make_unique<Killer>(peer);
        qb::http::Request request{qb::io::uri{peer.url()}};
        EXPECT_TRUE(client->push_request(std::move(request), [&outcome](qb::http::Response response) { outcome.take(std::move(response)); }));
        EXPECT_TRUE(pump_until([&] { return outcome.count > 0; })) << "the persistent client never answered";
        if (killer) {
            EXPECT_TRUE(killer->read) << "the client's descriptor was not closed after it read the response: the case proves nothing";
        }
    }
    static_cast<void>(pump_until([] { return false; }, 50ms)); // the client's deferred releases
    return outcome;
}

/// The one-shot verb, answered through its callback.
inline Outcome
fetch_one_shot(Peer &peer, bool const kill, bool const ignore) {
    auto                    outcome = std::make_shared<Outcome>();
    const auto              reads   = watch_reads(peer);
    std::unique_ptr<Killer> killer;
    if (kill)
        killer = std::make_unique<Killer>(peer);
    qb::http::GET(
        qb::http::Request{qb::io::uri{peer.url()}}, [outcome](qb::http::async::Reply &&reply) { outcome->take(std::move(reply.response)); }, 5s,
        false, ignore ? qb::http::tls_truncation::ignore() : qb::http::tls_truncation::check());
    EXPECT_TRUE(pump_until([&] { return outcome->count > 0; })) << "the one-shot verb never answered";
    if (killer) {
        EXPECT_TRUE(killer->read) << "the client's descriptor was not closed after it read the response: the case proves nothing";
    }
    static_cast<void>(pump_until([] { return false; }, 50ms));
    return *outcome;
}

/// The one-shot verb awaited: `run_sync` drives the awaiter as a coroutine's `co_await` does.
inline Outcome
fetch_awaited(Peer &peer, bool const kill, bool const ignore) {
    const auto              reads = watch_reads(peer);
    std::unique_ptr<Killer> killer;
    if (kill)
        killer = std::make_unique<Killer>(peer);
    Outcome outcome;
    auto    reply = qb::http::run_sync(qb::http::GET(qb::http::Request{qb::io::uri{peer.url()}}, 5s, false,
                                                     ignore ? qb::http::tls_truncation::ignore() : qb::http::tls_truncation::check()));
    outcome.take(std::move(reply.response));
    if (killer) {
        EXPECT_TRUE(killer->read) << "the client's descriptor was not closed after it read the response: the case proves nothing";
    }
    static_cast<void>(pump_until([] { return false; }, 50ms));
    return outcome;
}

/// The redirect follower: its hop is the one-shot session, its options `RedirectOptions` (the response is no redirect).
inline Outcome
fetch_redirected(Peer &peer, bool const kill, bool const ignore) {
    auto                    outcome = std::make_shared<Outcome>();
    const auto              reads   = watch_reads(peer);
    std::unique_ptr<Killer> killer;
    if (kill)
        killer = std::make_unique<Killer>(peer);
    qb::http::RedirectOptions options;
    options.ignore_tls_truncation = ignore;
    qb::http::GET(
        qb::http::Request{qb::io::uri{peer.url()}},
        [outcome](qb::http::async::RedirectReply &&reply) { outcome->take(std::move(reply.response)); }, 5s, false, options);
    EXPECT_TRUE(pump_until([&] { return outcome->count > 0; })) << "the redirect follower never answered";
    if (killer) {
        EXPECT_TRUE(killer->read) << "the client's descriptor was not closed after it read the response: the case proves nothing";
    }
    static_cast<void>(pump_until([] { return false; }, 50ms));
    return *outcome;
}

/// @p ignore: the client gives up the truncation check on a close-delimited TLS response (`ignore_tls_truncation`).
inline Outcome
fetch(Client const client, Peer &peer, bool const kill = false, bool const ignore = false) {
    switch (client) {
        case Client::persistent:
            return fetch_persistent(peer, kill, ignore);
        case Client::one_shot:
            return fetch_one_shot(peer, kill, ignore);
        case Client::awaited:
            return fetch_awaited(peer, kill, ignore);
        case Client::redirected:
            return fetch_redirected(peer, kill, ignore);
    }
    return {};
}

/// What qb-io told a raw client of the same peer: the reason, the error, the octets it read, and, over TLS, whether the
/// peer's close_notify had been read when it was told.
struct Told {
    int             events = 0;
    int             reason = -99;
    std::error_code error;
    std::size_t     octets      = 0;
    int             alert_read  = -1; ///< TLS: 1 when SSL_RECEIVED_SHUTDOWN was set at on(disconnected); -1 plain
    bool            failed_open = false;

    [[nodiscard]] std::string
    text() const {
        return "reason " + std::to_string(reason) + ", error " + std::to_string(error.value()) + " (" + error.message() + "), "
               + std::to_string(octets) + " octets read, close_notify read " + std::to_string(alert_read);
    }
};

/// A raw qb-io client: writes the request, keeps what it reads, records how its connection ended.
template <typename Transport>
class Probe : public qb::io::async::tcp::client<Probe<Transport>, Transport> {
public:
    using Protocol = qb::protocol::text::command<Probe<Transport>>;

    explicit Probe(Told &told)
        : _told(told) {}

    void
    on(typename Protocol::message &&message) {
        _told.octets += message.text.size() + 1;
    }

    void
    on(qb::io::async::event::disconnected &&event) {
        ++_told.events;
        _told.reason = event.reason;
        _told.error  = event.error_code;
        _told.octets += this->in().size(); // the body's part, which ends with no newline
#if QB_HAS_SSL
        if constexpr (requires { this->transport().ssl_handle(); }) {
            SSL *const session = this->transport().ssl_handle();
            _told.alert_read   = session && (SSL_get_shutdown(session) & SSL_RECEIVED_SHUTDOWN) ? 1 : 0;
        }
#endif
    }

private:
    Told &_told;
};

/// The raw client reads the peer's response to a request and its end.
template <typename Transport>
Told
probe(Peer &peer) {
    Told                              told;
    const auto                        reads = watch_reads(peer);
    std::unique_ptr<Probe<Transport>> client;
    bool                              connected = false;
    qb::io::async::tcp::connect<typename Transport::transport_io_type>(
        qb::io::uri{peer.url()},
        [&](auto &&socket) {
            connected = true;
            if (!socket.is_open()) {
                told.failed_open = true;
                return;
            }
            client              = std::make_unique<Probe<Transport>>(told);
            client->transport() = std::forward<decltype(socket)>(socket);
            client->start();
            const std::string request = "GET /cut HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
            client->publish(request.data(), request.size());
        },
        5s, false);
    EXPECT_TRUE(pump_until([&] { return connected; })) << "the probe never connected";
    EXPECT_FALSE(told.failed_open);
    EXPECT_TRUE(pump_until([&] { return told.events > 0; })) << "the probe was never told an end";
    client.reset();
    return told;
}

} // namespace http1_unclean_end_test

using http1_unclean_end_test::Client;
using http1_unclean_end_test::End;
using http1_unclean_end_test::fetch;
using http1_unclean_end_test::HEAD;
using http1_unclean_end_test::Outcome;
using http1_unclean_end_test::Peer;
using http1_unclean_end_test::PIECE;
using http1_unclean_end_test::Told;

// ------------------------------------------------------------------------------------------------ what qb-io tells
// The precondition of every case below: what the peer's ends are told as by qb-io, to a raw client of the same peer.

TEST(Http1UncleanEnd, QbIoTellsAFinAsACleanEnd) {
    qb::io::async::init();
    Peer       peer{false, End::clean};
    Told const told = http1_unclean_end_test::probe<qb::io::transport::tcp>(peer);
    std::cout << "[   TOLD   ] plain FIN: " << told.text() << '\n';
    EXPECT_EQ(told.events, 1);
    EXPECT_EQ(told.octets, HEAD.size() + PIECE.size()) << "the peer's response was not read whole before its end";
    EXPECT_EQ(told.reason, 0);
    EXPECT_FALSE(told.error) << told.text();
}

TEST(Http1UncleanEnd, QbIoTellsAResetAsTheReadsError) {
    qb::io::async::init();
    Peer       peer{false, End::reset};
    Told const told = http1_unclean_end_test::probe<qb::io::transport::tcp>(peer);
    std::cout << "[   TOLD   ] plain reset: " << told.text() << '\n';
    EXPECT_EQ(told.events, 1);
    EXPECT_EQ(told.octets, HEAD.size() + PIECE.size()) << "the peer's response was not read whole before its reset";
    EXPECT_EQ(told.reason, 0) << "a reset is the peer's end: reason 0";
    EXPECT_EQ(told.error, http1_unclean_end_test::reset_error()) << told.text();
}

// ------------------------------------------------------------------------------------------------ the three clients
namespace http1_unclean_end_test {

/// A body the peer's clean end completes: delivered, 200, the body whole.
inline void
expect_complete(Outcome const &outcome) {
    EXPECT_EQ(outcome.count, 1) << outcome.text();
    EXPECT_EQ(outcome.status, 200) << "a close-delimited response its peer ended cleanly was not delivered: " << outcome.text();
    EXPECT_EQ(outcome.body, PIECE) << outcome.text();
}

/// A body something else ended: the request fails -- 502, never the part read as a whole body --, its error naming @p why.
inline void
expect_cut(Outcome const &outcome, std::string const &why) {
    EXPECT_EQ(outcome.count, 1) << outcome.text();
    EXPECT_EQ(outcome.status, 502) << "a close-delimited response cut short was delivered as complete: " << outcome.text();
    EXPECT_NE(outcome.body, PIECE) << "the part of the body read before the cut was handed out as the whole body";
    EXPECT_NE(outcome.body.find(why), std::string::npos)
        << "the failure does not name what cut the response (\"" << why << "\"): " << outcome.text();
}

class CloseDelimitedPlain : public ::testing::TestWithParam<Client> {};

} // namespace http1_unclean_end_test

using http1_unclean_end_test::CloseDelimitedPlain;

TEST_P(CloseDelimitedPlain, DeliversTheBodyItsPeerEndedCleanly) {
    qb::io::async::init();
    Peer peer{false, End::clean};
    http1_unclean_end_test::expect_complete(fetch(GetParam(), peer));
}

TEST_P(CloseDelimitedPlain, FailsTheBodyAResetCut) {
    qb::io::async::init();
    Peer          peer{false, End::reset};
    Outcome const outcome = fetch(GetParam(), peer);
    ASSERT_TRUE(peer.client_read) << "the case proves nothing: the peer reset before the client had read its head";
    http1_unclean_end_test::expect_cut(outcome, http1_unclean_end_test::reset_error().message());
    EXPECT_NE(outcome.body.find("HTTP/1.1 response cut by a connection error"), std::string::npos)
        << "the head was read: the failure is the cut of a response, " << outcome.text();
    EXPECT_TRUE(peer.ended);
}

INSTANTIATE_TEST_SUITE_P(Http1UncleanEnd, CloseDelimitedPlain,
                         ::testing::Values(Client::persistent, Client::one_shot, Client::awaited, Client::redirected),
                         http1_unclean_end_test::param_name);

// ------------------------------------------------------------------------------------------------ the error named
// A failure that was a failure already names the error it came with (Huly QB-1284): a declared-length body a reset cut
// ("HTTP/1.1 response cut by a connection error: ...": the persistent client said "Connection lost", the one-shot verbs a
// bare 502), and a request a reset ended before any response ("Connection lost: ..." where both said nothing of it). The
// latter is also what a client meets where a reset destroys what it had not read yet -- Windows, measured by the Windows
// agent on the first composition: the 56 octets a peer wrote before its reset were dropped, recv() answered
// WSAECONNRESET, and the one-shot verbs answered a bare 502 --; the peer here writes nothing, the one shape every
// platform makes the same.
namespace http1_unclean_end_test {
class NamedError : public ::testing::TestWithParam<Client> {};
} // namespace http1_unclean_end_test

using http1_unclean_end_test::NamedError;

TEST_P(NamedError, ADeclaredLengthBodyAResetCutFailsNamingTheError) {
    qb::io::async::init();
    Peer          peer{false, End::reset, http1_unclean_end_test::DECLARED_HEAD};
    Outcome const outcome = fetch(GetParam(), peer);
    http1_unclean_end_test::expect_cut(outcome, http1_unclean_end_test::reset_error().message());
    EXPECT_NE(outcome.body.find("HTTP/1.1 response cut by a connection error"), std::string::npos) << outcome.text();
}

TEST_P(NamedError, ARequestAResetEndedBeforeAnyResponseFailsNamingTheError) {
    qb::io::async::init();
    Peer          peer{false, End::reset, "", ""};
    Outcome const outcome = fetch(GetParam(), peer);
    http1_unclean_end_test::expect_cut(outcome, http1_unclean_end_test::reset_error().message());
    EXPECT_NE(outcome.body.find("Connection lost: "), std::string::npos) << outcome.text();
}

#if QB_HAS_SSL
TEST_P(NamedError, ATlsRequestAResetEndedBeforeAnyResponseFailsNamingTheError) {
    ASSERT_TRUE(qb::http::test::certs_available());
    qb::io::async::init();
    Peer          peer{true, End::reset, "", ""};
    Outcome const outcome = fetch(GetParam(), peer);
    http1_unclean_end_test::expect_cut(outcome, http1_unclean_end_test::reset_error().message());
    EXPECT_NE(outcome.body.find("Connection lost: "), std::string::npos) << outcome.text();
}
#endif

INSTANTIATE_TEST_SUITE_P(Http1UncleanEnd, NamedError,
                         ::testing::Values(Client::persistent, Client::one_shot, Client::awaited, Client::redirected),
                         http1_unclean_end_test::param_name);

// ------------------------------------------------------------------------------------------------ the loop's kill
#if !defined(_WIN32) && defined(NDEBUG)
namespace http1_unclean_end_test {

/// Runs @p body on a thread of its own, whose loop is built on the poll backend (`QB_EV_BACKEND`): poll tells a
/// descriptor closed behind its watcher (POLLNVAL), and libev kills the watcher -- EV_ERROR, which qb-io ends the object
/// with, its error the descriptor's: EBADF. The default backends tell nothing for it (kqueue drops a closed
/// descriptor's filters, epoll its registration).
inline void
on_a_poll_loop(std::function<void()> const &body) {
    ASSERT_EQ(::setenv("QB_EV_BACKEND", "poll", 1), 0);
    std::thread thread([&body] {
        qb::io::async::init();
        ASSERT_EQ(qb::io::async::listener::current.backend(), static_cast<unsigned int>(EVBACKEND_POLL))
            << "the case needs the poll backend: " << qb::io::async::listener::current.backend();
        body();
    });
    thread.join();
    ASSERT_EQ(::unsetenv("QB_EV_BACKEND"), 0);
}

class CloseDelimitedKilled : public ::testing::TestWithParam<Client> {};

} // namespace http1_unclean_end_test

using http1_unclean_end_test::CloseDelimitedKilled;

TEST_P(CloseDelimitedKilled, FailsTheBodyTheLoopsKillCut) {
    const Client client = GetParam();
    http1_unclean_end_test::on_a_poll_loop([client] {
        Peer          peer{false, End::kill};
        Outcome const outcome = fetch(client, peer, true);
        http1_unclean_end_test::expect_cut(outcome, std::error_code(EBADF, std::system_category()).message());
    });
}

#if QB_HAS_SSL
// The loop's kill stays a cut over TLS with the truncation check given up: the opt-out relaxes the close_notify arm alone.
TEST_P(CloseDelimitedKilled, FailsATlsBodyTheLoopsKillCutOnceTheCheckIsGivenUp) {
    ASSERT_TRUE(qb::http::test::certs_available());
    const Client client = GetParam();
    http1_unclean_end_test::on_a_poll_loop([client] {
        Peer          peer{true, End::kill};
        Outcome const outcome = fetch(client, peer, true, true);
        http1_unclean_end_test::expect_cut(outcome, std::error_code(EBADF, std::system_category()).message());
    });
}
#endif

INSTANTIATE_TEST_SUITE_P(Http1UncleanEnd, CloseDelimitedKilled,
                         ::testing::Values(Client::persistent, Client::one_shot, Client::awaited, Client::redirected),
                         http1_unclean_end_test::param_name);
#endif

// ------------------------------------------------------------------------------------------------ over TLS
#if QB_HAS_SSL
TEST(Http1UncleanEnd, QbIoTellsATlsEndWithItsCloseNotifyAsACleanEnd) {
    ASSERT_TRUE(qb::http::test::certs_available());
    qb::io::async::init();
    Peer       peer{true, End::clean};
    Told const told = http1_unclean_end_test::probe<qb::io::transport::stcp>(peer);
    std::cout << "[   TOLD   ] TLS close_notify + FIN: " << told.text() << '\n';
    EXPECT_EQ(told.events, 1);
    EXPECT_EQ(told.octets, HEAD.size() + PIECE.size());
    EXPECT_EQ(told.reason, 0);
    EXPECT_FALSE(told.error) << told.text();
    EXPECT_EQ(told.alert_read, 1) << "the peer's close_notify was not read: " << told.text();
}

TEST(Http1UncleanEnd, QbIoTellsATlsEndWithoutItsCloseNotify) {
    ASSERT_TRUE(qb::http::test::certs_available());
    qb::io::async::init();
    Peer       peer{true, End::bare};
    Told const told = http1_unclean_end_test::probe<qb::io::transport::stcp>(peer);
    std::cout << "[   TOLD   ] TLS FIN without close_notify: " << told.text() << '\n';
    EXPECT_EQ(told.events, 1);
    EXPECT_EQ(told.octets, HEAD.size() + PIECE.size());
    EXPECT_EQ(told.reason, 0);
    EXPECT_EQ(told.alert_read, 0) << "a close_notify was read where the peer sent none: " << told.text();
}

TEST(Http1UncleanEnd, QbIoTellsATlsResetAsTheReadsError) {
    ASSERT_TRUE(qb::http::test::certs_available());
    qb::io::async::init();
    Peer       peer{true, End::reset};
    Told const told = http1_unclean_end_test::probe<qb::io::transport::stcp>(peer);
    std::cout << "[   TOLD   ] TLS reset: " << told.text() << '\n';
    EXPECT_EQ(told.events, 1);
    EXPECT_EQ(told.octets, HEAD.size() + PIECE.size());
    EXPECT_EQ(told.reason, 0);
    EXPECT_EQ(told.error, http1_unclean_end_test::reset_error()) << told.text();
}

#if !defined(_WIN32)
// POSIX alone: a reset there leaves what was received before it readable first -- the close_notify included --, where
// Windows drops what the application has not read yet.
TEST(Http1UncleanEnd, QbIoTellsATlsCloseNotifyThenAResetAsACleanEnd) {
    ASSERT_TRUE(qb::http::test::certs_available());
    qb::io::async::init();
    Peer       peer{true, End::notify_then_reset};
    Told const told = http1_unclean_end_test::probe<qb::io::transport::stcp>(peer);
    std::cout << "[   TOLD   ] TLS close_notify then reset: " << told.text() << '\n';
    EXPECT_EQ(told.events, 1);
    EXPECT_EQ(told.octets, HEAD.size() + PIECE.size());
    EXPECT_EQ(told.reason, 0);
    EXPECT_FALSE(told.error) << "the alert was read first: the reset after it went unread -- " << told.text();
    EXPECT_EQ(told.alert_read, 1) << told.text();
}
#endif

namespace http1_unclean_end_test {
class CloseDelimitedTls : public ::testing::TestWithParam<Client> {};
} // namespace http1_unclean_end_test

using http1_unclean_end_test::CloseDelimitedTls;

TEST_P(CloseDelimitedTls, DeliversTheBodyItsPeerEndedWithItsCloseNotify) {
    ASSERT_TRUE(qb::http::test::certs_available());
    qb::io::async::init();
    Peer peer{true, End::clean};
    http1_unclean_end_test::expect_complete(fetch(GetParam(), peer));
}

TEST_P(CloseDelimitedTls, FailsTheBodyAnEndWithoutCloseNotifyCut) {
    ASSERT_TRUE(qb::http::test::certs_available());
    qb::io::async::init();
    Peer peer{true, End::bare};
    http1_unclean_end_test::expect_cut(fetch(GetParam(), peer), "close_notify");
    EXPECT_TRUE(peer.ended);
}

// The cut's 502 is the client's alone: the connection its peer ended is closed as before -- a FIN, never a reset, and no
// close_notify that would call the cut stream whole. The linger of zero the clients set for a cut is not read for a
// connection its peer ended (qb-io's end_transport()). What the TLS stream carries before the FIN is OpenSSL's own: the
// fatal alert its read writes when it meets the unexpected EOF (measured: "decode error", 9dcd22a and this fix alike).
TEST_P(CloseDelimitedTls, FailsTheBodyAnEndWithoutCloseNotifyCutAndEndsItsSideWithAFin) {
    ASSERT_TRUE(qb::http::test::certs_available());
    qb::io::async::init();
    Peer peer{true, End::bare_half};
    http1_unclean_end_test::expect_cut(fetch(GetParam(), peer), "close_notify");
    ASSERT_TRUE(http1_unclean_end_test::pump_until([&] { return peer.ended.load(); })) << "the peer never read the client's end";
    std::cout << "[   PEER   ] the client's end after the cut: TLS " << peer.tls_after << ", then " << peer.after << " (" << peer.after_octets
              << " raw octets after the TLS end)\n";
    EXPECT_NE(peer.tls_after, "close_notify") << "the client called the stream its peer cut whole";
    EXPECT_NE(peer.tls_after, "none") << "the peer read no end of the client's TLS stream";
    EXPECT_EQ(peer.after, "fin") << "the client did not end the connection with a FIN";
    EXPECT_EQ(peer.after_octets, 0u) << "the client wrote into the connection after its TLS end";
}

#if !defined(_WIN32)
// The close_notify was read before the reset that follows it: the body is whole (RFC 9112 §9.8), the reset unread.
// POSIX alone, as QbIoTellsATlsCloseNotifyThenAResetAsACleanEnd.
TEST_P(CloseDelimitedTls, DeliversTheBodyItsPeerEndedWithItsCloseNotifyThenAReset) {
    ASSERT_TRUE(qb::http::test::certs_available());
    qb::io::async::init();
    Peer peer{true, End::notify_then_reset};
    http1_unclean_end_test::expect_complete(fetch(GetParam(), peer));
}
#endif

TEST_P(CloseDelimitedTls, FailsTheBodyAResetCut) {
    ASSERT_TRUE(qb::http::test::certs_available());
    qb::io::async::init();
    Peer          peer{true, End::reset};
    Outcome const outcome = fetch(GetParam(), peer);
    ASSERT_TRUE(peer.client_read) << "the case proves nothing: the peer reset before the client had read its head";
    http1_unclean_end_test::expect_cut(outcome, http1_unclean_end_test::reset_error().message());
    EXPECT_NE(outcome.body.find("HTTP/1.1 response cut by a connection error"), std::string::npos)
        << "the head was read: the failure is the cut of a response, " << outcome.text();
    EXPECT_TRUE(peer.ended);
}

// The opt-out (`ignore_tls_truncation`, off by default) gives up the close_notify arm ALONE (Huly QB-1284): a TLS end
// without the alert ends the body as a FIN does; a reset still cuts it.
TEST_P(CloseDelimitedTls, DeliversTheBodyAnEndWithoutCloseNotifyEndedOnceTheCheckIsGivenUp) {
    ASSERT_TRUE(qb::http::test::certs_available());
    qb::io::async::init();
    Peer peer{true, End::bare};
    http1_unclean_end_test::expect_complete(fetch(GetParam(), peer, false, true));
}

TEST_P(CloseDelimitedTls, StillFailsTheBodyAResetCutOnceTheCheckIsGivenUp) {
    ASSERT_TRUE(qb::http::test::certs_available());
    qb::io::async::init();
    Peer peer{true, End::reset};
    http1_unclean_end_test::expect_cut(fetch(GetParam(), peer, false, true), http1_unclean_end_test::reset_error().message());
}

INSTANTIATE_TEST_SUITE_P(Http1UncleanEnd, CloseDelimitedTls,
                         ::testing::Values(Client::persistent, Client::one_shot, Client::awaited, Client::redirected),
                         http1_unclean_end_test::param_name);
#endif // QB_HAS_SSL

// ------------------------------------------------------------------------------------------------ the server
namespace http1_unclean_end_test {

class LastResponseServer;

/// Records the reason its connection ended with, as the application is told it.
class LastResponseSession : public qb::http::use<LastResponseSession>::session<LastResponseServer> {
public:
    explicit LastResponseSession(LastResponseServer &server);
    void on(qb::http::event::disconnected &&event);
};

/// Answers `/large` with a body far past what the sockets between it and its peer hold, `/small` with two octets -- each
/// `Connection: close`: the session's last response, which it closes after (`close_after_response()`).
class LastResponseServer : public qb::http::use<LastResponseServer>::server<LastResponseSession> {
public:
    std::atomic<int>          reason{-1}; ///< what the session was told
    std::atomic<int>          told{0};
    std::atomic<long long>    pending{-1}; ///< what the session still had queued when it was told (`out().size()`)
    std::atomic<unsigned int> backend{0};  ///< the backend of the loop the server runs on (its thread's)

    LastResponseServer() {
        backend = qb::io::async::listener::current.backend();
        router().get("/large", [](auto ctx) {
            // A send buffer far smaller than the body: the kernel cannot take the response whole before the peer's reset,
            // on any platform (Windows grows a loopback socket's buffers by itself, and took 32 MiB at once).
            static_cast<void>(ctx->session()->transport().set_optval(SOL_SOCKET, SO_SNDBUF, 16 * 1024));
            ctx->response().status() = qb::http::status::OK;
            ctx->response().body()   = std::string(std::size_t{32} << 20, 'x');
            ctx->response().set_header("Connection", "close");
            ctx->complete();
        });
        router().get("/small", [](auto ctx) {
            ctx->response().status() = qb::http::status::OK;
            ctx->response().body()   = "ok";
            ctx->response().set_header("Connection", "close");
            ctx->complete();
        });
    }
};

inline LastResponseSession::LastResponseSession(LastResponseServer &server)
    : session(server) {}

inline void
LastResponseSession::on(qb::http::event::disconnected &&event) {
    server().reason  = event.reason;
    server().pending = static_cast<long long>(this->out().size());
    ++server().told;
}

/// What the raw client read before it reset the connection, and what the session was told.
struct AfterReset {
    std::size_t read    = 0;     ///< the octets of the response it read
    bool        eof     = false; ///< it read the server's end of the connection first
    int         reason  = -1;    ///< the reason the session was told
    int         told    = 0;
    long long   pending = -1; ///< what the session still had queued then: the response was not all written
};

/// A raw client asks @p path, reads @p at_least octets or up to the server's end of the connection, then resets it (a close
/// with a linger of zero and no shutdown first).
inline AfterReset
reset_after(std::string const &path, std::size_t const at_least) {
    AfterReset                                       after;
    qb::http::test::ServerThread<LastResponseServer> server([](LastResponseServer &srv) {
        if (srv.transport().listen_v4(0, "127.0.0.1") != 0)
            return false;
        srv.start();
        return true;
    });
    EXPECT_TRUE(server.ready());
    qb::io::tcp::socket raw;
    EXPECT_EQ(raw.init(), 0);
    static_cast<void>(raw.set_optval(SOL_SOCKET, SO_RCVBUF, 16 * 1024)); // before the connect: the window it advertises
    EXPECT_EQ(raw.connect_v4("127.0.0.1", server.port()), 0);
    static_cast<void>(raw.set_nonblocking(true));
    const std::string request  = "GET " + path + " HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    const auto        deadline = steady::now() + 10s;
    for (std::size_t sent = 0; sent < request.size() && steady::now() < deadline;) {
        const int n = raw.write(request.data() + sent, request.size() - sent);
        if (n > 0)
            sent += static_cast<std::size_t>(n);
        else
            std::this_thread::sleep_for(1ms);
    }
    while (after.read < at_least && steady::now() < deadline) {
        char      buffer[4096];
        const int n = raw.read(buffer, sizeof(buffer));
        if (n > 0) {
            after.read += static_cast<std::size_t>(n);
        } else if (n < 0 && !qb::io::socket::not_recv_error(qb::io::socket::get_last_errno())) {
            after.eof = true; // the server's end (an EOF reads as -1 with no error)
            break;
        } else {
            std::this_thread::sleep_for(1ms);
        }
    }
    struct linger hard{};
    hard.l_onoff  = 1;
    hard.l_linger = 0;
    static_cast<void>(raw.set_optval(SOL_SOCKET, SO_LINGER, hard));
    raw.close(QB_SD_NONE);
    auto &srv = server.server();
    while (srv.told == 0 && steady::now() < deadline)
        std::this_thread::sleep_for(1ms);
    after.reason  = srv.reason;
    after.told    = srv.told;
    after.pending = srv.pending;
    return after;
}

} // namespace http1_unclean_end_test

TEST(Http1UncleanEnd, ASessionWhosePeerResetsUnderTheDeliveryOfItsLastResponseIsNotToldItWasTransmitted) {
    const auto after = http1_unclean_end_test::reset_after("/large", 4096);
    std::cout << "[   TOLD   ] reset under the delivery: " << after.read << " octets read, reason " << after.reason << '\n';
    ASSERT_GE(after.read, 4096u) << "the case proves nothing: the response never began";
    ASSERT_FALSE(after.eof) << "the case proves nothing: the server delivered its 32 MiB response whole";
    ASSERT_EQ(after.told, 1);
    ASSERT_GT(after.pending, 0) << "the case proves nothing: the kernel took the whole response before the reset -- it was written";
    EXPECT_NE(after.reason, static_cast<int>(qb::http::DisconnectedReason::ResponseTransmitted))
        << "a response the peer's reset cut under its delivery was told as transmitted";
}

TEST(Http1UncleanEnd, ASessionWhosePeerResetsAfterReadingItsLastResponseIsToldItWasTransmitted) {
    const auto after = http1_unclean_end_test::reset_after("/small", std::size_t{1} << 20);
    std::cout << "[   TOLD   ] reset after the delivery: " << after.read << " octets read, reason " << after.reason << '\n';
    ASSERT_TRUE(after.eof) << "the case proves nothing: the client never read the server's end";
    EXPECT_EQ(after.told, 1);
    EXPECT_EQ(after.reason, static_cast<int>(qb::http::DisconnectedReason::ResponseTransmitted))
        << "a response delivered whole, its peer's reset after it, was not told as transmitted";
}

#if !defined(_WIN32) && defined(NDEBUG)
namespace http1_unclean_end_test {

/// What the session was told when its loop killed its connection during the lingering close that follows its last
/// response, written whole: the client read it to the server's end, then the test closed the session's descriptor
/// behind it -- on a server loop built on the poll backend, which tells it (POLLNVAL) and kills the watcher: EBADF.
struct KilledWhileLingering {
    bool         eof     = false; ///< the client read the server's end: the response was written whole
    unsigned int backend = 0;
    int          closed  = -1; ///< the session's descriptor, closed behind it
    int          reason  = -1;
    int          told    = 0;
    long long    ms      = -1; ///< from the close to the session's end
};

inline KilledWhileLingering
kill_while_lingering() {
    KilledWhileLingering killed;
    EXPECT_EQ(::setenv("QB_EV_BACKEND", "poll", 1), 0); // read once, by the server thread's loop as it is built
    qb::http::test::ServerThread<LastResponseServer> server([](LastResponseServer &srv) {
        if (srv.transport().listen_v4(0, "127.0.0.1") != 0)
            return false;
        srv.start();
        return true;
    });
    EXPECT_EQ(::unsetenv("QB_EV_BACKEND"), 0);
    EXPECT_TRUE(server.ready());
    auto &srv      = server.server();
    killed.backend = srv.backend;
    qb::io::tcp::socket raw;
    EXPECT_EQ(raw.connect_v4("127.0.0.1", server.port()), 0);
    static_cast<void>(raw.set_nonblocking(true));
    const std::string request  = "GET /small HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    const auto        deadline = steady::now() + 10s;
    static_cast<void>(raw.write(request.data(), request.size()));
    while (!killed.eof && steady::now() < deadline) {
        char      buffer[4096];
        const int n = raw.read(buffer, sizeof(buffer));
        if (n < 0 && !qb::io::socket::not_recv_error(qb::io::socket::get_last_errno()))
            killed.eof = true; // the server's end: its sending side shut down, the session lingers for this client's
        else if (n <= 0)
            std::this_thread::sleep_for(1ms);
    }
    const auto mine = raw.local_endpoint().port();
    for (int fd = 3; fd < 4096 && killed.closed < 0; ++fd) {
        if (qb::io::socket::local_endpoint(static_cast<::socket_type>(fd)).port() == server.port()
            && qb::io::socket::peer_endpoint(static_cast<::socket_type>(fd)).port() == mine)
            killed.closed = fd;
    }
    const auto closed_at = steady::now();
    if (killed.closed >= 0 && killed.eof && srv.told == 0)
        ::close(killed.closed); // nothing on this thread opens a descriptor until the session's end
    while (srv.told == 0 && steady::now() < deadline)
        std::this_thread::sleep_for(1ms);
    killed.ms     = std::chrono::duration_cast<std::chrono::milliseconds>(steady::now() - closed_at).count();
    killed.reason = srv.reason;
    killed.told   = srv.told;
    raw.close();
    return killed;
}

} // namespace http1_unclean_end_test

// The other side of the drain's rule: an error that ends the connection once the response is all written keeps
// ResponseTransmitted -- the loop's kill during the lingering close that follows it (EBADF, an error the session's own
// loop tells; a reset there is read as the peer's end, with no error). Release on POSIX alone, as the kill cases above.
TEST(Http1UncleanEnd, ASessionWhoseLoopKillsItsConnectionAfterItsLastResponseWasWrittenIsToldItWasTransmitted) {
    const auto killed = http1_unclean_end_test::kill_while_lingering();
    std::cout << "[   TOLD   ] killed while lingering: descriptor " << killed.closed << ", reason " << killed.reason << " after " << killed.ms
              << " ms\n";
    ASSERT_EQ(killed.backend, static_cast<unsigned int>(EVBACKEND_POLL)) << "the case needs the server's loop on poll";
    ASSERT_TRUE(killed.eof) << "the case proves nothing: the client never read the server's end";
    ASSERT_GE(killed.closed, 0) << "the session's descriptor was not found";
    ASSERT_EQ(killed.told, 1);
    ASSERT_LT(killed.ms, 1000) << "the session ended at its linger's bound, not by the kill: the case proves nothing";
    EXPECT_EQ(killed.reason, static_cast<int>(qb::http::DisconnectedReason::ResponseTransmitted))
        << "a response written whole was not told as transmitted when the loop killed its connection after it";
}
#endif

// ------------------------------------------------------------------------------------------------ the server's event
// `qb::http::event::disconnected` carries the error the connection ended with (Huly QB-1284): reason 0 is
// `DisconnectedReason::ByUser` and also the peer's end, and `error_code` tells a reset from a clean end. What a session
// is told for a peer's FIN, a peer's reset, and the application's own disconnect().
namespace http1_unclean_end_test {

class TellingServer;

/// Records the reason and the error its connection ended with, as the application is told them.
class TellingSession : public qb::http::use<TellingSession>::session<TellingServer> {
public:
    explicit TellingSession(TellingServer &server);
    void on(qb::http::event::disconnected &&event);
};

class TellingServer : public qb::http::use<TellingServer>::server<TellingSession> {
public:
    std::atomic<int> reason{-99};
    std::atomic<int> error{-99}; ///< the event's error_code.value()
    std::atomic<int> told{0};

    TellingServer() {
        router().get("/ping", [](auto ctx) {
            ctx->response().status() = qb::http::status::OK;
            ctx->response().body()   = "pong";
            ctx->complete();
        });
        router().get("/disconnect", [](auto ctx) {
            auto session = ctx->session();
            ctx->suppress_response();
            session->disconnect();
        });
        router().get("/disconnect-by-user", [](auto ctx) {
            auto session = ctx->session();
            ctx->suppress_response();
            session->disconnect(qb::http::DisconnectedReason::ByUser);
        });
    }
};

inline TellingSession::TellingSession(TellingServer &server)
    : session(server) {}

inline void
TellingSession::on(qb::http::event::disconnected &&event) {
    server().reason = event.reason;
    server().error  = event.error_code.value();
    ++server().told;
}

/// How the connection ends once the session served a request (the session is live and idle).
enum class Ending { fin, reset, disconnect, disconnect_by_user };

struct SessionTold {
    int reason = -99;
    int error  = -99;
    int told   = 0;
};

/// Writes @p bytes whole on the non-blocking @p socket, under @p deadline.
inline void
write_all(qb::io::tcp::socket &socket, std::string_view bytes, steady::time_point deadline) {
    for (std::size_t sent = 0; sent < bytes.size() && steady::now() < deadline;) {
        const int n = socket.write(bytes.data() + sent, bytes.size() - sent);
        if (n > 0)
            sent += static_cast<std::size_t>(n);
        else
            std::this_thread::sleep_for(1ms);
    }
}

inline SessionTold
session_told(Ending const how) {
    SessionTold                                 told;
    qb::http::test::ServerThread<TellingServer> server([](TellingServer &srv) {
        if (srv.transport().listen_v4(0, "127.0.0.1") != 0)
            return false;
        srv.start();
        return true;
    });
    EXPECT_TRUE(server.ready());
    qb::io::tcp::socket raw;
    EXPECT_EQ(raw.connect_v4("127.0.0.1", server.port()), 0);
    static_cast<void>(raw.set_nonblocking(true));
    const auto deadline = steady::now() + 10s;
    write_all(raw, "GET /ping HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", deadline);
    for (std::string in; in.find("pong") == std::string::npos && steady::now() < deadline;) {
        char      buffer[512];
        const int n = raw.read(buffer, sizeof(buffer));
        if (n > 0)
            in.append(buffer, static_cast<std::size_t>(n));
        else
            std::this_thread::sleep_for(1ms);
    }
    switch (how) {
        case Ending::fin:
            static_cast<void>(raw.disconnect());
            break;
        case Ending::reset: {
            struct linger hard{};
            hard.l_onoff  = 1;
            hard.l_linger = 0;
            static_cast<void>(raw.set_optval(SOL_SOCKET, SO_LINGER, hard));
            raw.close(QB_SD_NONE);
            break;
        }
        case Ending::disconnect:
            write_all(raw, "GET /disconnect HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", deadline);
            break;
        case Ending::disconnect_by_user:
            write_all(raw, "GET /disconnect-by-user HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", deadline);
            break;
    }
    auto &srv = server.server();
    while (srv.told == 0 && steady::now() < deadline)
        std::this_thread::sleep_for(1ms);
    told.reason = srv.reason;
    told.error  = srv.error;
    told.told   = srv.told;
    raw.close();
    return told;
}

} // namespace http1_unclean_end_test

TEST(Http1UncleanEnd, ASessionIsToldAPeersFinAsReasonZeroWithNoError) {
    const auto told = http1_unclean_end_test::session_told(http1_unclean_end_test::Ending::fin);
    std::cout << "[   TOLD   ] the peer's FIN: reason " << told.reason << ", error " << told.error << '\n';
    EXPECT_EQ(told.told, 1);
    EXPECT_EQ(told.reason, 0);
    EXPECT_EQ(told.error, 0) << "a clean end was told with an error";
}

TEST(Http1UncleanEnd, ASessionIsToldAPeersResetWithItsError) {
    const auto told = http1_unclean_end_test::session_told(http1_unclean_end_test::Ending::reset);
    std::cout << "[   TOLD   ] the peer's reset: reason " << told.reason << ", error " << told.error << '\n';
    EXPECT_EQ(told.told, 1);
    EXPECT_EQ(told.reason, 0) << "a reset is the peer's end";
    EXPECT_EQ(told.error, http1_unclean_end_test::reset_error().value()) << "the session was not told the reset's error";
}

// What the application's own disconnect() is told: qb-io's reason 1, user_initiated -- which is also
// `DisconnectedReason::ByTimeout`'s value --, whether it passes none or `DisconnectedReason::ByUser` (0, which qb-io
// reads as "no reason" and replaces); no error either way.
TEST(Http1UncleanEnd, ASessionIsToldTheApplicationsDisconnectWithNoError) {
    const auto plain   = http1_unclean_end_test::session_told(http1_unclean_end_test::Ending::disconnect);
    const auto by_user = http1_unclean_end_test::session_told(http1_unclean_end_test::Ending::disconnect_by_user);
    std::cout << "[   TOLD   ] disconnect(): reason " << plain.reason << ", error " << plain.error << "; disconnect(ByUser): reason "
              << by_user.reason << ", error " << by_user.error << '\n';
    EXPECT_EQ(plain.told, 1);
    EXPECT_EQ(plain.reason, static_cast<int>(qb::io::async::event::disconnect_reason::user_initiated));
    EXPECT_EQ(plain.error, 0);
    EXPECT_EQ(by_user.told, 1);
    // qb-io's disconnect() turns a reason of 0 into user_initiated (io.h): ByUser is never told for the application's
    // own end, only for the peer's (measured).
    EXPECT_EQ(by_user.reason, static_cast<int>(qb::io::async::event::disconnect_reason::user_initiated));
    EXPECT_EQ(by_user.error, 0) << "the application's own end was told with an error";
}

#ifdef QB_WITH_LOGGING
namespace http1_unclean_end_test {

class QuietServer;

/// A session with no handler of `qb::http::event::disconnected`: the base logs its end (INFO). It counts its own
/// destruction on its server, which follows that line.
class QuietSession : public qb::http::use<QuietSession>::session<QuietServer> {
public:
    explicit QuietSession(QuietServer &server);
    ~QuietSession();

private:
    QuietServer &_owner;
};

class QuietServer : public qb::http::use<QuietServer>::server<QuietSession> {
public:
    std::atomic<int> destroyed{0};

    QuietServer() {
        router().get("/ping", [](auto ctx) {
            ctx->response().status() = qb::http::status::OK;
            ctx->response().body()   = "pong";
            ctx->complete();
        });
    }
};

inline QuietSession::QuietSession(QuietServer &server)
    : session(server)
    , _owner(server) {}

inline QuietSession::~QuietSession() {
    ++_owner.destroyed;
}

/// The current threshold of the process's log: the lowest level it writes.
[[nodiscard]] inline qb::io::log::Level
log_level() {
    for (const auto level : {qb::io::log::Level::DEBUG, qb::io::log::Level::VERBOSE, qb::io::log::Level::INFO, qb::io::log::Level::WARN})
        if (nanolog::is_logged(level))
            return level;
    return qb::io::log::Level::CRIT;
}

/// What the process logged while @p body ran, INFO lines included: a log of its own (the capture of
/// http2-server-goaway.cpp), then the process's own file and threshold again.
[[nodiscard]] inline std::string
log_of(const std::function<void()> &body) {
    const auto      dir = std::filesystem::temp_directory_path() / ("qbm-http-h1-unclean-" + std::to_string(std::random_device{}()));
    std::error_code ec;
    EXPECT_TRUE(std::filesystem::create_directory(dir, ec)) << ec.message();
    const auto base  = dir / "capture";
    const auto level = log_level();
    qb::io::log::init(base.string(), 64);
    qb::io::log::setLevel(qb::io::log::Level::INFO);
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

/// The default log line of a session whose peer ended its connection, after a request it served.
[[nodiscard]] inline std::string
default_line_for(Ending const how) {
    const auto log = log_of([how] {
        qb::http::test::ServerThread<QuietServer> server([](QuietServer &srv) {
            if (srv.transport().listen_v4(0, "127.0.0.1") != 0)
                return false;
            srv.start();
            return true;
        });
        ASSERT_TRUE(server.ready());
        qb::io::tcp::socket raw;
        ASSERT_EQ(raw.connect_v4("127.0.0.1", server.port()), 0);
        static_cast<void>(raw.set_nonblocking(true));
        const auto deadline = steady::now() + 10s;
        write_all(raw, "GET /ping HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", deadline);
        for (std::string in; in.find("pong") == std::string::npos && steady::now() < deadline;) {
            char      buffer[512];
            const int n = raw.read(buffer, sizeof(buffer));
            if (n > 0)
                in.append(buffer, static_cast<std::size_t>(n));
            else
                std::this_thread::sleep_for(1ms);
        }
        if (how == Ending::reset) {
            struct linger hard{};
            hard.l_onoff  = 1;
            hard.l_linger = 0;
            static_cast<void>(raw.set_optval(SOL_SOCKET, SO_LINGER, hard));
            raw.close(QB_SD_NONE);
        } else {
            static_cast<void>(raw.disconnect());
        }
        // The session's end is logged on the server's thread: its destruction follows the line.
        while (server.server().destroyed == 0 && steady::now() < deadline)
            std::this_thread::sleep_for(1ms);
    });
    const auto at  = log.find("HTTP/1.1 session disconnected");
    return at == std::string::npos ? std::string{} : log.substr(at, log.find('\n', at) - at);
}

} // namespace http1_unclean_end_test

TEST(Http1UncleanEnd, ASessionsDefaultLogLineTellsAResetByItsErrorAndNotAsByUser) {
    const auto reset = http1_unclean_end_test::default_line_for(http1_unclean_end_test::Ending::reset);
    const auto fin   = http1_unclean_end_test::default_line_for(http1_unclean_end_test::Ending::fin);
    std::cout << "[  LOGGED  ] reset: \"" << reset << "\"; FIN: \"" << fin << "\"\n";
    EXPECT_NE(reset.find("-> connection error: " + http1_unclean_end_test::reset_error().message()), std::string::npos)
        << "the line for a reset does not name its error: " << reset;
    EXPECT_EQ(reset.find("by user"), std::string::npos) << reset;
    EXPECT_NE(fin.find("-> by user, or by the peer"), std::string::npos) << fin;
}
#endif
