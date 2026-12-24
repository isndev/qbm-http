/**
 * @file qbm/http/tests/system/http1/http1-unclean-end.cpp
 * @brief HTTP/1.1 reads how its connection ended: a reset, the loop's kill or a TLS close with no close_notify is no
 *        clean end, and concludes nothing a clean end would (Huly QB-1284).
 *
 * qb-io ends an object with `event::disconnected{reason, error_code}`, and reason 0 is the peer's end -- a FIN, and also
 * a read that failed (a reset: ECONNRESET), a write the socket refused and a watcher its loop killed (EBADF), each with
 * its error; a TLS stream whose peer closed it without its `close_notify` ends with reason 0 and qb-io's
 * `qb::io::ssl::error::stream_truncated`, OpenSSL's reason its message. Two conclusions were drawn from the reason alone.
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
 * small enough that it cannot be -- under Windows, where one send takes a response whole, the last of three pipelined
 * responses its peer reads none of -- and asserts the session still had output queued. What the session's event carries
 * (`error_code`) for a peer's FIN, a peer's reset and the application's disconnect(), and its default log line.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include <qb/io/async.h>
#include <qb/io/async/coroutine.h>
#include <qb/io/async/tcp/connector.h>
#include <qb/io/protocol/text.h>
#include <qb/io/system/sys__socket.h>
#include <qb/io/tcp/listener.h>
#include <qb/io/tcp/socket.h>
#include <qb/io/tcp/ssl/error.h>
#include <qbm/http/http.h>
#include <qbm/http/redirect.h>

#include "../../shared/loopback_server.h"

#if !defined(_WIN32)
#include <netinet/in.h>
#include <netinet/tcp.h> // TCP_INFO (Linux), TCP_CONNECTION_INFO (macOS)
#include <sys/ioctl.h>   // FIONREAD
#include <sys/socket.h>
#endif
#if defined(__APPLE__)
#include <netinet/tcp_fsm.h> // TCPS_CLOSED
#endif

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
    /// an RST once the octets reached the client's socket, before the client read any: what Windows drops
    reset_unread,
    /// in clear, a FIN, then an RST once the client answered: the end of stream was read first
    fin_then_reset_after_eof,
    /// in clear, a FIN, then an RST once the octets reached the client's socket, before the client read any
    fin_then_reset_unread,
    /// none: the peer holds the connection until the test is done -- the client ends it
    hold,
    /// over TLS, a FATAL alert of the session -- its OpenSSL made to refuse a record --, then a FIN: no close_notify
    fatal_alert,
    /// over TLS, octets that are no record of the session, then a FIN: the client's OpenSSL refuses them
    refused_record,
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
        case End::reset_unread:
            return "reset_unread";
        case End::fin_then_reset_after_eof:
            return "fin_then_reset_after_eof";
        case End::fin_then_reset_unread:
            return "fin_then_reset_unread";
        case End::hold:
            return "hold";
        case End::fatal_alert:
            return "fatal_alert";
        case End::refused_record:
            return "refused_record";
    }
    return "?";
}

/**
 * @brief What the case observes of the client before the peer ends the connection -- its premise. The test drives the
 *        client's loop one pass at a time (`Driver`), so between two passes the client reads nothing: what its socket
 *        holds then is what the kernel received and the client did not read.
 */
enum class Premise {
    none,     ///< nothing: the peer ends at once (a FIN, a TLS end, or no octet written before its reset)
    drained,  ///< the octets seen in the client's socket, then seen gone across one pass: the client read them all
    unread,   ///< the octets seen in the client's socket, then the reset seen there, no pass between: none was read
    answered, ///< the client answered first (its end of stream read: the body complete)
};

#if QB_HAS_SSL
/// OpenSSL's own reason for a TLS end without close_notify -- what qb-io's message carries -- in the wording of the OpenSSL
/// the test runs with (it differs between versions for other ends: never a literal).
[[nodiscard]] inline std::string
unexpected_eof_reason() {
    const char *const text = ERR_reason_error_string(ERR_PACK(ERR_LIB_SSL, 0, SSL_R_UNEXPECTED_EOF_WHILE_READING));
    return text ? text : "unexpected eof while reading";
}

#endif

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
    /// @p max_tls: the highest TLS version the peer accepts (`TLS1_2_VERSION`), 0 for its context's own.
    Peer(bool const tls, End const end, std::string_view const head = HEAD, std::string_view const piece = PIECE, int const max_tls = 0)
        : _tls(tls)
        , _end(end)
        , _response(std::string(head) + std::string(piece)) {
        if (_tls) {
#if QB_HAS_SSL
            auto context = qb::io::ssl::Context::server(qb::http::test::ssl_cert_path(), qb::http::test::ssl_key_path());
            if (max_tls != 0 && SSL_CTX_set_max_proto_version(context.native(), max_tls) != 1)
                throw std::runtime_error("peer: TLS version cap refused");
            _tls_listener.init(context);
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
    std::atomic<bool>          written{false};      ///< HEAD and PIECE were written whole
    std::atomic<bool>          ended{false};        ///< the connection was ended as told
    std::atomic<std::uint16_t> client_port{0};      ///< the client's own port on the connection
    std::atomic<bool>          release{false};      ///< the test is done: a held connection ends
    std::atomic<bool>          request_read{false}; ///< the client's request header section was read whole
    std::atomic<bool>          may_write{false};    ///< the test holds the client's loop: the peer may write
    std::atomic<std::size_t>   wire_octets{0};      ///< the octets the response took on the wire (TLS: its records)
    std::atomic<bool>          go_end{false};       ///< the premise was observed: the peer may end
    std::atomic<bool>          gave_up{false};      ///< the premise cannot be observed: the peer ends at once

    /// What the case observes before the peer's end (`Premise`): nothing when the peer writes nothing before its reset.
    [[nodiscard]] Premise
    premise() const noexcept {
        if (_response.empty())
            return Premise::none;
        switch (_end) {
            case End::reset:
            case End::notify_then_reset:
            case End::kill:
                return Premise::drained;
            case End::reset_unread:
            case End::fin_then_reset_unread:
                return Premise::unread;
            case End::fin_then_reset_after_eof:
                return Premise::answered;
            default:
                return Premise::none;
        }
    }

    /// How the peer ends the connection: under Windows the driver observes a reset that follows the peer's FIN at the
    /// peer, not at the client's socket (`Driver::advance()`).
    [[nodiscard]] End
    end() const noexcept {
        return _end;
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
            // No session ticket after the handshake: the response's records are then the only octets the client has
            // not read once it sent its request, and the test counts them (`wire_octets`).
            if (socket.ssl_handle())
                static_cast<void>(SSL_set_num_tickets(socket.ssl_handle(), 0));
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
        request_read     = true;
        const auto holds = premise() == Premise::drained || premise() == Premise::unread;
        while (holds && !may_write && !gave_up && !release && steady::now() < deadline)
            std::this_thread::sleep_for(1ms); // the test, which holds the client's loop before the peer writes
        const auto         wire_before = wire_written(socket);
        const std::string &response    = _response;
        std::size_t        sent        = 0;
        while (sent < response.size() && !release && steady::now() < deadline) {
            const int n = socket.write(response.data() + sent, response.size() - sent);
            if (n > 0)
                sent += static_cast<std::size_t>(n);
            else
                std::this_thread::sleep_for(1ms);
        }
        wire_octets = wire_before == npos ? sent : wire_written(socket) - wire_before;
        written     = sent == response.size();
        if (_end == End::fin_then_reset_after_eof || _end == End::fin_then_reset_unread)
            static_cast<void>(::shutdown(socket.native_handle(), QB_SD_SEND)); // the FIN, every octet before it
        const auto waits = premise() != Premise::none && _end != End::kill;
        while (waits && !go_end && !gave_up && !release && steady::now() < deadline)
            std::this_thread::sleep_for(1ms); // the test, until it observed the premise
        switch (_end) {
            case End::clean:
                static_cast<void>(socket.disconnect()); // over TLS its close_notify first, then the FIN
                break;
            case End::bare:
                if constexpr (requires { socket.quiet_shutdown(); })
                    socket.quiet_shutdown(); // no close_notify, now or from the disconnect
                static_cast<void>(socket.disconnect());
                break;
            case End::reset:
            case End::reset_unread:
            case End::fin_then_reset_after_eof:
            case End::fin_then_reset_unread: {
                struct linger hard{};
                hard.l_onoff  = 1;
                hard.l_linger = 0;
                static_cast<void>(socket.set_optval(SOL_SOCKET, SO_LINGER, hard));
                socket.close(QB_SD_NONE); // no shutdown first: an RST alone
                break;
            }
            case End::kill:
            case End::hold:
                while (!release && steady::now() < deadline)
                    std::this_thread::sleep_for(1ms);
                static_cast<void>(socket.disconnect());
                break;
            case End::fatal_alert:
#if QB_HAS_SSL
                if constexpr (requires { socket.ssl_handle(); }) {
                    // A record no key of this session wrote, read from memory in place of the socket: the peer's OpenSSL
                    // refuses it and writes the FATAL alert the refusal calls for to the socket -- an alert of this
                    // session, as a TLS server sends one when it aborts. No close_notify follows (Huly QB-1284).
                    static unsigned char forged[5 + 32];
                    std::fill(std::begin(forged), std::end(forged), static_cast<unsigned char>(0xAA));
                    forged[0]      = 0x17; // application data, TLS 1.2 framing, 32 octets
                    forged[1]      = 0x03;
                    forged[2]      = 0x03;
                    forged[3]      = 0x00;
                    forged[4]      = 0x20;
                    SSL *const ssl = socket.ssl_handle();
                    SSL_set0_rbio(ssl, BIO_new_mem_buf(forged, static_cast<int>(sizeof(forged))));
                    char octet = 0;
                    ERR_clear_error();
                    static_cast<void>(SSL_read(ssl, &octet, 1));
                    ERR_clear_error();
                }
#endif
                static_cast<void>(::shutdown(socket.native_handle(), QB_SD_SEND)); // the FIN
                read_the_clients_end(socket.native_handle(), deadline);
                break;
            case End::refused_record: {
                unsigned char forged[5 + 32]; // no record of the session: the client's OpenSSL cannot decrypt it
                std::fill(std::begin(forged), std::end(forged), static_cast<unsigned char>(0x55));
                forged[0] = 0x17;
                forged[1] = 0x03;
                forged[2] = 0x03;
                forged[3] = 0x00;
                forged[4] = 0x20;
                static_cast<void>(::send(socket.native_handle(), reinterpret_cast<char const *>(forged), static_cast<int>(sizeof(forged)), 0));
                static_cast<void>(::shutdown(socket.native_handle(), QB_SD_SEND));
                read_the_clients_end(socket.native_handle(), deadline);
                break;
            }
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

    static constexpr std::size_t npos = static_cast<std::size_t>(-1);

    /// The octets @p socket has written to the wire: over TLS, its session's socket BIO counts them (records); npos in
    /// clear, where they are the octets written.
    template <typename Socket>
    [[nodiscard]] static std::size_t
    wire_written(Socket &socket) noexcept {
#if QB_HAS_SSL
        if constexpr (requires { socket.ssl_handle(); }) {
            if (socket.ssl_handle() && SSL_get_wbio(socket.ssl_handle()))
                return static_cast<std::size_t>(BIO_number_written(SSL_get_wbio(socket.ssl_handle())));
        }
#endif
        static_cast<void>(socket);
        return npos;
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
    std::error_code    failure; ///< `Response::failure`: the error the client made the response for, empty for a server's
    qb::http::Response response;

    void
    take(qb::http::Response &&answer) {
        ++count;
        status   = answer.status().code();
        body     = answer.body().template as<std::string>();
        failure  = answer.failure;
        response = std::move(answer);
    }

    [[nodiscard]] std::string
    text() const {
        return std::to_string(count) + " answer(s), status " + std::to_string(status) + ", body \"" + body + "\", failure "
               + (failure ? std::string(failure.category().name()) + ":" + std::to_string(failure.value()) : std::string("none"));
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

/// A handle value of the process, as the socket scan walks them: POSIX descriptors 3 to 4095; Windows handles, multiples
/// of four, below 0x40000.
#ifdef _WIN32
using handle_value                     = std::uintptr_t;
constexpr handle_value first_handle    = 4;
constexpr handle_value handle_limit    = 0x40000;
constexpr handle_value handle_interval = 4;
#else
using handle_value                     = int;
constexpr handle_value first_handle    = 3;
constexpr handle_value handle_limit    = 4096;
constexpr handle_value handle_interval = 1;
#endif

/// The handle values of the scan's range that are valid now, read from the process's handle table and nothing of the
/// object behind each (Windows `GetHandleInformation`). POSIX records none: a socket call on a descriptor that is no
/// socket returns at once (ENOTSOCK, EBADF), whatever the descriptor is.
[[nodiscard]] inline std::vector<handle_value>
handles_valid_now() {
    std::vector<handle_value> valid;
#ifdef _WIN32
    for (handle_value value = first_handle; value < handle_limit; value += handle_interval) {
        DWORD flags = 0;
        if (::GetHandleInformation(reinterpret_cast<HANDLE>(value), &flags))
            valid.push_back(value);
    }
#endif
    return valid;
}

/// The handles valid before the binary made any socket: taken at its static initialisation, before main() -- every
/// socket of the binary is made by a case, under RUN_ALL_TESTS(). What is there then was inherited from the parent or
/// made by the start-up, not by a case: the scan never asks it.
const std::vector<handle_value> handles_before_any_socket = handles_valid_now();

/**
 * @brief Asks the process's handles, one by one, which of them a probe accepts -- the driver's way to the client's end of
 *        the peer's connection -- without asking a handle of its record, and under a deadline.
 *
 * The values @p recorded holds are never asked (Windows: the handles valid before the binary made any socket). The rest
 * are asked on a thread of the scan's own; if it does not come back within the deadline, the find fails by name -- the
 * handle value it was asking, whether the record held it --, and every later find fails at once with the same words and
 * starts nothing (the thread may still be waiting: the process's end ends it).
 */
class SocketScan {
public:
    using probe_type = std::function<bool(handle_value)>; ///< whether the handle is one sought

    /// What a find found: the handles the probe accepted, or the failure that named why there are none.
    struct Found {
        std::vector<handle_value> handles;
        std::string               failure;
    };

    SocketScan(std::vector<handle_value> recorded, std::chrono::milliseconds const deadline, handle_value const first = first_handle,
               handle_value const limit = handle_limit, handle_value const interval = handle_interval)
        : _recorded(std::move(recorded))
        , _deadline(deadline)
        , _first(first)
        , _limit(limit)
        , _interval(interval) {
        std::sort(_recorded.begin(), _recorded.end());
    }

    [[nodiscard]] Found
    find(probe_type probe) {
        if (!_stuck.empty())
            return {{}, _stuck}; // a scan that did not come back: nothing more is started
        auto state = std::make_shared<Progress>();
        std::thread([state, probe = std::move(probe), recorded = _recorded, first = _first, limit = _limit, interval = _interval] {
            std::vector<handle_value> found;
            for (handle_value value = first; value < limit; value += interval) {
                if (std::binary_search(recorded.begin(), recorded.end(), value))
                    continue;
                state->asking.store(value);
                if (probe(value))
                    found.push_back(value);
            }
            std::lock_guard lock(state->mutex);
            state->found = std::move(found);
            state->done  = true;
            state->changed.notify_all();
        }).detach();
        if (before_deadline)
            before_deadline();
        std::unique_lock lock(state->mutex);
        if (!state->changed.wait_for(lock, _deadline, [&state] { return state->done; })) {
            const auto value = state->asking.load();
            _stuck           = "the scan for the client's socket did not come back within " + std::to_string(_deadline.count())
                               + " ms: it was asking handle value " + std::to_string(value) + ", which the record of the "
                               + std::to_string(_recorded.size()) + " handle(s) valid before the first socket "
                               + (std::binary_search(_recorded.begin(), _recorded.end(), value) ? "held" : "did not hold");
            return {{}, _stuck};
        }
        return {std::move(state->found), {}};
    }

    /// Run by find() once its scan's thread is started, before the deadline is counted: the planted case waits there for
    /// the scan to reach the planted value, so that the deadline passes with that value asked, however the host
    /// schedules the scan's thread.
    std::function<void()> before_deadline;

private:
    struct Progress {
        std::mutex                mutex;
        std::condition_variable   changed;
        bool                      done = false;
        std::vector<handle_value> found;
        std::atomic<handle_value> asking{0};
    };

    std::vector<handle_value>       _recorded;
    std::chrono::milliseconds const _deadline;
    handle_value const              _first, _limit, _interval;
    std::string                     _stuck;
};

/// Every socket of this process whose own port is @p client_port and whose peer's is @p peer_port -- the client's end of
/// the peer's connection: the peer's own end has the two ports the other way round, its listener no peer --, found by
/// the process's scan (`SocketScan`: the record taken before any socket, ten seconds at most).
[[nodiscard]] inline SocketScan::Found
client_sockets(std::uint16_t const client_port, std::uint16_t const peer_port) {
    static SocketScan scan{handles_before_any_socket, 10s};
    return scan.find([client_port, peer_port](handle_value const value) {
        const auto socket = static_cast<::socket_type>(value);
        return qb::io::socket::local_endpoint(socket).port() == client_port && qb::io::socket::peer_endpoint(socket).port() == peer_port;
    });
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

/// Whether the peer's reset reached @p socket, asked without reading the socket or taking its error: the connection
/// closed (Linux `TCP_INFO`, macOS `TCP_CONNECTION_INFO`); on Windows, which drops at a reset what was not read, none of
/// the @p held octets the socket was seen holding are left -- no loop pass ran since, nothing else read them. Not for a
/// reset that follows the peer's FIN: Windows leaves the octets there (measured), and the driver observes that end at
/// the peer (`Driver::advance()`).
[[nodiscard]] inline bool
reset_seen(::socket_type const socket, long const held) {
#if defined(__linux__)
    static_cast<void>(held);
    struct tcp_info info{};
    socklen_t       length = sizeof(info);
    return ::getsockopt(socket, IPPROTO_TCP, TCP_INFO, &info, &length) == 0 && info.tcpi_state == TCP_CLOSE;
#elif defined(__APPLE__)
    static_cast<void>(held);
    struct tcp_connection_info info{};
    socklen_t                  length = sizeof(info);
    return ::getsockopt(socket, IPPROTO_TCP, TCP_CONNECTION_INFO, &info, &length) == 0 && info.tcpi_state == TCPS_CLOSED;
#elif defined(_WIN32)
    return held > 0 && unread_octets(socket) == 0;
#else
    static_cast<void>(socket);
    static_cast<void>(held);
    return false;
#endif
}

/**
 * @brief Drives the client's loop on the test's thread, one pass at a time, and observes the case's premise between
 *        two passes -- when the client reads nothing (`Premise`). No timer, no delay: each step waits for a fact.
 *
 * For `drained` and `unread`, the client's request is let through, then the loop is held and the peer told to write
 * (`Peer::may_write`); the client's socket -- found by its two ports, exactly one, by the process's socket scan
 * (`client_sockets()`: never a handle valid before the first socket, ten seconds at most) -- is seen holding every octet the
 * response took on the wire. `drained`: then one pass at a time until the socket holds nothing -- the client read it all
 * -- and, for the loop's kill (POSIX), its descriptor closed behind it; then the peer ends. `unread`: the peer resets
 * at once, and the reset is seen at the socket before any pass -- under Windows, when the peer's FIN came first, the
 * reset made at the peer and the octets still held, the socket showing nothing of it. `answered`: free passes until
 * the client answered, then the peer ends. A step that cannot be observed fails by name (`note`) and the peer ends at
 * once; the case fails on it (`expect_premise()`), never skips.
 */
class Driver {
public:
    Driver(Peer &peer, bool const kill)
        : _peer(peer)
        , _kill(kill)
        , _premise(kill ? Premise::drained : peer.premise())
        , _step(_premise == Premise::drained || _premise == Premise::unread ? Step::until_request : Step::free) {}

    /// Passes until @p done holds or @p budget runs out; the premise observed on the way.
    template <typename Done>
    bool
    run(Done &&done, std::chrono::milliseconds const budget = 5s) {
        const auto deadline = steady::now() + budget;
        while (!done()) {
            if (steady::now() >= deadline) {
                if (_step != Step::free && _step != Step::failed)
                    fail(std::string("the deadline passed ") + step_name());
                return false;
            }
            advance();
        }
        if (_premise == Premise::answered && !_held) {
            _held        = true;
            _peer.go_end = true;
        }
        return true;
    }

    /// Whether the premise was observed (always, for `Premise::none`).
    [[nodiscard]] bool
    held() const noexcept {
        return _premise == Premise::none || _held;
    }

    [[nodiscard]] Premise
    premise() const noexcept {
        return _premise;
    }

    std::string note;        ///< why the premise was not observed
    int         closed = -1; ///< the descriptor closed behind the client, for the loop's kill

private:
    enum class Step { free, until_request, until_arrival, until_drained, until_reset, failed };

    [[nodiscard]] const char *
    step_name() const noexcept {
        switch (_step) {
            case Step::until_request:
                return "before the peer read the request";
            case Step::until_arrival:
                return "before the client's socket held the response's octets";
            case Step::until_drained:
                return "before the client's socket was seen empty";
            case Step::until_reset:
                return "before the reset was seen at the client's socket";
            default:
                return "";
        }
    }

    static void
    pass() {
        qb::io::async::run(EVRUN_NOWAIT);
    }

    static void
    idle() {
        std::this_thread::yield(); // the peer's thread, or the kernel, is the one to move: nothing to run here
    }

    void
    fail(std::string why) {
        note          = std::move(why);
        _peer.gave_up = true;
        _step         = Step::failed;
    }

    [[nodiscard]] bool
    find() {
        const auto sockets = client_sockets(_peer.client_port, _peer.port);
        if (!sockets.failure.empty()) {
            fail(sockets.failure);
            return false;
        }
        if (sockets.handles.size() != 1) {
            fail(sockets.handles.empty() ? std::string("no socket of the process has the client's two ports")
                                         : std::to_string(sockets.handles.size()) + " sockets have the client's two ports");
            return false;
        }
        _socket = static_cast<::socket_type>(sockets.handles.front());
        return true;
    }

    void
    advance() {
        switch (_step) {
            case Step::free:
            case Step::failed:
                pass();
                return;
            case Step::until_request:
                if (!_peer.request_read) {
                    pass();
                    return;
                }
                _peer.may_write = true; // from here no pass: the client reads nothing until the octets are seen
                _step           = Step::until_arrival;
                return;
            case Step::until_arrival: {
                if (!_peer.written) {
                    if (_peer.ended)
                        fail("the peer ended before it wrote its response");
                    idle();
                    return;
                }
                if (_socket == qb::io::inet::invalid_socket && !find())
                    return;
                const long unread = unread_octets(_socket);
                if (unread < 0) {
                    fail("the client's socket refused FIONREAD");
                    return;
                }
                if (unread < static_cast<long>(_peer.wire_octets.load())) {
                    idle(); // on their way
                    return;
                }
                _held_octets = unread;
                if (_premise == Premise::drained) {
                    _step = Step::until_drained;
                } else {
                    _peer.go_end = true; // the reset, while the client still holds every octet unread
                    _step        = Step::until_reset;
                }
                return;
            }
            case Step::until_drained: {
                pass();
                const long unread = unread_octets(_socket);
                if (unread < 0) {
                    fail("the client's socket refused FIONREAD");
                    return;
                }
                if (unread != 0)
                    return; // the client reads the rest in a pass to come
                if (_kill) {
#if !defined(_WIN32)
                    closed = static_cast<int>(_socket);
                    ::close(closed); // the number stays free until the client's end: nothing else here opens one meanwhile
#else
                    fail("the loop's kill is a POSIX case");
                    return;
#endif
                }
                _held        = true;
                _peer.go_end = true;
                _step        = Step::free;
                return;
            }
            case Step::until_reset:
#ifdef _WIN32
                // Windows shows nothing of a reset that FOLLOWS the peer's FIN at the client's socket (measured, 20 of
                // 20: FIONREAD keeps answering the octets held, for two seconds, and recv() then hands them and the end
                // of stream, no error -- what a FIN alone gives). `reset_seen()` would wait for octets that never go:
                // the premise is observed at the peer -- its close with a linger of zero has returned -- and the
                // client's socket still holds every octet, none read.
                if (_peer.end() == End::fin_then_reset_unread) {
                    if (!_peer.ended) {
                        idle();
                        return;
                    }
                    if (unread_octets(_socket) != _held_octets) {
                        fail("the peer reset after its FIN, and the client's socket no longer holds the octets it held");
                        return;
                    }
                    _held = true;
                    _step = Step::free;
                    return;
                }
#endif
                if (!reset_seen(_socket, _held_octets)) {
                    idle();
                    return;
                }
                _held = true;
                _step = Step::free;
                return;
        }
    }

    Peer         &_peer;
    bool const    _kill;
    Premise const _premise;
    Step          _step;
    ::socket_type _socket      = qb::io::inet::invalid_socket;
    long          _held_octets = 0;
    bool          _held        = false;
};

/// The case's premise, observed or failed by name: a failure, never a skip.
inline void
expect_premise(Driver const &driver) {
    EXPECT_TRUE(driver.held()) << "the case's premise was not observed: " << driver.note;
}

/// The persistent client's request, answered through its callback.
inline Outcome
fetch_persistent(Peer &peer, Driver &driver, bool const ignore) {
    Outcome outcome; // declared before the client: its destructor answers a callback it still holds
    {
        auto client = qb::http1::make_client(peer.url());
        client->set_request_timeout(5s);
        client->set_verify_peer(false); // the test's self-signed identity
        client->set_ignore_tls_truncation(ignore);
        qb::http::Request request{qb::io::uri{peer.url()}};
        EXPECT_TRUE(client->push_request(std::move(request), [&outcome](qb::http::Response response) { outcome.take(std::move(response)); }));
        EXPECT_TRUE(driver.run([&] { return outcome.count > 0; })) << "the persistent client never answered";
    }
    static_cast<void>(pump_until([] { return false; }, 50ms)); // the client's deferred releases
    return outcome;
}

/// The one-shot verb, answered through its callback.
inline Outcome
fetch_one_shot(Peer &peer, Driver &driver, bool const ignore) {
    auto outcome = std::make_shared<Outcome>();
    qb::http::GET(
        qb::http::Request{qb::io::uri{peer.url()}}, [outcome](qb::http::async::Reply &&reply) { outcome->take(std::move(reply.response)); }, 5s,
        false, ignore ? qb::http::tls_truncation::ignore() : qb::http::tls_truncation::check());
    EXPECT_TRUE(driver.run([&] { return outcome->count > 0; })) << "the one-shot verb never answered";
    static_cast<void>(pump_until([] { return false; }, 50ms));
    return *outcome;
}

/// The one-shot verb awaited by a coroutine of the test's, which the test's own passes drive (`Driver`).
inline Outcome
fetch_awaited(Peer &peer, Driver &driver, bool const ignore) {
    Outcome    outcome;
    bool       done     = false;
    auto const scenario = [&]() -> qb::io::async::task<void> {
        auto reply = co_await qb::http::GET(qb::http::Request{qb::io::uri{peer.url()}}, 5s, false,
                                            ignore ? qb::http::tls_truncation::ignore() : qb::http::tls_truncation::check());
        outcome.take(std::move(reply.response));
        done = true;
    };
    auto task = scenario();
    task.handle().resume();
    EXPECT_TRUE(driver.run([&] { return done; })) << "the awaited verb never answered";
    static_cast<void>(pump_until([] { return false; }, 50ms));
    return outcome;
}

/// The redirect follower: its hop is the one-shot session, its options `RedirectOptions` (the response is no redirect).
inline Outcome
fetch_redirected(Peer &peer, Driver &driver, bool const ignore) {
    auto                      outcome = std::make_shared<Outcome>();
    qb::http::RedirectOptions options;
    options.ignore_tls_truncation = ignore;
    qb::http::GET(
        qb::http::Request{qb::io::uri{peer.url()}},
        [outcome](qb::http::async::RedirectReply &&reply) { outcome->take(std::move(reply.response)); }, 5s, false, options);
    EXPECT_TRUE(driver.run([&] { return outcome->count > 0; })) << "the redirect follower never answered";
    static_cast<void>(pump_until([] { return false; }, 50ms));
    return *outcome;
}

/// @p ignore: the client gives up the truncation check on a close-delimited TLS response (`ignore_tls_truncation`).
inline Outcome
fetch(Client const client, Peer &peer, bool const kill = false, bool const ignore = false) {
    Driver  driver{peer, kill};
    Outcome outcome;
    switch (client) {
        case Client::persistent:
            outcome = fetch_persistent(peer, driver, ignore);
            break;
        case Client::one_shot:
            outcome = fetch_one_shot(peer, driver, ignore);
            break;
        case Client::awaited:
            outcome = fetch_awaited(peer, driver, ignore);
            break;
        case Client::redirected:
            outcome = fetch_redirected(peer, driver, ignore);
            break;
    }
    expect_premise(driver);
    return outcome;
}

/// What qb-io told a raw client of the same peer: the reason, the error and qb-io's message of the end, and the octets
/// it read before it was told.
struct Told {
    int             events = 0;
    int             reason = -99;
    std::error_code error;
    std::string     message; ///< qb-io's own message of the end (OpenSSL's reason for a TLS failure)
    std::size_t     octets      = 0;
    bool            failed_open = false;

    [[nodiscard]] std::string
    text() const {
        return "reason " + std::to_string(reason) + ", error " + error.category().name() + ":" + std::to_string(error.value()) + " ("
               + error.message() + "), message \"" + message + "\", " + std::to_string(octets) + " octets read";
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
        _told.reason  = event.reason;
        _told.error   = event.error_code;
        _told.message = event.message;
        _told.octets += this->in().size(); // the body's part, which ends with no newline
    }

private:
    Told &_told;
};

/// SSL options the next TLS probe of this thread sets on its session (`SSL_OP_IGNORE_UNEXPECTED_EOF`), 0 for none.
inline thread_local std::uint64_t probe_options = 0;

/// The raw client reads the peer's response to a request and its end. @p verify_peer: its TLS verifies the peer's
/// certificate -- the test's, self-signed: the handshake fails.
template <typename Transport>
Told
probe(Peer &peer, bool const verify_peer = false) {
    Told                              told;
    Driver                            driver{peer, false};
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
#if QB_HAS_SSL
            if constexpr (requires { client->transport().ssl_handle(); }) {
                if (probe_options != 0 && client->transport().ssl_handle())
                    SSL_set_options(client->transport().ssl_handle(), probe_options);
            }
#endif
            client->start();
            const std::string request = "GET /cut HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
            client->publish(request.data(), request.size());
        },
        5s, verify_peer);
    EXPECT_TRUE(driver.run([&] { return connected; })) << "the probe never connected";
    EXPECT_FALSE(told.failed_open);
    EXPECT_TRUE(driver.run([&] { return told.events > 0; })) << "the probe was never told an end";
    client.reset();
    expect_premise(driver);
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
    EXPECT_FALSE(outcome.failure) << "a response the server sent carries a failure: " << outcome.text();
}

/// A body a connection error cut once its head was read: the client's own word that it parsed the head (`cut_by()` names
/// an error so only then), then the cut (`expect_cut()`).
inline void expect_cut(Outcome const &outcome, std::string const &why);

/// The error of the loop's kill: the descriptor closed behind the client.
[[nodiscard]] inline std::error_code
kill_error() {
    return {EBADF, std::system_category()};
}

inline void
expect_cut_after_head(Outcome const &outcome, std::error_code const &error) {
    EXPECT_NE(outcome.body.find("HTTP/1.1 response cut by a connection error: "), std::string::npos)
        << "the client did not parse the head before the end: " << outcome.text();
    expect_cut(outcome, error.message());
    EXPECT_EQ(outcome.failure, error) << "the failure is not the connection's error: " << outcome.text();
}

/// A body a reset ended before the client read any of it: never a 200, never an empty 502 -- a failure naming the
/// reset, the cut of a response whose head the client parsed where the system kept the octets it received (POSIX), or
/// `Connection lost: ` where it dropped them at the reset (Windows). Returns which.
inline std::string expect_reset_named(Outcome const &outcome);

/// A body something else ended: the request fails -- 502, never the part read as a whole body --, its error naming @p why.
inline void
expect_cut(Outcome const &outcome, std::string const &why) {
    EXPECT_EQ(outcome.count, 1) << outcome.text();
    EXPECT_EQ(outcome.status, 502) << "a close-delimited response cut short was delivered as complete: " << outcome.text();
    EXPECT_NE(outcome.body, PIECE) << "the part of the body read before the cut was handed out as the whole body";
    EXPECT_NE(outcome.body.find(why), std::string::npos)
        << "the failure does not name what cut the response (\"" << why << "\"): " << outcome.text();
    EXPECT_TRUE(outcome.failure) << "a response the client made carries no failure (Response::failure): " << outcome.text();
}

inline std::string
expect_reset_named(Outcome const &outcome) {
    expect_cut(outcome, reset_error().message());
    EXPECT_EQ(outcome.failure, reset_error()) << outcome.text();
    const bool head_read = outcome.body.find("HTTP/1.1 response cut by a connection error: ") != std::string::npos;
    const bool lost      = outcome.body.find("Connection lost: ") != std::string::npos;
    EXPECT_TRUE(head_read || lost) << "neither the cut of a parsed head nor a lost connection: " << outcome.text();
    return head_read ? "the head parsed, then the reset" : lost ? "the octets dropped: Connection lost" : "neither";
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
    Peer peer{false, End::reset};
    http1_unclean_end_test::expect_cut_after_head(fetch(GetParam(), peer), http1_unclean_end_test::reset_error());
    EXPECT_TRUE(peer.ended);
}

// The twin of the reset cases, on purpose: the reset reaches the client's socket before the client read any octet (the
// driver holds its loop: the octets seen there, then the reset). Never a 200, never an empty 502 -- the reset named:
// POSIX keeps the octets received before a reset, and the client parses the head first (macOS measured); Windows drops
// them at the reset (measured on Windows: MSVC 19.51, Winsock, on the first composition), and the client says
// `Connection lost: `.
TEST_P(CloseDelimitedPlain, FailsNamingTheResetABodyWhoseResetArrivedBeforeAnyOctetWasRead) {
    qb::io::async::init();
    Peer              peer{false, End::reset_unread};
    Outcome const     outcome = fetch(GetParam(), peer);
    std::string const shape   = http1_unclean_end_test::expect_reset_named(outcome);
    std::cout << "[  OUTCOME ] reset before any read: " << shape << '\n';
#if defined(__APPLE__) || defined(__linux__)
    EXPECT_EQ(shape, "the head parsed, then the reset") << outcome.text();
#elif defined(_WIN32)
    EXPECT_EQ(shape, "the octets dropped: Connection lost") << outcome.text();
#endif
}

// A FIN, then a reset (Huly QB-1284): the body is whole on the wire, then the connection errs. Read in
// order, the end of stream first, it is delivered: 3.3.0's outcome, kept.
TEST_P(CloseDelimitedPlain, DeliversTheBodyWhoseEndOfStreamWasReadBeforeAReset) {
    qb::io::async::init();
    Peer peer{false, End::fin_then_reset_after_eof};
    http1_unclean_end_test::expect_complete(fetch(GetParam(), peer));
}

// The reset at the client's socket before it read anything, its FIN before it: what the system tells first decides, and
// nothing tells that body from a cut one. macOS hands the octets, then ECONNRESET, never the end of stream (measured):
// the request fails, naming the reset -- RFC 9112 §8 holds a message incomplete when the connection reports an error at
// its close; 3.3.0 delivered it. Linux reads the end of stream before a socket error (`tcp_recvmsg`, by reading): the
// body delivered -- printed, not pinned until a Linux run says so. Windows reads it as it reads a FIN alone -- the
// octets, then the end of stream, no error -- and delivers the body (measured on Windows: MSVC 19.51, Winsock, 20 of 20
// at the client's socket); only a reset with no FIN before it drops what was not read there (the twin above). Never a
// third outcome.
TEST_P(CloseDelimitedPlain, TellsTheBodyWhoseResetArrivedBeforeItsEndOfStreamWasReadAsThePlatformTellsIt) {
    qb::io::async::init();
    Peer          peer{false, End::fin_then_reset_unread};
    Outcome const outcome   = fetch(GetParam(), peer);
    const bool    delivered = outcome.count == 1 && outcome.status == 200 && outcome.body == http1_unclean_end_test::PIECE;
    std::string   shape     = "delivered";
    if (!delivered)
        shape = http1_unclean_end_test::expect_reset_named(outcome);
    std::cout << "[  OUTCOME ] FIN, then a reset, nothing read: " << shape << '\n';
#if defined(__APPLE__)
    EXPECT_EQ(shape, "the head parsed, then the reset") << outcome.text();
#elif defined(_WIN32)
    // Windows, measured at the client's socket (20 of 20): once the peer's FIN came first, its reset drops nothing --
    // FIONREAD keeps answering the octets held, recv() hands them, then the end of stream, with no error: what a FIN
    // alone gives, and the body is delivered. (A reset with no FIN before it does drop them: the twin above.) The
    // packets were not captured: whether Windows sends no RST after its FIN, or the receiver ignores it, is not
    // measured -- only what the client's socket shows.
    EXPECT_EQ(shape, "delivered") << outcome.text();
#endif
}

INSTANTIATE_TEST_SUITE_P(Http1UncleanEnd, CloseDelimitedPlain,
                         ::testing::Values(Client::persistent, Client::one_shot, Client::awaited, Client::redirected),
                         http1_unclean_end_test::param_name);

// ------------------------------------------------------------------------------------------------ the error named
// A failure that was a failure already names the error it came with (Huly QB-1284): a declared-length body a reset cut
// ("HTTP/1.1 response cut by a connection error: ...": the persistent client said "Connection lost", the one-shot verbs a
// bare 502), and a request a reset ended before any response ("Connection lost: ..." where both said nothing of it). The
// latter is also what a client meets where a reset destroys what it had not read yet -- Windows, measured there (MSVC
// 19.51, Winsock) on the first composition: the 56 octets a peer wrote before its reset were dropped, recv() answered
// WSAECONNRESET, and the one-shot verbs answered a bare 502 --; the peer here writes nothing, the one shape every
// platform makes the same.
namespace http1_unclean_end_test {
class NamedError : public ::testing::TestWithParam<Client> {};
} // namespace http1_unclean_end_test

using http1_unclean_end_test::NamedError;

TEST_P(NamedError, ADeclaredLengthBodyAResetCutFailsNamingTheError) {
    qb::io::async::init();
    Peer peer{false, End::reset, http1_unclean_end_test::DECLARED_HEAD};
    http1_unclean_end_test::expect_cut_after_head(fetch(GetParam(), peer), http1_unclean_end_test::reset_error());
}

TEST_P(NamedError, ARequestAResetEndedBeforeAnyResponseFailsNamingTheError) {
    qb::io::async::init();
    Peer          peer{false, End::reset, "", ""};
    Outcome const outcome = fetch(GetParam(), peer);
    http1_unclean_end_test::expect_cut(outcome, http1_unclean_end_test::reset_error().message());
    EXPECT_NE(outcome.body.find("Connection lost: "), std::string::npos) << outcome.text();
    EXPECT_EQ(outcome.failure, http1_unclean_end_test::reset_error()) << outcome.text();
}

#if QB_HAS_SSL
TEST_P(NamedError, ATlsRequestAResetEndedBeforeAnyResponseFailsNamingTheError) {
    ASSERT_TRUE(qb::http::test::certs_available());
    qb::io::async::init();
    Peer          peer{true, End::reset, "", ""};
    Outcome const outcome = fetch(GetParam(), peer);
    http1_unclean_end_test::expect_cut(outcome, http1_unclean_end_test::reset_error().message());
    EXPECT_NE(outcome.body.find("Connection lost: "), std::string::npos) << outcome.text();
    EXPECT_EQ(outcome.failure, http1_unclean_end_test::reset_error()) << outcome.text();
}
#endif

// A server's own 502 is told from one the client made by a value, not a text (Huly QB-1284): its
// body says what a client's would, its failure is empty.
TEST_P(NamedError, AServersOwn502WhateverItsBodyCarriesNoFailure) {
    qb::io::async::init();
    std::string const body = "Connection lost: " + http1_unclean_end_test::reset_error().message();
    std::string const head =
        "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n";
    Peer          peer{false, End::clean, head, body};
    Outcome const outcome = fetch(GetParam(), peer);
    EXPECT_EQ(outcome.count, 1) << outcome.text();
    EXPECT_EQ(outcome.status, 502) << outcome.text();
    EXPECT_EQ(outcome.body, body) << outcome.text();
    EXPECT_FALSE(outcome.failure) << "a response the server sent carries a failure: " << outcome.text();
}

// A response the protocol refuses -- a chunk size that is no number -- after its head: the client fails it with
// `client_errc::protocol`, naming no bound it did not meet (the body limit applies to a body the close delimits)
// and no end it did not see (qb-io ends the connection with its own reason, `protocol_error`: no TLS check is made of
// it).
TEST_P(NamedError, AResponseTheProtocolRefusesFailsAsSuchNamingNoLimitAndNoTlsEnd) {
    qb::io::async::init();
    for (const bool tls : {false, true}) {
#if !QB_HAS_SSL
        if (tls)
            continue;
#else
        if (tls) { // asserted, as every other TLS case of this file: a TLS half skipped in silence proves nothing
            ASSERT_TRUE(qb::http::test::certs_available());
        }
#endif
        Peer          peer{tls, End::hold, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", "zz\r\nnot a chunk\r\n"};
        Outcome const outcome = fetch(GetParam(), peer);
        peer.release          = true;
        EXPECT_EQ(outcome.count, 1) << outcome.text();
        EXPECT_EQ(outcome.status, 502) << outcome.text();
        EXPECT_EQ(outcome.body.find("limit"), std::string::npos) << (tls ? "TLS: " : "plain: ") << outcome.text();
        EXPECT_EQ(outcome.body.find("close_notify"), std::string::npos) << (tls ? "TLS: " : "plain: ") << outcome.text();
        EXPECT_EQ(outcome.failure, qb::http::client_errc::protocol) << (tls ? "TLS: " : "plain: ") << outcome.text();
    }
}

#if QB_HAS_SSL
// A TLS end without close_notify before any response: the failure is qb-io's `stream_truncated`, named with qb-io's own
// message, OpenSSL's reason (Huly QB-1284: a failure names the event's error and its message).
TEST_P(NamedError, ATlsRequestATruncationEndedBeforeAnyResponseFailsNamingQbIosMessage) {
    ASSERT_TRUE(qb::http::test::certs_available());
    qb::io::async::init();
    Peer          peer{true, End::bare, "", ""};
    Outcome const outcome = fetch(GetParam(), peer);
    EXPECT_EQ(outcome.status, 502) << outcome.text();
    EXPECT_STREQ(outcome.failure.category().name(), "qb.ssl.stream") << outcome.text();
    EXPECT_NE(outcome.body.find("Connection lost: "), std::string::npos) << outcome.text();
    EXPECT_NE(outcome.body.find(http1_unclean_end_test::unexpected_eof_reason()), std::string::npos)
        << "qb-io's message is not named: " << outcome.text();
}
#endif

INSTANTIATE_TEST_SUITE_P(Http1UncleanEnd, NamedError,
                         ::testing::Values(Client::persistent, Client::one_shot, Client::awaited, Client::redirected),
                         http1_unclean_end_test::param_name);

// ------------------------------------------------------------------------------------------------ the failure's value
// Every response an HTTP/1.1 client makes itself carries `Response::failure` (Huly QB-1284): a refusal before the
// request is sent, a connection that cannot be made, a deadline, a reset that ends the request queued behind the active
// one -- the system's error there --; a response a server sent carries none (`AServersOwn502...`).
namespace http1_unclean_end_test {

/// A port nothing listens on: a listener's, closed -- a connection to it is refused.
[[nodiscard]] inline std::uint16_t
closed_port() {
    qb::io::tcp::listener listener;
    if (listener.listen_v4(0, "127.0.0.1") != 0)
        return 0;
    const auto port = listener.local_endpoint().port();
    listener.close();
    return port;
}

} // namespace http1_unclean_end_test

TEST(Http1UncleanEnd, EveryResponseTheOneShotVerbsMakeCarriesItsFailure) {
    qb::io::async::init();
    using qb::http::client_errc;
    const auto one = [](std::string const &url, qb::duration timeout) {
        auto outcome = std::make_shared<Outcome>();
        qb::http::GET(
            qb::http::Request{qb::io::uri{url}}, [outcome](qb::http::async::Reply &&reply) { outcome->take(std::move(reply.response)); },
            timeout, false);
        EXPECT_TRUE(http1_unclean_end_test::pump_until([&] { return outcome->count > 0; })) << url;
        static_cast<void>(http1_unclean_end_test::pump_until([] { return false; }, 50ms));
        return *outcome;
    };
    const auto refused = one("ftp://127.0.0.1/", 5s);
    EXPECT_EQ(refused.status, 400) << refused.text();
    EXPECT_EQ(refused.failure, client_errc::refused) << refused.text();
    auto followed = std::make_shared<Outcome>(); // the redirect follower refuses the same request itself
    qb::http::GET(
        qb::http::Request{qb::io::uri{"ftp://127.0.0.1/"}},
        [followed](qb::http::async::RedirectReply &&reply) { followed->take(std::move(reply.response)); }, 5s, false,
        qb::http::RedirectOptions{});
    EXPECT_TRUE(http1_unclean_end_test::pump_until([&] { return followed->count > 0; }));
    EXPECT_EQ(followed->status, 400) << followed->text();
    EXPECT_EQ(followed->failure, client_errc::refused) << "the redirect follower: " << followed->text();
    const auto port        = http1_unclean_end_test::closed_port();
    const auto unavailable = one("http://127.0.0.1:" + std::to_string(port) + "/", 5s);
    EXPECT_EQ(unavailable.status, 503) << unavailable.text();
    EXPECT_EQ(unavailable.failure, client_errc::unavailable) << unavailable.text();
    Peer       peer{false, End::hold, "", ""};
    const auto timed_out = one(peer.url(), 100ms);
    peer.release         = true;
    EXPECT_EQ(timed_out.status, 504) << timed_out.text();
    EXPECT_EQ(timed_out.failure, client_errc::timeout) << timed_out.text();
}

TEST(Http1UncleanEnd, EveryResponseThePersistentClientMakesCarriesItsFailure) {
    qb::io::async::init();
    using qb::http::client_errc;
    { // a request to another origin: refused
        Outcome outcome;
        {
            auto client = qb::http1::make_client("http://127.0.0.1:1/");
            EXPECT_TRUE(client->push_request(qb::http::Request{qb::io::uri{"http://example.invalid/"}},
                                             [&outcome](qb::http::Response response) { outcome.take(std::move(response)); }));
            EXPECT_TRUE(http1_unclean_end_test::pump_until([&] { return outcome.count > 0; }));
        }
        static_cast<void>(http1_unclean_end_test::pump_until([] { return false; }, 50ms));
        EXPECT_EQ(outcome.status, 400) << outcome.text();
        EXPECT_EQ(outcome.failure, client_errc::refused) << outcome.text();
    }
    { // a connection that cannot be made: unavailable
        Outcome outcome;
        {
            auto client = qb::http1::make_client("http://127.0.0.1:" + std::to_string(http1_unclean_end_test::closed_port()) + "/");
            client->set_auto_reconnect(false);
            EXPECT_TRUE(client->push_request(qb::http::Request{qb::io::uri{"/"}},
                                             [&outcome](qb::http::Response response) { outcome.take(std::move(response)); }));
            EXPECT_TRUE(http1_unclean_end_test::pump_until([&] { return outcome.count > 0; }));
        }
        static_cast<void>(http1_unclean_end_test::pump_until([] { return false; }, 50ms));
        EXPECT_TRUE(outcome.status == 502 || outcome.status == 503) << outcome.text();
        EXPECT_EQ(outcome.failure, client_errc::unavailable) << outcome.text();
    }
    { // a deadline: timeout
        Peer    peer{false, End::hold, "", ""};
        Outcome outcome;
        {
            auto client = qb::http1::make_client(peer.url());
            client->set_request_timeout(100ms);
            EXPECT_TRUE(client->push_request(qb::http::Request{qb::io::uri{peer.url()}},
                                             [&outcome](qb::http::Response response) { outcome.take(std::move(response)); }));
            EXPECT_TRUE(http1_unclean_end_test::pump_until([&] { return outcome.count > 0; }));
        }
        peer.release = true;
        static_cast<void>(http1_unclean_end_test::pump_until([] { return false; }, 50ms));
        EXPECT_EQ(outcome.status, 504) << outcome.text();
        EXPECT_EQ(outcome.failure, client_errc::timeout) << outcome.text();
    }
    { // a reset: the active request fails with the system's error, the one queued behind it -- never written -- unavailable
        Peer    peer{false, End::reset, "", ""};
        Outcome active, queued;
        {
            auto client = qb::http1::make_client(peer.url());
            client->set_auto_reconnect(false); // the queued request then fails with the connection, never retried
            bool connected = false;
            EXPECT_TRUE(client->connect([&connected](bool ok, std::string const &) { connected = ok; }));
            ASSERT_TRUE(http1_unclean_end_test::pump_until([&] { return connected; })) << "the persistent client never connected";
            EXPECT_TRUE(client->push_request(qb::http::Request{qb::io::uri{peer.url()}},
                                             [&active](qb::http::Response response) { active.take(std::move(response)); }));
            EXPECT_TRUE(client->push_request(qb::http::Request{qb::io::uri{peer.url()}},
                                             [&queued](qb::http::Response response) { queued.take(std::move(response)); }));
            EXPECT_TRUE(http1_unclean_end_test::pump_until([&] { return active.count > 0 && queued.count > 0; }));
        }
        static_cast<void>(http1_unclean_end_test::pump_until([] { return false; }, 50ms));
        EXPECT_EQ(active.failure, http1_unclean_end_test::reset_error()) << active.text();
        EXPECT_EQ(queued.status, 503) << queued.text();
        EXPECT_EQ(queued.failure, client_errc::unavailable) << "the queued request: " << queued.text();
    }
}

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
        http1_unclean_end_test::expect_cut_after_head(outcome, http1_unclean_end_test::kill_error());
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
        http1_unclean_end_test::expect_cut_after_head(outcome, http1_unclean_end_test::kill_error());
    });
}
#endif

INSTANTIATE_TEST_SUITE_P(Http1UncleanEnd, CloseDelimitedKilled,
                         ::testing::Values(Client::persistent, Client::one_shot, Client::awaited, Client::redirected),
                         http1_unclean_end_test::param_name);

namespace http1_unclean_end_test {

class ListeningServer;

class ListeningSession : public qb::http::use<ListeningSession>::session<ListeningServer> {
public:
    explicit ListeningSession(ListeningServer &server)
        : session(server) {}
};

/// Records what the server is told when its listening socket ends.
class ListeningServer : public qb::http::use<ListeningServer>::server<ListeningSession> {
public:
    std::atomic<int> reason{-99};
    std::atomic<int> error{-99};
    std::atomic<int> told{0};

    void
    on(qb::http::event::disconnected &&event) {
        reason = event.reason;
        error  = event.error_code.value();
        ++told;
    }
};

} // namespace http1_unclean_end_test

// The server's listening socket killed by its loop (its descriptor closed behind it, the poll backend): the server is
// told the end with its error, EBADF, as qb-io told it to the listener (Huly QB-1284).
TEST(Http1UncleanEnd, AServerWhoseLoopKillsItsListenerIsToldTheError) {
    http1_unclean_end_test::on_a_poll_loop([] {
        qb::http::test::ServerThread<http1_unclean_end_test::ListeningServer> server([](http1_unclean_end_test::ListeningServer &srv) {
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
        const auto deadline = http1_unclean_end_test::steady::now() + 5s;
        while (srv.told == 0 && http1_unclean_end_test::steady::now() < deadline)
            std::this_thread::sleep_for(1ms);
        std::cout << "[   TOLD   ] the listener killed: reason " << srv.reason << ", error " << srv.error << '\n';
        EXPECT_EQ(srv.told, 1);
        EXPECT_EQ(srv.reason, 0);
        EXPECT_EQ(srv.error, EBADF) << "the server was not told the listener's error";
    });
}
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
    EXPECT_FALSE(told.error) << "the peer's close_notify is a clean end: " << told.text();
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
    EXPECT_EQ(told.error, qb::io::ssl::error::stream_truncated) << "a TLS end without close_notify is told as a truncation: " << told.text();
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
}
#endif

// The rows of what qb-io tells for a TLS failure (Huly QB-1284): the module's own check that it reads
// the event right. A fatal alert of the peer's session, then a FIN -- TLS 1.3 and 1.2 --; octets that are no record of
// the session, then a FIN; a FIN with no close_notify read under `SSL_OP_IGNORE_UNEXPECTED_EOF`, which OpenSSL then
// reports as a clean end. A failed handshake fails the connector itself here; its row is the server's (below).
TEST(Http1UncleanEnd, QbIoTellsATlsFatalAlertAsOpenSslsError) {
    ASSERT_TRUE(qb::http::test::certs_available());
    qb::io::async::init();
    for (const int max_tls : {0, TLS1_2_VERSION}) {
        Peer       peer{true, End::fatal_alert, HEAD, PIECE, max_tls};
        Told const told = http1_unclean_end_test::probe<qb::io::transport::stcp>(peer);
        std::cout << "[   TOLD   ] TLS " << (max_tls ? "1.2" : "1.3") << " fatal alert + FIN: " << told.text() << '\n';
        EXPECT_EQ(told.events, 1);
        EXPECT_EQ(told.reason, 0);
        EXPECT_STREQ(told.error.category().name(), "qb.ssl") << told.text();
    }
}

TEST(Http1UncleanEnd, QbIoTellsARecordTheSessionRefusesAsOpenSslsError) {
    ASSERT_TRUE(qb::http::test::certs_available());
    qb::io::async::init();
    Peer       peer{true, End::refused_record};
    Told const told = http1_unclean_end_test::probe<qb::io::transport::stcp>(peer);
    std::cout << "[   TOLD   ] TLS refused record + FIN: " << told.text() << '\n';
    EXPECT_EQ(told.events, 1);
    EXPECT_EQ(told.reason, 0);
    EXPECT_STREQ(told.error.category().name(), "qb.ssl") << told.text();
}

TEST(Http1UncleanEnd, QbIoTellsAFinUnderIgnoreUnexpectedEofAsACleanEnd) {
    ASSERT_TRUE(qb::http::test::certs_available());
    qb::io::async::init();
    Peer peer{true, End::bare};
    http1_unclean_end_test::probe_options = SSL_OP_IGNORE_UNEXPECTED_EOF;
    Told const told                       = http1_unclean_end_test::probe<qb::io::transport::stcp>(peer);
    http1_unclean_end_test::probe_options = 0;
    std::cout << "[   TOLD   ] TLS FIN read under SSL_OP_IGNORE_UNEXPECTED_EOF: " << told.text() << '\n';
    EXPECT_EQ(told.events, 1);
    EXPECT_EQ(told.reason, 0);
    EXPECT_FALSE(told.error) << "OpenSSL told to ignore it reports the end clean: " << told.text();
}

namespace http1_unclean_end_test {

class TlsTellingSession;
using TlsTellingServer = qb::http::ssl::Server<TlsTellingSession>;

/// What the last TLS session ended was told (the server is the stock one: the record is the test's).
inline std::atomic<int> tls_told{0};
inline std::atomic<int> tls_reason{-99};
inline std::string      tls_category; ///< written on the server's thread before `tls_told`, read after it
inline std::string      tls_message;
inline std::error_code  tls_error; ///< the event's error itself, written and read as `tls_category` is

class TlsTellingSession : public qb::http::use<TlsTellingSession>::ssl::session<TlsTellingServer> {
public:
    using Base = qb::http::use<TlsTellingSession>::ssl::session<TlsTellingServer>;

    explicit TlsTellingSession(TlsTellingServer &server)
        : Base(server) {}

    void
    on(qb::http::event::disconnected &&event) {
        tls_reason   = event.reason;
        tls_category = event.error_code ? event.error_code.category().name() : "";
        tls_message  = event.message;
        tls_error    = event.error_code;
        ++tls_told;
    }
};

/// A TLS server whose `/last` answers `Connection: close`; @p client then runs against its port.
inline void
with_a_tls_server(std::function<void(std::uint16_t)> const &client) {
    tls_told = 0;
    qb::http::test::ServerThread<TlsTellingServer> server([](TlsTellingServer &srv) {
        srv.router().get("/last", [](auto ctx) {
            ctx->response().status() = qb::http::status::OK;
            ctx->response().body()   = "last";
            ctx->response().set_header("Connection", "close");
            ctx->complete();
        });
        return srv.listen(qb::io::uri{"tcp://127.0.0.1:0"},
                          qb::io::ssl::Context::server(qb::http::test::ssl_cert_path(), qb::http::test::ssl_key_path()));
    });
    ASSERT_TRUE(server.ready());
    client(server.port());
    const auto deadline = steady::now() + 5s;
    while (tls_told == 0 && steady::now() < deadline)
        std::this_thread::sleep_for(1ms);
}

} // namespace http1_unclean_end_test

// The server side of qb-io's table (Huly QB-1284): a client that refuses the handshake (it verifies the test's
// self-signed certificate) ends the session with OpenSSL's error, and the event carries qb-io's message with it.
//
// Under Windows the session is told the client's reset instead, unless it read the client's alert before that reset
// reached its socket. The client ends at once -- its alert written, then the close of a failed handshake -- with the
// rest of the server's flight unread in its socket: such an end resets the connection, and Winsock drops at a reset
// what the receiver has not read yet, the alert. The session's handshake then meets SSL_ERROR_SYSCALL with
// WSAECONNRESET and nothing in OpenSSL's queue: a socket error, told as the system's own, with no message -- which
// holds qb-io to keeping that error across the close its failed handshake makes (a shutdown() that succeeds clears the
// thread's error under Windows, and what was left told the peer's clean end).
// Measured on Windows 11, loopback. This case, qb-io keeping the error: the reset, 2000 of 2000, and 2000 of 2000 with
// every core busy. The order alone decides: an OpenSSL client that refuses the same way with 360 octets of the flight
// unread, then ends 5 ms or 20 ms after its alert, or once it read its socket empty, leaves the session OpenSSL's
// error (179 of 180); ending 20 to 1000 microseconds after, 5 times of 360. Raw sockets: 7 octets written, then a
// close with 4096 unread -- the read fails with WSAECONNRESET and hands none of the 7, 20 of 20; the 7 and the end of
// stream, 20 of 20, once the 4096 were read first. Not measured: no packet was captured -- that the alert leaves the
// client before its reset is read from what the two sockets hand, never seen on the wire.
TEST(Http1UncleanEnd, ATlsSessionWhoseClientRefusesTheHandshakeIsToldOpenSslsError) {
    ASSERT_TRUE(qb::http::test::certs_available());
    http1_unclean_end_test::with_a_tls_server([](std::uint16_t port) {
        qb::io::tcp::ssl::socket socket{qb::io::ssl::Context::client()};
        EXPECT_NE(socket.connect_v4("127.0.0.1", port), 0) << "the client accepted a self-signed certificate";
    });
    std::cout << "[   TOLD   ] the handshake refused: reason " << http1_unclean_end_test::tls_reason << ", "
              << http1_unclean_end_test::tls_category << ", \"" << http1_unclean_end_test::tls_message << "\"\n";
    ASSERT_EQ(http1_unclean_end_test::tls_told, 1);
    EXPECT_EQ(http1_unclean_end_test::tls_reason, 0);
#ifdef _WIN32
    if (http1_unclean_end_test::tls_category != "qb.ssl") {
        // The reset reached the session's socket before it had read the alert: the socket's error, and no message.
        EXPECT_EQ(http1_unclean_end_test::tls_error, http1_unclean_end_test::reset_error())
            << "the session was told neither OpenSSL's error nor the reset its handshake met";
        EXPECT_TRUE(http1_unclean_end_test::tls_message.empty())
            << "a socket error carries no message of qb-io's: " << http1_unclean_end_test::tls_message;
        return;
    }
#endif
    EXPECT_EQ(http1_unclean_end_test::tls_category, "qb.ssl");
    EXPECT_FALSE(http1_unclean_end_test::tls_message.empty()) << "the session's event does not carry qb-io's message";
}

// A session whose lingering close -- after its last response, `Connection: close` -- meets a TLS end without
// close_notify: qb-io tells a linger's end with no error, by design, and the session is told the response was written.
TEST(Http1UncleanEnd, ATlsSessionWhoseLingerMeetsATruncationIsToldNothingOfIt) {
    ASSERT_TRUE(qb::http::test::certs_available());
    std::string received;
    http1_unclean_end_test::with_a_tls_server([&received](std::uint16_t port) {
        qb::io::tcp::ssl::socket socket{qb::io::ssl::Context::client()};
        socket.set_insecure(); // the test's self-signed identity
        ASSERT_EQ(socket.connect_v4("127.0.0.1", port), 0);
        const std::string request = "GET /last HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        ASSERT_EQ(socket.write(request.data(), request.size()), static_cast<int>(request.size()));
        static_cast<void>(socket.set_nonblocking(true));
        const auto deadline = http1_unclean_end_test::steady::now() + 5s;
        while (received.find("last") == std::string::npos && http1_unclean_end_test::steady::now() < deadline) {
            char      buffer[512];
            const int n = socket.read(buffer, sizeof(buffer));
            if (n > 0)
                received.append(buffer, static_cast<std::size_t>(n));
            else
                std::this_thread::sleep_for(1ms);
        }
        socket.quiet_shutdown(); // no close_notify: the session's linger reads a truncation
        static_cast<void>(socket.disconnect());
    });
    std::cout << "[   TOLD   ] a linger met a truncation: reason " << http1_unclean_end_test::tls_reason << ", \""
              << http1_unclean_end_test::tls_category << "\"\n";
    ASSERT_NE(received.find("last"), std::string::npos) << "the case proves nothing: the response never came -- " << received;
    ASSERT_EQ(http1_unclean_end_test::tls_told, 1);
    EXPECT_EQ(http1_unclean_end_test::tls_reason, static_cast<int>(qb::http::DisconnectedReason::ResponseTransmitted));
    EXPECT_EQ(http1_unclean_end_test::tls_category, "") << "a linger's end was told with an error";
}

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
    Peer          peer{true, End::bare};
    Outcome const outcome = fetch(GetParam(), peer);
    http1_unclean_end_test::expect_cut(outcome, "close_notify");
    EXPECT_EQ(outcome.failure, qb::io::ssl::error::stream_truncated) << outcome.text();
    EXPECT_TRUE(peer.ended);
}

// The cut's 502 is the client's alone: the connection its peer ended is closed as before -- a FIN, never a reset, and no
// close_notify that would call the cut stream whole. The linger of zero the clients set for a cut is not read for a
// connection its peer ended (qb-io's end_transport()). What the TLS stream carries before the FIN is OpenSSL's own: the
// fatal alert its read writes when it meets the unexpected EOF (measured: "decode error"), which the case prints.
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
    Peer peer{true, End::reset};
    http1_unclean_end_test::expect_cut_after_head(fetch(GetParam(), peer), http1_unclean_end_test::reset_error());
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

namespace http1_unclean_end_test {

/// One verb: its callback form and its awaiter, each with the policy (Huly QB-1284).
struct Verb {
    char const *name;
    void (*heard)(qb::http::Request, std::function<void(qb::http::async::Reply &&)>, qb::http::tls_truncation);
    qb::http::async::awaiter<qb::http::async::Reply> (*awaited)(qb::http::Request, qb::duration, bool, qb::http::tls_truncation);
};

#define QBM_HTTP_TEST_VERB(verb)                                                                                                       \
    Verb {                                                                                                                             \
        #verb,                                                                                                                         \
            [](qb::http::Request request, std::function<void(qb::http::async::Reply &&)> heard, qb::http::tls_truncation truncation) { \
                qb::http::verb(std::move(request), std::move(heard), 5s, false, truncation);                                           \
            },                                                                                                                         \
            &qb::http::verb                                                                                                            \
    }

/// Those whose response has a body to cut: a HEAD's ends at its head.
inline constexpr Verb VERBS[] = {QBM_HTTP_TEST_VERB(REQUEST), QBM_HTTP_TEST_VERB(GET),     QBM_HTTP_TEST_VERB(POST), QBM_HTTP_TEST_VERB(PUT),
                                 QBM_HTTP_TEST_VERB(DEL),     QBM_HTTP_TEST_VERB(OPTIONS), QBM_HTTP_TEST_VERB(PATCH)};
#undef QBM_HTTP_TEST_VERB

} // namespace http1_unclean_end_test

// Each verb hands the policy it is given to its request, by its callback form and by its awaiter: overloads of their own.
TEST(Http1UncleanEnd, EveryVerbGivesUpTheTruncationCheckWhenItIsAskedTo) {
    ASSERT_TRUE(qb::http::test::certs_available());
    qb::io::async::init();
    for (auto const &verb : http1_unclean_end_test::VERBS) {
        for (bool const awaited : {false, true}) {
            SCOPED_TRACE(std::string(verb.name) + (awaited ? ", awaited" : ", by its callback"));
            Peer                           peer{true, End::bare};
            http1_unclean_end_test::Driver driver{peer, false};
            auto                           outcome = std::make_shared<Outcome>();
            auto const                     heard   = [outcome](qb::http::async::Reply &&reply) {
                outcome->take(std::move(reply.response));
            };
            auto const scenario = [&]() -> qb::io::async::task<void> {
                heard(co_await verb.awaited(qb::http::Request{qb::io::uri{peer.url()}}, 5s, false, qb::http::tls_truncation::ignore()));
            };
            std::optional<qb::io::async::task<void>> task;
            if (awaited) {
                task.emplace(scenario());
                task->handle().resume();
            } else {
                verb.heard(qb::http::Request{qb::io::uri{peer.url()}}, heard, qb::http::tls_truncation::ignore());
            }
            EXPECT_TRUE(driver.run([&] { return outcome->count > 0; }));
            http1_unclean_end_test::expect_premise(driver);
            http1_unclean_end_test::expect_complete(*outcome);
        }
    }
}

// A fatal alert of the peer's session, then a FIN, no close_notify -- what a TLS server sends when it aborts: the body is
// cut, named by OpenSSL's error (Huly QB-1284: SSL_RECEIVED_SHUTDOWN, which such an alert sets, was read as the
// close_notify, and the cut body delivered as a 200). TLS 1.3 and 1.2.
TEST_P(CloseDelimitedTls, FailsTheBodyAFatalAlertCut) {
    ASSERT_TRUE(qb::http::test::certs_available());
    qb::io::async::init();
    for (const int max_tls : {0, TLS1_2_VERSION}) {
        Peer          peer{true, End::fatal_alert, http1_unclean_end_test::HEAD, http1_unclean_end_test::PIECE, max_tls};
        Outcome const outcome = fetch(GetParam(), peer);
        http1_unclean_end_test::expect_cut(outcome, "HTTP/1.1 response cut by a connection error: ");
        EXPECT_STREQ(outcome.failure.category().name(), "qb.ssl") << (max_tls ? "TLS 1.2: " : "TLS 1.3: ") << outcome.text();
    }
}

// A record the client's session refuses, then a FIN: cut, named by OpenSSL's error; the opt-out tolerates no such error.
TEST_P(CloseDelimitedTls, FailsTheBodyARefusedRecordCutWhateverTheOptOut) {
    ASSERT_TRUE(qb::http::test::certs_available());
    qb::io::async::init();
    for (const bool ignore : {false, true}) {
        Peer          peer{true, End::refused_record};
        Outcome const outcome = fetch(GetParam(), peer, false, ignore);
        http1_unclean_end_test::expect_cut(outcome, "HTTP/1.1 response cut by a connection error: ");
        EXPECT_STREQ(outcome.failure.category().name(), "qb.ssl") << (ignore ? "opt-out: " : "") << outcome.text();
    }
}

// The twin over TLS: the reset reaches the client's socket before it read any record. Never a 200, never an empty 502.
TEST_P(CloseDelimitedTls, FailsNamingTheResetABodyWhoseResetArrivedBeforeAnyOctetWasRead) {
    ASSERT_TRUE(qb::http::test::certs_available());
    qb::io::async::init();
    Peer              peer{true, End::reset_unread};
    Outcome const     outcome = fetch(GetParam(), peer);
    std::string const shape   = http1_unclean_end_test::expect_reset_named(outcome);
    std::cout << "[  OUTCOME ] TLS reset before any read: " << shape << '\n';
#if defined(__APPLE__) || defined(__linux__)
    EXPECT_EQ(shape, "the head parsed, then the reset") << outcome.text();
#elif defined(_WIN32)
    EXPECT_EQ(shape, "the octets dropped: Connection lost") << outcome.text();
#endif
}

TEST_P(CloseDelimitedTls, StillFailsTheBodyAResetCutOnceTheCheckIsGivenUp) {
    ASSERT_TRUE(qb::http::test::certs_available());
    qb::io::async::init();
    Peer peer{true, End::reset};
    http1_unclean_end_test::expect_cut_after_head(fetch(GetParam(), peer, false, true), http1_unclean_end_test::reset_error());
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
            // A send buffer far smaller than the body: the kernel cannot take the response whole before the peer's reset
            // -- but under Windows, where one send() is taken whole whatever the buffer (32 MiB at once, measured): the
            // case has its own form there, `reset_under_the_last_of_a_pipeline()`.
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
        router().get("/medium", [](auto ctx) { // 64 KiB: what the two sockets hold between them
            ctx->response().status() = qb::http::status::OK;
            ctx->response().body()   = std::string(std::size_t{64} << 10, 'x');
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
/// with a linger of zero and no shutdown first). @p small_window: its receive buffer at 16 KiB, before the connect.
inline AfterReset
reset_after(std::string const &path, std::size_t const at_least, bool const small_window = true) {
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
    if (small_window)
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

#ifdef _WIN32
/// What the session had done when the raw client reset under its last response, and what it was told (the Windows form).
struct AfterPipelinedReset {
    bool      last_published = false; ///< it had published its last response, a turn of its loop before the reset
    bool      queued_ahead   = false; ///< it still had a response before the last queued when it answered the last
    int       reason         = -1;    ///< the reason the session was told
    int       told           = 0;
    long long pending        = -1; ///< what the session still had queued then: of its last response, not all written
};

/// The Windows form of `reset_after("/large", ...)`. Winsock takes ONE send() whole, whatever its size and the socket's
/// SO_SNDBUF (measured: 32 MiB in 2 ms, the peer reading nothing), and qb-io hands its whole output to one send(): a
/// single response never stays in `out()`, however large. Nor does the write after it: measured, the peer reading
/// nothing, 5 of 5 for each size, after a first write of 1 MiB or more ONE more write is taken whole -- of one octet or
/// of a megabyte --, the socket is no longer reported writable, and the next write is refused (WSAEWOULDBLOCK). So the
/// raw client pipelines three requests and reads nothing: the session writes two responses of 1 MiB -- each handed
/// whole to Winsock, the second once the first left `out()` -- and its last, `Connection: close`, stays in `out()`.
/// The session looks at `out()` only for its LAST response (`close_after_response()`), and a reset under a response
/// before it is not told `ResponseTransmitted` whatever the rule: the client resets once the last response is
/// published and the session's loop has taken a turn with it -- a poll of the socket's writability, so that what
/// stays queued is what Winsock did not take.
inline AfterPipelinedReset
reset_under_the_last_of_a_pipeline() {
    AfterPipelinedReset                              after;
    std::atomic<bool>                                queued_ahead{false}; // the two declared before the server, whose thread writes them
    std::atomic<bool>                                published{false};
    qb::http::test::ServerThread<LastResponseServer> server([&queued_ahead, &published](LastResponseServer &srv) {
        srv.router().get("/ahead", [](auto ctx) { // 1 MiB, the connection kept: far past what the two sockets hold
            ctx->response().status() = qb::http::status::OK;
            ctx->response().body()   = std::string(std::size_t{1} << 20, 'x');
            ctx->complete();
        });
        srv.router().get("/last", [&queued_ahead, &published](auto ctx) {
            // A pipelined response starts when the one before it is all written: nothing of them is queued here.
            queued_ahead             = ctx->session()->has_pending_write();
            ctx->response().status() = qb::http::status::OK;
            ctx->response().body()   = "last";
            ctx->response().set_header("Connection", "close");
            ctx->complete();
            // The session publishes the response as this handler returns: the first callback runs at the tail of that
            // turn of its loop, the second a turn later.
            qb::io::async::defer([&published] { qb::io::async::defer([&published] { published = true; }); });
        });
        if (srv.transport().listen_v4(0, "127.0.0.1") != 0)
            return false;
        srv.start();
        return true;
    });
    EXPECT_TRUE(server.ready());
    qb::io::tcp::socket raw;
    EXPECT_EQ(raw.connect_v4("127.0.0.1", server.port()), 0);
    static_cast<void>(raw.set_nonblocking(true));
    const std::string ahead    = "GET /ahead HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    const std::string request  = ahead + ahead + "GET /last HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    const auto        deadline = steady::now() + 10s;
    for (std::size_t sent = 0; sent < request.size() && steady::now() < deadline;) {
        const int n = raw.write(request.data() + sent, request.size() - sent);
        if (n > 0)
            sent += static_cast<std::size_t>(n);
        else
            std::this_thread::sleep_for(1ms);
    }
    while (!published && steady::now() < deadline)
        std::this_thread::sleep_for(1ms); // it reads nothing: what the session wrote stays where Winsock holds it
    after.last_published = published;
    after.queued_ahead   = queued_ahead;
    struct linger hard{};
    hard.l_onoff  = 1;
    hard.l_linger = 0;
    static_cast<void>(raw.set_optval(SOL_SOCKET, SO_LINGER, hard));
    raw.close(QB_SD_NONE);
    auto      &srv     = server.server();
    const auto told_by = steady::now() + 5s; // its own bound: the end is read even when the wait above ran to its deadline
    while (srv.told == 0 && steady::now() < told_by)
        std::this_thread::sleep_for(1ms);
    after.reason  = srv.reason;
    after.told    = srv.told;
    after.pending = srv.pending;
    return after;
}
#endif

} // namespace http1_unclean_end_test

// `ResponseTransmitted` means the whole response was written to the socket -- all a server can know (Huly
// QB-1284). A peer that resets while the response is still being written to it: not told so.
TEST(Http1UncleanEnd, ASessionWhoseLastResponseWasNotAllWrittenToTheSocketWhenItsPeerResetIsNotToldResponseTransmitted) {
#ifdef _WIN32
    // Winsock takes one send() whole: a last response stays queued only behind writes its peer did not read.
    const auto after = http1_unclean_end_test::reset_under_the_last_of_a_pipeline();
    std::cout << "[   TOLD   ] reset under the delivery: the last of 3 pipelined responses "
              << (!after.last_published ? "NOT published"
                  : after.queued_ahead  ? "published behind one still queued"
                                        : "published, none before it queued")
              << ", " << after.pending << " octets still queued at the reset, reason " << after.reason << '\n';
    ASSERT_TRUE(after.last_published) << "the case proves nothing: the peer reset before the session had published its last response";
    ASSERT_FALSE(after.queued_ahead) << "the case proves nothing: the last response was published behind one still being written";
    ASSERT_EQ(after.told, 1);
    ASSERT_GT(after.pending, 0) << "the case proves nothing: Winsock took the whole last response before the reset -- it was written";
#else
    const auto after = http1_unclean_end_test::reset_after("/large", 4096);
    std::cout << "[   TOLD   ] reset under the delivery: " << after.read << " octets read, reason " << after.reason << '\n';
    ASSERT_GE(after.read, 4096u) << "the case proves nothing: the response never began";
    ASSERT_FALSE(after.eof) << "the case proves nothing: the server delivered its 32 MiB response whole";
    ASSERT_EQ(after.told, 1);
    ASSERT_GT(after.pending, 0) << "the case proves nothing: the kernel took the whole response before the reset -- it was written";
#endif
    EXPECT_NE(after.reason, static_cast<int>(qb::http::DisconnectedReason::ResponseTransmitted))
        << "a response the peer's reset cut under its delivery was told as transmitted";
}

// The pin of what the rule does not say: a 64 KiB response the two sockets hold whole, the peer reading 1 KiB of it
// and resetting -- told `ResponseTransmitted`, written to the socket; the reset, read by the lingering close, is told
// with no error by qb-io (Huly QB-1284: a pin of what qb-io tells, kept green on purpose).
TEST(Http1UncleanEnd, ASessionWhosePeerReadPartOfALastResponseTheSocketsHeldThenResetIsToldResponseTransmitted) {
    const auto after = http1_unclean_end_test::reset_after("/medium", 1024, false);
    std::cout << "[   TOLD   ] reset after 1 KiB of 64 KiB: " << after.read << " octets read, " << after.pending << " still queued, reason "
              << after.reason << '\n';
    ASSERT_GE(after.read, 1024u) << "the case proves nothing: the response never began";
    ASSERT_FALSE(after.eof) << "the case proves nothing: the peer read the whole response";
    ASSERT_EQ(after.told, 1);
    ASSERT_EQ(after.pending, 0) << "the case proves nothing: the sockets did not hold the 64 KiB -- some was still to write";
    EXPECT_EQ(after.reason, static_cast<int>(qb::http::DisconnectedReason::ResponseTransmitted))
        << "a response written whole to the socket was not told so";
}

TEST(Http1UncleanEnd, ASessionWhosePeerResetAfterReadingItsLastResponseIsToldResponseTransmitted) {
    const auto after = http1_unclean_end_test::reset_after("/small", std::size_t{1} << 20);
    std::cout << "[   TOLD   ] reset after the delivery: " << after.read << " octets read, reason " << after.reason << '\n';
    ASSERT_TRUE(after.eof) << "the case proves nothing: the client never read the server's end";
    EXPECT_EQ(after.told, 1);
    EXPECT_EQ(after.reason, static_cast<int>(qb::http::DisconnectedReason::ResponseTransmitted))
        << "a response delivered whole, its peer's reset after it, was not told as written to the socket";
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
TEST(Http1UncleanEnd, ASessionWhoseLoopKillsItsConnectionAfterItsLastResponseWasWrittenIsToldResponseTransmitted) {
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

#if QB_HAS_SSL
namespace http1_unclean_end_test {

class QuietTlsSession;
using QuietTlsServer = qb::http::ssl::Server<QuietTlsSession>;

inline std::atomic<int> quiet_tls_ended{0}; ///< sessions destroyed: each logged its end first

/// A TLS session with no handler of `qb::http::event::disconnected`: the base logs its end (INFO).
class QuietTlsSession : public qb::http::use<QuietTlsSession>::ssl::session<QuietTlsServer> {
public:
    using Base = qb::http::use<QuietTlsSession>::ssl::session<QuietTlsServer>;

    explicit QuietTlsSession(QuietTlsServer &server)
        : Base(server) {}

    ~QuietTlsSession() {
        ++quiet_tls_ended;
    }
};

} // namespace http1_unclean_end_test

// The default line names qb-io's message with its error (Huly QB-1284): a TLS client that ends an idle connection with a
// FIN and no close_notify is told as `stream_truncated`, OpenSSL's reason for it as the message -- matched in the
// wording of the OpenSSL that runs.
TEST(Http1UncleanEnd, ATlsSessionsDefaultLogLineNamesQbIosMessage) {
    ASSERT_TRUE(qb::http::test::certs_available());
    http1_unclean_end_test::quiet_tls_ended = 0;
    std::string received;
    const auto  log = http1_unclean_end_test::log_of([&received] {
        qb::http::test::ServerThread<http1_unclean_end_test::QuietTlsServer> server([](http1_unclean_end_test::QuietTlsServer &srv) {
            srv.router().get("/ping", [](auto ctx) {
                ctx->response().status() = qb::http::status::OK;
                ctx->response().body()   = "pong";
                ctx->complete();
            });
            return srv.listen(qb::io::uri{"tcp://127.0.0.1:0"},
                              qb::io::ssl::Context::server(qb::http::test::ssl_cert_path(), qb::http::test::ssl_key_path()));
        });
        ASSERT_TRUE(server.ready());
        qb::io::tcp::ssl::socket socket{qb::io::ssl::Context::client()};
        socket.set_insecure(); // the test's self-signed identity
        ASSERT_EQ(socket.connect_v4("127.0.0.1", server.port()), 0);
        const std::string request = "GET /ping HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        ASSERT_EQ(socket.write(request.data(), request.size()), static_cast<int>(request.size()));
        static_cast<void>(socket.set_nonblocking(true));
        const auto deadline = http1_unclean_end_test::steady::now() + 5s;
        while (received.find("pong") == std::string::npos && http1_unclean_end_test::steady::now() < deadline) {
            char      buffer[512];
            const int n = socket.read(buffer, sizeof(buffer));
            if (n > 0)
                received.append(buffer, static_cast<std::size_t>(n));
            else
                std::this_thread::sleep_for(1ms);
        }
        socket.quiet_shutdown(); // no close_notify: the idle session reads a TLS end its peer cut
        static_cast<void>(socket.disconnect());
        while (http1_unclean_end_test::quiet_tls_ended == 0 && http1_unclean_end_test::steady::now() < deadline)
            std::this_thread::sleep_for(1ms);
    });
    std::string line;
    if (const auto at = log.find("HTTP/1.1 session disconnected"); at != std::string::npos)
        line = log.substr(at, log.find('\n', at) - at);
    std::cout << "[  LOGGED  ] a TLS end without close_notify: \"" << line << "\"\n";
    ASSERT_NE(received.find("pong"), std::string::npos) << "the case proves nothing: the response never came -- " << received;
    EXPECT_NE(line.find("-> connection error: "), std::string::npos) << line;
    EXPECT_NE(line.find(http1_unclean_end_test::unexpected_eof_reason()), std::string::npos)
        << "the default line does not name qb-io's message: " << line;
}
#endif
#endif

// The socket scan the driver finds the client's socket with (`SocketScan`), on planted probes and records: a handle that
// does not answer fails the find by name within the deadline -- the value asked, whether the record held it -- and every
// later find fails at once with the same words, asking nothing; a value of the record is never asked. The planted case
// counts the deadline once its scan has reached the planted value -- ten seconds at most --, not from the find's start:
// a host that schedules the scan's thread late does not make it fail with another value asked.
TEST(Http1UncleanEnd, TheSocketScanFailsByNameWhenAHandleDoesNotAnswerAndAsksNothingAfter) {
    using http1_unclean_end_test::handle_value;
    using http1_unclean_end_test::SocketScan;
    struct Planted {
        std::mutex              mutex;
        std::condition_variable changed;
        bool                    reached         = false; ///< the scan asks the planted handle
        bool                    reached_in_time = false;
        bool                    released        = false;
        bool                    returned        = false;
        std::atomic<int>        asked{0};
    };
    auto       planted = std::make_shared<Planted>();
    SocketScan scan{{}, 300ms, 3, 32, 1};
    scan.before_deadline = [planted] {
        std::unique_lock lock(planted->mutex);
        planted->reached_in_time = planted->changed.wait_for(lock, 10s, [&planted] { return planted->reached; });
    };
    const auto probe = [planted](handle_value const value) {
        ++planted->asked;
        if (value != 17)
            return false;
        std::unique_lock lock(planted->mutex); // the planted handle: no answer until the case releases it
        planted->reached = true;
        planted->changed.notify_all();
        planted->changed.wait(lock, [&planted] { return planted->released; });
        planted->returned = true;
        planted->changed.notify_all();
        return false;
    };
    const auto first = scan.find(probe);
    EXPECT_TRUE(planted->reached_in_time) << "the scan never reached the planted handle within 10 s";
    EXPECT_TRUE(first.handles.empty());
    EXPECT_NE(first.failure.find("did not come back within 300 ms: it was asking handle value 17, "), std::string::npos) << first.failure;
    EXPECT_NE(first.failure.find("which the record of the 0 handle(s) valid before the first socket did not hold"), std::string::npos)
        << first.failure;
    EXPECT_EQ(planted->asked.load(), 15) << "the values 3 to 17 asked, in order, the scan then waiting on 17";
    const auto second = scan.find(probe);
    EXPECT_EQ(second.failure, first.failure) << "a later find does not fail at once with the same words";
    EXPECT_EQ(planted->asked.load(), 15) << "a later find started a scan";
    {
        std::lock_guard lock(planted->mutex);
        planted->released = true;
    }
    planted->changed.notify_all();
    std::unique_lock lock(planted->mutex);
    EXPECT_TRUE(planted->changed.wait_for(lock, 5s, [&planted] { return planted->returned; })) << "the planted handle never answered";
}

TEST(Http1UncleanEnd, TheSocketScanNeverAsksAHandleItsRecordHolds) {
    using http1_unclean_end_test::handle_value;
    using http1_unclean_end_test::SocketScan;
    auto       asked = std::make_shared<std::vector<handle_value>>();
    SocketScan scan{{9, 4, 12}, 5s, 3, 16, 1};
    const auto found = scan.find([asked](handle_value const value) {
        asked->push_back(value);
        return value == 13;
    });
    EXPECT_TRUE(found.failure.empty()) << found.failure;
    EXPECT_EQ(found.handles, std::vector<handle_value>{13});
    EXPECT_EQ(*asked, (std::vector<handle_value>{3, 5, 6, 7, 8, 10, 11, 13, 14, 15})) << "a value of the record was asked, or one was missed";
}
