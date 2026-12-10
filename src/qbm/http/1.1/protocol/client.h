/**
 * @file qbm/http/1.1/protocol/client.h
 * @brief HTTP/1.1 client protocol implementation for qb-io framework
 *
 * This file provides HTTP/1.1 client-side protocol handling built on top of
 * the qb-io asynchronous framework. It includes:
 *
 * - HTTP/1.1 response parsing and processing
 * - Cookie parsing from Set-Cookie headers
 * - Asynchronous response handling through callbacks
 * - Integration with the base HTTP/1.1 protocol parser
 *
 * @note The previous `client_view` (string_view-based response handling)
 *       has been retired for the same reasons as `server_view`:
 *       the qb-io input pipe may relocate bytes between reads, and the
 *       asynchronous pipeline (shared `Context`, middleware chain,
 *       coroutine plan) requires response data to outlive the socket
 *       read that produced it.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#pragma once
#include <string_view>
#include <system_error>

#include "../../logger.h" // For LOG_HTTP_WARN - SECURITY FIX: Required for exception logging
#include "../../response.h"
#include "./base.h"
#ifdef QB_HAS_SSL
#include <openssl/ssl.h> // SSL_get_shutdown(): over TLS a body its connection's close delimits ends at the peer's close_notify
#endif

namespace qb::protocol::http {

/**
 * @brief HTTP/1.1 client-side protocol handler.
 * @tparam IO_Handler qb-io handler type that owns the underlying socket and
 *                    receives parsed responses via its @c on() overloads.
 *
 * Specializes the shared HTTP/1.1 @ref base parser for @ref qb::http::Response,
 * driving response parsing for an outbound connection. Each completed response
 * has its Set-Cookie headers parsed before being handed to the IO handler.
 *
 * @ingroup Http
 */
template <typename IO_Handler>
class client : public base<IO_Handler, qb::http::Response> {
    using base_t = base<IO_Handler, qb::http::Response>;

public:
    /**
     * @brief Default constructor is deleted
     *
     * HTTP client must be constructed with an IO handler.
     */
    client() = delete;

    /**
     * @brief Constructor with IO handler
     * @param io IO handler for network operations
     *
     * Creates an HTTP client protocol handler attached to the provided
     * IO handler, which manages the underlying socket connections.
     */
    explicit client(IO_Handler &io) noexcept
        : base_t(io) {}

    using response = qb::http::Response;

    /**
     * @brief Process an incoming HTTP response
     * @param size Size of the incoming message
     *
     * This method is called when a complete HTTP response is received from a server.
     * It parses the response data using the HTTP parser, then passes the
     * response to the client's callback handler.
     *
     * @security CRITICAL FIX: All cookie parsing exceptions are caught to prevent
     * std::terminate() in noexcept context. Malformed cookies are logged and ignored.
     */
    void
    onMessage(std::size_t) noexcept final {
        auto &response_obj = this->_http_obj.get_parsed_message();
        // Parse cookies from the Set-Cookie headers
        // SECURITY: Wrap in try/catch - parse_set_cookie_headers() can throw
        try {
            response_obj.parse_set_cookie_headers();
        } catch (const std::exception &e) {
            // Log error but continue processing response without cookies
            // This prevents std::terminate() in noexcept context
            LOG_HTTP_WARN("Failed to parse Set-Cookie headers: " << e.what());
        } catch (...) {
            LOG_HTTP_WARN("Failed to parse Set-Cookie headers: unknown exception");
        }
        this->_io.on(std::move(response_obj));
        this->_http_obj.reset();
    }

    /// Whether @p event ends the connection as a body its close delimits ends (RFC 9112 §6.3): the peer's close (reason 0)
    /// with no error, and over TLS with the peer's close_notify read. RFC 9112 §8 leaves such a response incomplete when the
    /// connection reports an error at its close, and §9.8 holds it complete over TLS only once a valid closure alert was
    /// received. qb-io tells the peer's reason, 0, for a read that failed too (a reset) and for a watcher its loop killed,
    /// with their error. A TLS stream its peer closed without the alert it tells today as a clean end -- the TLS session
    /// says which, asked before the transport is closed -- and soon with an error of its own (`tls_truncation()`): both
    /// are a truncation, and an error of any other kind cuts the body whatever the TLS session says (Huly QB-1284).
    /// @p ignore_tls_truncation (the clients' option of that name, off by default) gives up the truncation check alone: a
    /// TLS stream closed without close_notify then ends the body as a FIN does -- a truncation whoever can close the TCP
    /// connection can make, accepted as the whole body. A reset, any other error, the loop's kill still cut it.
    [[nodiscard]] bool
    ends_cleanly(qb::io::async::event::disconnected const &event, bool ignore_tls_truncation = false) const noexcept {
        if (event.reason != 0)
            return false;
        if (event.error_code)
            return ignore_tls_truncation && tls_truncation(event.error_code);
        return ignore_tls_truncation || closure_alert_read();
    }

    /// What cut a response its connection lost (Huly QB-1248, QB-1284): `text`, for people, names the bound or the end --
    /// empty where nothing is named --, and `failure` is the error the client fails the request with
    /// (`Response::failure`): the system's for a connection error, a `qb::http::client_errc` otherwise.
    struct cut {
        std::string     text;
        std::error_code failure;
    };

    /// The bound or the end that cut the response a connection lost (`cut`). The body limit when the parser refused the
    /// body on it: a declared length before a byte of it is read, a chunked body as its bytes pass it, a close-delimited
    /// one, which once its header section is read fails for nothing else. qb-io's read cap when the connection ended for
    /// a full input buffer (`buffer_overflow`, @p event's reason) once the header section was read: a response is held
    /// whole until it completes, so a body under the limit is cut there -- under a limit of none, or one raised past the
    /// cap. A limit of none is never named. Once the header section was read, the end the peer's close came with,
    /// whatever frames the body: the error -- a reset, the loop's kill --, or over TLS the close_notify that never came,
    /// unless @p ignore_tls_truncation and the body is the one the close delimits. Nothing named otherwise: the error the
    /// connection ended with, or `client_errc::protocol` for a response the protocol refused (qb-io's `protocol_error`),
    /// `client_errc::connection_closed` for any other end.
    [[nodiscard]] cut
    cut_of(qb::io::async::event::disconnected const &event, bool ignore_tls_truncation = false) const {
        const auto limit   = this->_http_obj.max_body_size();
        const auto named   = "HTTP/1.1 response body exceeds the client's limit of " + std::to_string(limit) + " bytes";
        const auto nothing = [&event] {
            if (event.error_code)
                return cut{{}, event.error_code};
            return cut{
                {},
                event.reason == static_cast<int>(qb::io::async::event::disconnect_reason::protocol_error)
                    ? make_error_code(qb::http::client_errc::protocol)
                    : make_error_code(qb::http::client_errc::connection_closed)
            };
        };
        if (this->_http_obj.refusal_status() == HTTP_STATUS_PAYLOAD_TOO_LARGE && limit != std::numeric_limits<std::size_t>::max())
            return {named, make_error_code(qb::http::client_errc::body_limit)};
        if (!this->_http_obj.headers_completed())
            return nothing();
        if (event.reason == static_cast<int>(qb::io::async::event::disconnect_reason::buffer_overflow))
            return {
                "HTTP/1.1 response exceeds the connection's read buffer cap of " + std::to_string(QB_MAX_READ_BUFFER_SIZE)
                    + " bytes (QB_MAX_READ_BUFFER_SIZE)",
                make_error_code(qb::http::client_errc::read_cap)
            };
        const bool close_delimited = http_message_needs_eof(&this->_http_obj);
        if (close_delimited && !this->ok() && limit != std::numeric_limits<std::size_t>::max())
            return {named, make_error_code(qb::http::client_errc::body_limit)};
        if (event.reason != 0)
            return nothing();
        if (event.error_code && !tls_truncation(event.error_code))
            return {"HTTP/1.1 response cut by a connection error: " + event.error_code.message(), event.error_code};
        const bool truncated = event.error_code ? true : !closure_alert_read();
        if (truncated && !(close_delimited && ignore_tls_truncation))
            return {
                "HTTP/1.1 response cut: the TLS connection ended without the server's close_notify",
                event.error_code ? event.error_code : make_error_code(qb::http::client_errc::tls_truncated)
            };
        return nothing();
    }

    /// The text of what cut the response a connection lost (`cut_of()`), named for the clients' errors -- empty for any
    /// other end.
    [[nodiscard]] std::string
    cut_by(qb::io::async::event::disconnected const &event, bool ignore_tls_truncation = false) const {
        return cut_of(event, ignore_tls_truncation).text;
    }

    /// The answer a one-shot request gets when its response failed: 502, the bound or the end that cut it as its text/plain body
    /// -- or, before a response began, the error the connection ended with (`Connection lost: ` and its message) --, and
    /// `Response::failure` the error it failed with (Huly QB-1284).
    [[nodiscard]] qb::http::Response
    failed_response(qb::io::async::event::disconnected const &event, bool ignore_tls_truncation = false) const {
        qb::http::Response response{qb::http::status::BAD_GATEWAY};
        auto               why = cut_of(event, ignore_tls_truncation);
        if (why.text.empty() && event.error_code)
            why.text = "Connection lost: " + event.error_code.message();
        response.failure = why.failure;
        if (!why.text.empty()) {
            response.body() = std::move(why.text);
            response.set_header("content-type", "text/plain");
        }
        return response;
    }

private:
    /// Whether @p error is the one qb-io tells, once it tells one, for a TLS stream its peer closed without close_notify:
    /// `qb::io::ssl::error::stream_truncated` (<qb/io/tcp/ssl/error.h>, category "qb.ssl.stream"), which the qb-io lot of
    /// Huly QB-1284 introduces. That header is not in this tree yet: the category is compared by its name here, the one
    /// place to switch to the value when the composition brings it. Until then qb-io tells that end with no error, and
    /// `closure_alert_read()` judges it.
    [[nodiscard]] static bool
    tls_truncation(std::error_code const &error) noexcept {
        return error && std::string_view(error.category().name()) == "qb.ssl.stream";
    }

    /// Over TLS, whether the peer's close_notify was read (`SSL_RECEIVED_SHUTDOWN`); true on a transport without one.
    [[nodiscard]] bool
    closure_alert_read() const noexcept {
#ifdef QB_HAS_SSL
        if constexpr (requires(IO_Handler &io) { io.transport().ssl_handle(); }) {
            SSL const *const session = this->_io.transport().ssl_handle();
            return session != nullptr && (SSL_get_shutdown(session) & SSL_RECEIVED_SHUTDOWN) != 0;
        } else
#endif
        {
            return true;
        }
    }
};

} // namespace qb::protocol::http
