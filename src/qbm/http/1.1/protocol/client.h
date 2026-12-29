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
#include <string>
#include <system_error>

#include <qb/io/tcp/ssl/error.h> // qb::io::ssl::error::stream_truncated: a TLS stream its peer closed without close_notify

#include "../../logger.h" // For LOG_HTTP_WARN - SECURITY FIX: Required for exception logging
#include "../../response.h"
#include "./base.h"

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
    explicit client(IO_Handler &io)
        : base_t(io) {}

    using response = qb::http::Response;

    /**
     * @brief Process an incoming HTTP response
     * The framer supplies a byte count that this handler ignores.
     *
     * The parser has already assembled the response. This handler
     * reads its Set-Cookie fields and hands the response to the client.
     * The parser resets after delivery.
     *
     * An allocation failure during cookie parsing fails the request.
     * Other exceptions from cookie parsing are logged and suppressed.
     */
    void
    onMessage([[maybe_unused]] std::size_t size) noexcept final {
        auto &response_obj = this->_http_obj.get_parsed_message();
        // Octets are behind the response, and no request that could have asked for them was written: its connection is not
        // kept (RFC 9112 §6.3, §9.2; Huly QB-1471). An interim response has the final one behind it, and its io reads no
        // `keep_alive` of it, nor of a 101, which ends HTTP/1.1 there.
        if constexpr (requires(IO_Handler &io) { io.http1_unasked_octets(); }) {
            if (this->_io.in().size() > size && this->holds_more_than_line_ends(size)) [[unlikely]]
                response_obj.keep_alive = false;
        }
        // Parse cookies from the Set-Cookie headers
        // SECURITY: Wrap in try/catch - parse_set_cookie_headers() can throw
        try {
            response_obj.parse_set_cookie_headers();
        } catch (std::bad_alloc const &) {
            // Handed over without them, the cookies the server set would be lost without a word: the request fails, for memory.
            base_t::parser_type::refuse_for_exception(&this->_http_obj);
            this->not_ok();
            return; // the refusal is what cut_of() reads
        } catch (const std::exception &e) {
            // Log error but continue processing response without cookies
            // This prevents std::terminate() in noexcept context
            LOG_HTTP_WARN("Failed to parse Set-Cookie headers: " << e.what());
        } catch (...) {
            LOG_HTTP_WARN("Failed to parse Set-Cookie headers: unknown exception");
        }
        try {
            this->_io.on(std::move(response_obj));
        } catch (...) { // what the io's handler did not contain ends its connection, never the process (Huly QB-1284)
            base_t::parser_type::refuse_for_exception(&this->_http_obj);
            qb::http::detail::refuse_both(*this, this->_io);
            return; // the refusal is what cut_of() reads
        }
        this->_http_obj.reset();
    }

    /// Whether @p event ends the connection as a body its close delimits ends (RFC 9112 §6.3): the peer's end (reason 0)
    /// with no error -- qb-io tells, the protocol decides. RFC 9112 §8 leaves such a response incomplete when the
    /// connection reports an error at its close, and §9.8 holds it complete over TLS only once a valid closure alert was
    /// received: qb-io tells a TLS end without the peer's close_notify with an error of its own,
    /// `qb::io::ssl::error::stream_truncated`, a fatal alert or a record the session refuses with OpenSSL's ("qb.ssl"),
    /// a reset or the loop's kill with the system's; the close_notify alone is a clean end (Huly QB-1284).
    /// @p ignore_tls_truncation (the clients' option of that name, off by default) tolerates `stream_truncated` and no
    /// other error: a TLS stream closed without close_notify then ends the body as a FIN does -- a truncation whoever can
    /// close the TCP connection can make, accepted as the whole body. A reset, a TLS failure, the loop's kill still cut it.
    [[nodiscard]] bool
    ends_cleanly(qb::io::async::event::disconnected const &event, bool ignore_tls_truncation = false) const noexcept {
        return event.reason == 0 && (!event.error_code || (ignore_tls_truncation && truncation(event.error_code)));
    }

    /// The error @p event tells, for people (`qb::http::detail::error_text()`); empty when there is no memory for it.
    [[nodiscard]] static std::string
    error_text(qb::io::async::event::disconnected const &event) noexcept {
        return qb::http::detail::logged_error_text(event.error_code, event.message);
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
    /// one, which once its header section is read fails for nothing else but memory. A response there was no memory to keep --
    /// a field, a chunk, the body --: that, the failure `std::errc::not_enough_memory`. qb-io's read cap, with the value that cut
    /// it, when the body met it -- a limit of none, or one raised past the cap: a declared length the cap cannot hold behind
    /// its header section, a chunked body's octets --, when the header section alone is past it (Huly QB-1435), or when the connection ended
    /// for a full input buffer (`buffer_overflow`,
    /// @p event's reason) once the header section was read. A header or a trailer section longer than its field limits allow,
    /// with that bound (Huly QB-1280). A limit of none is never named. Once the header section was read, the error the peer's
    /// end came with, whatever frames the body -- a reset, a TLS failure, the loop's kill, or over TLS the close_notify that
    /// never came
    /// (`stream_truncated`), unless @p ignore_tls_truncation and the body is the one the close delimits --, the failure
    /// that error. Nothing named otherwise: the error the connection ended with, or `client_errc::protocol` for a
    /// response the protocol refused -- qb-io's `protocol_error`, or the parser's refusal alone when qb-io ended the
    /// connection with no reason of its own, which it does when the client's output was still queued (an upload) --,
    /// `client_errc::connection_closed` for any other end. Never throws: a text there is no memory for is cut short, or
    /// empty (Huly QB-1284).
    [[nodiscard]] cut
    cut_of(qb::io::async::event::disconnected const &event, bool ignore_tls_truncation = false) const noexcept {
        using qb::http::detail::digits;
        using qb::http::detail::reason_text;
        const auto limit          = this->_http_obj.max_body_size();
        const auto past_the_limit = [limit] {
            return cut{
                reason_text("HTTP/1.1 response body exceeds the client's limit of ", digits(limit), " bytes"),
                make_error_code(qb::http::client_errc::body_limit)
            };
        };
        const auto nothing = [this, &event] {
            if (event.error_code)
                return cut{{}, event.error_code};
            const bool refused = event.reason == static_cast<int>(qb::io::async::event::disconnect_reason::protocol_error) || !this->ok();
            return cut{{}, make_error_code(refused ? qb::http::client_errc::protocol : qb::http::client_errc::connection_closed)};
        };
        const auto capped =
            [](std::size_t const cap) { // the build's constant is named where the cap is the build's, not where the io set its own
                return cut{
                    reason_text("HTTP/1.1 response exceeds the connection's read buffer cap of ", digits(cap), " bytes",
                                cap == QB_MAX_READ_BUFFER_SIZE ? " (QB_MAX_READ_BUFFER_SIZE)" : ""),
                    make_error_code(qb::http::client_errc::read_cap)
                };
            };
        const bool refused = this->_http_obj.refusal_status() == HTTP_STATUS_PAYLOAD_TOO_LARGE;
        if (refused && this->_http_obj.body_bound() < limit)
            return capped(this->judged_cap());
        if (refused && limit != std::numeric_limits<std::size_t>::max())
            return past_the_limit();
        if (this->_http_obj.refusal_status() == HTTP_STATUS_SERVICE_UNAVAILABLE)
            return {
                reason_text("HTTP/1.1 response refused: there is no memory to keep it"), std::make_error_code(std::errc::not_enough_memory)
            };
        if (this->header_past_cap())
            return capped(this->judged_cap());
        if (const auto section = this->_http_obj.section_cut(); section != 0)
            return {
                reason_text("HTTP/1.1 response ", this->_http_obj.headers_completed() ? "trailer" : "header", " section exceeds the ",
                            digits(section), " octets its field limits allow"),
                make_error_code(qb::http::client_errc::protocol)
            };
        if (this->_http_obj.refusal_status() == HTTP_STATUS_INTERNAL_SERVER_ERROR || !this->_http_obj.headers_completed())
            return nothing(); // the io's handler threw; or no response was read whole enough for its body to be cut
        if (event.reason == static_cast<int>(qb::io::async::event::disconnect_reason::buffer_overflow))
            return capped(this->read_cap());
        const bool close_delimited = http_message_needs_eof(&this->_http_obj);
        if (close_delimited && !this->ok() && limit != std::numeric_limits<std::size_t>::max())
            return past_the_limit();
        if (event.reason != 0)
            return nothing();
        if (event.error_code && !truncation(event.error_code))
            return {reason_text("HTTP/1.1 response cut by a connection error: ", error_text(event)), event.error_code};
        if (event.error_code && !(close_delimited && ignore_tls_truncation))
            return {reason_text("HTTP/1.1 response cut: the TLS connection ended without the server's close_notify"), event.error_code};
        return nothing();
    }

    /// The text of what cut the response a connection lost (`cut_of()`), named for the clients' errors -- empty for any
    /// other end.
    [[nodiscard]] std::string
    cut_by(qb::io::async::event::disconnected const &event, bool ignore_tls_truncation = false) const noexcept {
        return cut_of(event, ignore_tls_truncation).text;
    }

    /// The answer a one-shot request gets when its response failed: 502, the bound or the end that cut it as its text/plain body
    /// -- or, when no cut is named and the connection ended with an error (before a response began, or after a head under
    /// a reason of the io's own), that error (`Connection lost: ` and its message) --, and `Response::failure` the error it
    /// failed with (Huly QB-1284). Never throws: with no memory for the text, the status and the error alone.
    [[nodiscard]] qb::http::Response
    failed_response(qb::io::async::event::disconnected const &event, bool ignore_tls_truncation = false) const noexcept {
        qb::http::Response response{qb::http::status::BAD_GATEWAY};
        auto               why = cut_of(event, ignore_tls_truncation);
        if (why.text.empty() && event.error_code)
            why.text = qb::http::detail::reason_text("Connection lost: ", error_text(event));
        response.failure = why.failure;
        if (!why.text.empty()) {
            try {
                response.body() = std::move(why.text);
                response.set_header("content-type", "text/plain");
            } catch (std::exception const &) {
                // left out, as said above
            }
        }
        return response;
    }

private:
    /// Whether @p error is what qb-io tells for a TLS stream its peer closed without close_notify (Huly QB-1284).
    [[nodiscard]] static bool
    truncation(std::error_code const &error) noexcept {
        return error == qb::io::ssl::error::stream_truncated;
    }
};

} // namespace qb::protocol::http
