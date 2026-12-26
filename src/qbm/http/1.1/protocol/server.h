/**
 * @file qbm/http/1.1/protocol/server.h
 * @brief HTTP/1.1 server protocol implementation for qb-io framework
 *
 * This file provides HTTP/1.1 server-side protocol handling built on top of
 * the qb-io asynchronous framework. It includes:
 *
 * - HTTP/1.1 request parsing and processing
 * - Cookie parsing from Cookie headers
 * - Asynchronous request handling through callbacks
 * - Integration with the base HTTP/1.1 protocol parser
 * - Request routing and response generation
 *
 * @note The historic `server_view` template used `std::string_view`-based
 *       request storage to avoid header-copy allocations. It has been
 *       retired in favour of a single owning implementation: the async
 *       processing model of `qbm-http` (shared `Context`, lifecycle
 *       hooks, middleware chain, coroutine plan) fundamentally requires
 *       that request data outlive the socket read that produced it,
 *       which is incompatible with view semantics (the qb-io input pipe
 *       can `memmove`/reallocate between reads).
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#pragma once
#include "../../logger.h" // For LOG_HTTP_WARN - SECURITY FIX: Required for exception logging
#include "../../request.h"
#include "./base.h"

namespace qb::protocol::http {
/**
 * @brief HTTP server protocol implementation
 * @tparam IO_Handler Handler type for I/O operations
 *
 * This class implements the HTTP protocol for server-side operations.
 * It handles HTTP request parsing and dispatches the parsed requests
 * to the IO handler for processing. Request data is owned
 * (`std::string`-backed) so handlers may safely move the request
 * into long-lived structures (async chain, shared context,
 * coroutine frames, etc.).
 */
template <typename IO_Handler>
class server : public base<IO_Handler, qb::http::Request> {
    using base_t = base<IO_Handler, qb::http::Request>;

public:
    server() = delete;

    /**
     * @brief Constructor with IO handler
     * @param io IO handler for network operations
     *
     * Creates an HTTP server protocol handler attached to the provided
     * IO handler, which manages the underlying socket connections.
     */
    explicit server(IO_Handler &io)
        : base_t(io) {}

    using request = qb::http::Request;

    /**
     * @brief Process an incoming HTTP request
     * @param size Size of the incoming message
     *
     * This method is called when a complete HTTP request is received.
     * It parses the request data using the HTTP parser, then routes it
     * to the appropriate handler based on the request path and method.
     * The response is automatically sent back to the client.
     *
     * @security All cookie parsing exceptions are caught to prevent std::terminate() in noexcept context: a Cookie
     * header over max_cookie_header_size (the one refusal; a malformed pair is dropped) is logged, cookies left empty.
     * Cookies there is no memory for are no such header: the request is answered 503, never handed over (Huly QB-1284).
     */
    void
    onMessage(std::size_t size) noexcept final {
        auto &request_obj = this->_http_obj.get_parsed_message();
        // Parse cookies from the Cookie header
        // SECURITY: Wrap in try/catch - parse_cookie_header() can throw std::runtime_error
        try {
            if (qb::http::detail::header_section::has_cookie(this->_http_obj)) // without one, a new request's jar is what it reads
                request_obj.parse_cookie_header();
        } catch (std::bad_alloc const &) {
            // Without its cookies the application would judge another request -- a session refused, a token missing.
            this->refuse_complete_message(qb::http::status::SERVICE_UNAVAILABLE);
            return;
        } catch (const std::exception &e) {
            // Log error but continue processing request without cookies
            // This prevents std::terminate() in noexcept context
            LOG_HTTP_WARN("Failed to parse Cookie header: " << e.what());
        } catch (...) {
            LOG_HTTP_WARN("Failed to parse Cookie header: unknown exception");
        }
        _dispatching = size;
        try {
            this->_io.on(std::move(request_obj));
        } catch (...) { // what the io's handler did not contain ends its connection, never the process (Huly QB-1284)
            base_t::parser_type::refuse_for_exception(&this->_http_obj);
            qb::http::detail::refuse_both(*this, this->_io);
        }
        _dispatching = 0;
        // Reset the parser without consuming (pipe API might have changed)
        this->_http_obj.reset();
    }

    /**
     * @brief The input bytes of the request being handed to the io, 0 outside that call: what of the io's input
     *        buffer is that request's own. A session answering it there knows from it whether another request
     *        follows in the buffer (a drain's last answer, Huly QB-167).
     */
    [[nodiscard]] std::size_t
    dispatching_size() const noexcept {
        return _dispatching;
    }

    /// Whether a request follows the one being handed over, or answered since (Huly QB-1280): during the hand-over, bytes
    /// in the io's input past that request's own -- @p input is the input's size; outside it, a message begun: a chunked
    /// body leaves no byte in the input between two reads, so the input's size says nothing there.
    [[nodiscard]] bool
    request_follows(std::size_t input) const noexcept {
        return _dispatching != 0 ? input > _dispatching : this->message_begun();
    }

private:
    std::size_t _dispatching = 0;
};
} // namespace qb::protocol::http
