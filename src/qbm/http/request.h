/**
 * @file qbm/http/request.h
 * @brief Defines the HTTP Request message class.
 *
 * This file contains the `Request` class, which represents an HTTP request.
 * It inherits from `internal::MessageBase` to include common HTTP message
 * properties like version, headers, and body, and adds request-specific
 * details such as the HTTP method, URI, and parsed cookies.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#pragma once

#include <string>
#include <utility>
#include <vector>

#include <qb/io/uri.h>
#include "./cookie.h"
#include "./message_base.h"
#include "./types.h"

namespace qb::http {
template <typename Session>
class Router;

/**
 * @brief Represents an HTTP request message (owning `std::string` headers / body).
 *
 * Provides access to method, URI, headers, body and cookies. Inherits
 * common message properties from `internal::MessageBase`.
 */
class Request : public internal::MessageBase {
public:
    /** @brief Indicates that this message type is an HTTP request, used by parsers. */
    constexpr static http_type type = HTTP_REQUEST;

private:
    /** @brief The HTTP method of the request (e.g., GET, POST). */
    Method _method;
    /** @brief The URI associated with the request. */
    qb::io::uri _uri;
    /** @brief A collection of cookies parsed from the `Cookie` header of the request. */
    CookieJar _cookies;

    /// How many of @p lines, the `Cookie` fields, the header section sent: the trailer section's come after them.
    [[nodiscard]] std::size_t header_section_cookie_lines(std::vector<std::string> const &lines) const;

public:
    /**
     * @brief Default constructor.
     *
     * Creates an empty HTTP request. The method defaults to `UNINITIALIZED`.
     * The URI, headers, body, and cookies are default-initialized (empty).
     * HTTP version defaults to 1.1 via `MessageBase`.
     */
    Request() noexcept
        : internal::MessageBase()
        , _method(Method::UNINITIALIZED)
        , _uri()
        , _cookies() {
        // MessageBase() is already what MessageBase::reset() makes of a message: resetting it again
        // here was an out-of-line call per message built -- every parse (Huly QB-1073).
    }

    /**
     * @brief Constructs an HTTP request with specified method and URI, and headers and a body when they are given.
     * @param m The HTTP method for the request.
     * @param u The URI for the request (moved).
     * @param h A map of headers for the request (moved); none in the two-argument form.
     * @param b The body content for the request (moved); none in the forms without it.
     * @details Three forms, not one with two defaulted arguments: a request with no body is built without one, where
     *          an empty `Body` was made for the call and moved in (`internal::MessageBase`'s headers-only constructor
     *          says what that cost; Huly QB-1270).
     */
    Request(qb::http::method m, qb::io::uri u)
        : internal::MessageBase()
        , _method(m)
        , _uri(std::move(u)) {}

    Request(qb::http::method m, qb::io::uri u, qb::icase_unordered_map<std::vector<std::string>> h)
        : internal::MessageBase(std::move(h))
        , _method(m)
        , _uri(std::move(u)) {}

    Request(qb::http::method m, qb::io::uri u, qb::icase_unordered_map<std::vector<std::string>> h, Body b)
        : internal::MessageBase(std::move(h), std::move(b))
        , _method(m)
        , _uri(std::move(u)) {}

    /**
     * @brief Constructs an HTTP GET request with specified URI, and headers and a body when they are given.
     * @param u The URI for the request (moved).
     * @param h A map of headers for the request (moved); none in the one-argument form.
     * @param b The body content for the request (moved); none in the forms without it.
     */
    explicit Request(qb::io::uri u)
        : internal::MessageBase()
        , _method(Method::GET)
        , _uri(std::move(u)) {}

    explicit Request(qb::io::uri u, qb::icase_unordered_map<std::vector<std::string>> h)
        : internal::MessageBase(std::move(h))
        , _method(Method::GET)
        , _uri(std::move(u)) {}

    explicit Request(qb::io::uri u, qb::icase_unordered_map<std::vector<std::string>> h, Body b)
        : internal::MessageBase(std::move(h), std::move(b))
        , _method(Method::GET)
        , _uri(std::move(u)) {}

    Request(const Request &) = default;

    Request(Request &&) noexcept = default;

    Request &operator=(const Request &) = default;

    Request &operator=(Request &&) noexcept = default;

    [[nodiscard]] const Method &
    method() const noexcept {
        return _method;
    }
    Method &
    method() noexcept {
        return _method;
    }

    /**
     * @brief Gets a constant reference to the request's URI.
     * @return `const qb::io::uri&` representing the URI.
     */
    [[nodiscard]] const qb::io::uri &
    uri() const noexcept {
        return _uri;
    }

    /**
     * @brief Gets a mutable reference to the request's URI.
     * @return `qb::io::uri&` allowing modification of the URI.
     */
    [[nodiscard]] qb::io::uri &
    uri() noexcept {
        return _uri;
    }

    /**
     * @brief Retrieves a specific query parameter value from the request's URI.
     *
     * If the query parameter has multiple values, `index` specifies which one to retrieve.
     * @tparam QueryNameType The type of the query parameter name (e.g., `const char*`, `std::string_view`).
     * @param name The name of the query parameter.
     * @param index The 0-based index for multi-value parameters. Defaults to 0.
     * @return A constant reference to the query parameter's value if present, otherwise to a process-wide
     *         static empty string. Always safe to keep for the request's lifetime (never a temporary).
     *         For a custom fallback, use `query_or()`.
     */
    template <typename QueryNameType>
    [[nodiscard]] const std::string &
    query(QueryNameType &&name, std::size_t index = 0) const {
        return _uri.query(std::forward<QueryNameType>(name), index);
    }

    /**
     * @brief Retrieves a query parameter value, or `fallback` if absent / `index` is out of bounds.
     *
     * Returns BY VALUE, so the fallback is always safe (no lifetime caveat). A present-but-empty
     * parameter yields the empty value, not the fallback.
     * @param fallback Returned when the parameter is absent (taken by value, moved out on a miss).
     */
    template <typename QueryNameType>
    [[nodiscard]] std::string
    query_or(QueryNameType &&name, std::string fallback, std::size_t index = 0) const {
        return _uri.query_or(std::forward<QueryNameType>(name), std::move(fallback), index);
    }

    /**
     * @brief Gets a mutable reference to the map of all query parameters in the URI.
     * @return A reference to the `qb::io::uri`'s internal query map.
     *         The exact type is `qb::icase_unordered_map<std::vector<std::string>>&`.
     */
    [[nodiscard]] auto &
    queries() noexcept {
        return _uri.queries();
    }

    /**
     * @brief Gets a constant reference to the map of all query parameters in the URI.
     * @return A constant reference to the `qb::io::uri`'s internal query map.
     */
    [[nodiscard]] const auto &
    queries() const noexcept {
        return _uri.queries();
    }

    /**
     * @brief Parses the `Cookie` header from the request and populates the internal `CookieJar`.
     *
     * This method should be called after headers are available (e.g., by a server
     * processing an incoming request). It clears any existing cookies in the jar
     * before parsing. Every `Cookie` field line of the header section is read: HTTP/2 and HTTP/3
     * may split the header into one line per cookie-pair (RFC 9113 8.2.3, RFC 9114 4.2.1), and the
     * lines are read as if joined with "; ", `max_cookie_header_size` applying to the whole (Huly
     * QB-1174). A `Cookie` line of the trailer section is never read (RFC 9110 §6.5.1).
     * If the `Cookie` header is not present or empty, the cookie jar remains empty.
     * A malformed pair -- no '=', an empty or `$`-prefixed name, a control character other than HTAB, a name or a
     * value over its cap -- is dropped and the others kept (`parse_cookies()`): one malformed cookie another host
     * planted does not empty the jar; cookies planted to pass the size cap together still do (the header refused).
     * @throws std::runtime_error past `max_cookie_header_size`, the lines joined; the jar is then empty. The
     *         servers call it under a `try` and serve such a request without cookies (an escaping throw would
     *         reach their `noexcept` handlers and terminate the process).
     */
    void parse_cookie_header();

    /**
     * @brief Retrieves a cookie by its name from the parsed request cookies.
     * @param name The name of the cookie (case-insensitive lookup).
     * @return A `const Cookie*` pointing to the cookie if found, otherwise `nullptr`.
     */
    [[nodiscard]] const Cookie *
    cookie(const std::string &name) const noexcept {
        return _cookies.get(name);
    }

    /**
     * @brief Retrieves the value of a cookie by its name (zero-copy).
     * @param name The name of the cookie (case-insensitive lookup).
     * @return A constant reference to the cookie's value if present, otherwise to a process-wide static
     *         empty string (always safe to keep). For a custom fallback, use `cookie_value_or()`.
     */
    [[nodiscard]] const std::string &
    cookie_value(const std::string &name) const noexcept {
        const Cookie *c = _cookies.get(name);
        return c ? c->value() : detail::empty_string_value;
    }

    /**
     * @brief Retrieves a cookie value, or `fallback` if the cookie is absent.
     * @param name The name of the cookie (case-insensitive lookup).
     * @param fallback Returned when the cookie is absent (taken by value, moved out on a miss).
     * @return The cookie's value (by value) if present, otherwise `fallback`.
     */
    [[nodiscard]] std::string
    cookie_value_or(const std::string &name, std::string fallback) const {
        const Cookie *c = _cookies.get(name);
        return c ? c->value() : fallback;
    }

    /**
     * @brief The value of the first cookie named exactly @p name -- its case included -- in the header section's
     *        `Cookie` lines; empty when there is none.
     * @details The jar folds names: `cookie_value("__Host-x")` is the first pair of ANY case, so a `__host-x` sent
     *          first -- which another host can plant, where a browser protects only the exact `__Host-` prefix --
     *          would be read instead. This reads the lines again (`parse_cookie_pairs()`), the trailer section's
     *          excluded, as `parse_cookie_header()` reads them; nothing is found when the jar holds no such name, of
     *          any case, or when the header was refused.
     * @param name The cookie name, compared byte for byte.
     */
    [[nodiscard]] std::string cookie_value_exact(std::string_view name) const;

    /**
     * @brief Checks if a cookie with the given name exists in the request.
     * @param name The name of the cookie (case-insensitive lookup).
     * @return `true` if the cookie exists, `false` otherwise.
     */
    [[nodiscard]] bool
    has_cookie(const std::string &name) const noexcept {
        return _cookies.has(name);
    }

    /**
     * @brief Gets a constant reference to the `CookieJar` containing all parsed request cookies.
     * @return `const CookieJar&`.
     */
    [[nodiscard]] const CookieJar &
    cookies() const noexcept {
        return _cookies;
    }

    /**
     * @brief Gets a mutable reference to the `CookieJar` associated with this request.
     * Allows direct manipulation of the cookie collection.
     * @return `CookieJar&`.
     */
    [[nodiscard]] CookieJar &
    cookies() noexcept {
        return _cookies;
    }

    /**
     * @brief Resets the request object to a default state.
     *
     * - Sets the HTTP method to `GET`.
     * - Clears the URI (to an empty/default state).
     * - Clears all parsed cookies from the internal `CookieJar`.
     * - Clears the body content.
     * - Calls the `reset()` method of the `MessageBase` base class, which
     *   clears all headers, resets Content-Type, and clears transport metadata.
     */
    void
    reset() noexcept {
        _method = Method::GET;
        _uri    = qb::io::uri{};
        _cookies.clear();
        this->body().clear();
        this->internal::MessageBase::reset();
    }

    /**
     * @brief Sets the HTTP method for the request.
     * @param m The HTTP method to set.
     * @return A reference to the request object.
     *
     * @note Only `with_method` is truly non-throwing; the other
     * `with_*` setters allocate (URI / headers / cookies / body) and
     * therefore cannot be `noexcept` without risking
     * `std::terminate` on allocation failure.
     */
    Request &
    with_method(Method m) noexcept {
        _method = m;
        return *this;
    }

    /**
     * @brief Sets the URI for the request.
     * @param u The URI to set.
     * @return A reference to the request object.
     */
    Request &
    with_uri(qb::io::uri u) {
        _uri = std::move(u);
        return *this;
    }

    /**
     * @brief Adds a header to the request.
     * @param name The name of the header.
     * @param value The value of the header.
     * @return A reference to the request object.
     */
    Request &
    with_header(std::string name, std::string value) {
        this->add_header(std::move(name), std::move(value));
        return *this;
    }

    /**
     * @brief Sets the headers for the request.
     * @param h The headers to set.
     * @return A reference to the request object.
     */
    Request &
    with_headers(qb::icase_unordered_map<std::vector<std::string>> h) {
        this->headers() = std::move(h);
        this->refresh_content_type();
        return *this;
    }

    /**
     * @brief Adds a cookie to the request.
     * @param c The cookie to add.
     * @return A reference to the request object.
     */
    Request &
    with_cookie(const Cookie &c) {
        _cookies.add(c);
        return *this;
    }

    /**
     * @brief Sets the cookies for the request.
     * @param cookies The cookies to set.
     * @return A reference to the request object.
     */
    Request &
    with_cookies(const CookieJar &cookies) {
        _cookies = cookies;
        return *this;
    }

    /**
     * @brief Sets the body for the request.
     * @param b The body to set.
     * @return A reference to the request object.
     */
    template <typename BodyType>
    Request &
    with_body(BodyType &&b) {
        this->body() = std::forward<BodyType>(b);
        return *this;
    }

    /**
     * @brief Using-declaration for `qb::http::Router` template.
     *
     * This declaration makes the `qb::http::Router<Session>` template accessible
     * as `Request::Router<Session>` within contexts where `Request` is known.
     * It does not define a nested Router class but rather aliases the external one.
     */
    template <typename Session>
    using Router = qb::http::Router<Session>;
};

/** @brief Shorthand alias for `Request`. */
using request = Request;
} // namespace qb::http

namespace qb::allocator {
/**
 * @brief HTTP Request serialization specialization
 *
 * Formats the HTTP request according to the HTTP/1.1 specification,
 * including method, URI, headers, and body. Used to serialize requests
 * for transmission over the network.
 *
 * The implementation handles all aspects of HTTP request formatting:
 * - Request line with method, URI, query parameters, and HTTP version
 * - Header fields with proper formatting
 * - Content-Length header for the body
 * - Body content if present
 *
 * @param r HTTP request to serialize
 * @return Reference to the pipe for method chaining
 * @throws std::length_error if the message exceeds qb::http::protocol_limits, or if the
 *         request-target carries a byte the request line cannot (SP, a control byte, DEL).
 */
template <>
pipe<char> &pipe<char>::put<qb::http::Request>(const qb::http::Request &r);

/**
 * @brief HTTP Request head serialization: the request line and header section of
 *        `r.message`, and nothing after them (see `qb::http::MessageHead`).
 * @param r The request to serialize without its content
 * @return Reference to the pipe for method chaining
 * @throws std::length_error on the same validation failures as the full serialization.
 */
template <>
pipe<char> &pipe<char>::put<qb::http::MessageHead<qb::http::Request>>(const qb::http::MessageHead<qb::http::Request> &r);
} // namespace qb::allocator

namespace qb::http::detail {

/**
 * @brief Why a client cannot send a request for @p uri, in words that end a sentence, or `nullptr` when it can.
 *
 * The checks the HTTP/1.1 serializer makes on a request's target, for the clients that never serialize one: a URI that
 * failed to parse names no target; a path and a query longer together than `MAX_URL_LENGTH` are refused; and a query --
 * kept as written, where the path holds path characters only -- may not carry SP, a control byte or DEL raw (RFC 9112
 * section 3.2; RFC 9113 section 8.3.1 and RFC 9114 section 4.3.1 take `:path` from the same grammar). The three clients
 * refuse such a request where it is pushed: sent, a control byte in `:path` ends an HTTP/2 connection and its requests.
 */
[[nodiscard]] const char *unsendable_target(const qb::io::uri &uri) noexcept;

} // namespace qb::http::detail
