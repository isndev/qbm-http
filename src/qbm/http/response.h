/**
 * @file qbm/http/response.h
 * @brief Defines the HTTP Response message class.
 *
 * This file contains the `Response` class, representing an HTTP response.
 * It inherits from `internal::MessageBase` for common message properties
 * and adds response-specific details like status code, reason phrase, and
 * methods for managing `Set-Cookie` headers via an internal `CookieJar`.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#pragma once

#include <algorithm>
#include <charconv>
#include <concepts>
#include <exception>
#include <new>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <type_traits>
#include <utility>
#include <vector>

#include "./cookie.h"
#include "./message_base.h"
#include "./types.h"

namespace qb::http {
/**
 * @brief Why an HTTP client made a response itself instead of receiving one from a server -- `Response::failure`
 *        (Huly QB-1284). A connection error is not one of these: the failure is then the error qb-io told -- the
 *        system's (`std::errc::connection_reset`, ...), over TLS `qb::io::ssl::error::stream_truncated` or OpenSSL's --,
 *        and the request may have been processed. Each value says what the application may do; the status is the
 *        protocol's, named per client where they differ. Values are appended, never renumbered.
 * @details The one rule an application can rely on -- `safe_to_send_again()` reads it --: `unavailable` and
 *          `not_processed` are the only values of an application's request no server processed -- safe to send again
 *          --; every other failure of a request that was written may have been processed. On the redirect follower's
 *          reply, a chain with an answered hop (`RedirectReply::hops` not empty: a server processed the request) ends
 *          with neither: `connection_closed`.
 *          Three values can be of a request that was not written, each told by its status: `refused` -- the client
 *          never sent it: 400 --, `cancelled` -- the application gave it up --, and `timeout` of a request still queued
 *          -- HTTP/1.1: 408 queued, 504 once written; HTTP/2 and HTTP/3 give 408 for both, so the value alone does not
 *          tell a queued timeout from an in-flight one there.
 */
enum class client_errc {
    /// The client refused the request before writing it: send it again only changed. 400 -- a scheme other than http or
    /// https, a request-target it cannot send, a URI with no host, another origin than the persistent client's, a body it
    /// cannot code (an unknown `Content-Encoding`), a field its serializer refuses (a redirect to another scheme is no
    /// hop: the chain ends at the redirect). One site refuses a request whose head and body have left: HTTP/2's reset of its own stream for a
    /// trailer section past the server's SETTINGS_MAX_HEADER_LIST_SIZE in force when it leaves, or one that fails to
    /// encode, 502 -- there `refused` promises nothing about processing
    refused = 1,
    /// The request was never written: safe to send again. 503 -- no connection could be made (refused, unreachable, its
    /// deadline, a TLS handshake refused: the cause named in the text, OpenSSL's reason for a handshake), a persistent
    /// client not connected (automatic reconnection off) or gone (a push awaited after its destruction), its pending
    /// limit reached, its connection closing, a request queued behind the one in flight when that connection ended --
    /// the connection's last stream identifier used or a GOAWAY read with reconnection off, the reconnection attempts
    /// exhausted --; https in a build without TLS. HTTP/2: a header list past the server's SETTINGS_MAX_HEADER_LIST_SIZE
    /// (safe to send again, and refused again unchanged). HTTP/3: a request queued or pushed once the server is shutting
    /// down (its GOAWAY), a stream the transport would not open. A request there was no memory to send, of which nothing left
    unavailable,
    /// The request's deadline passed: it may have been processed. HTTP/1.1: 504 once written, 408 while queued; HTTP/2
    /// and HTTP/3: 408 for both -- the text says which: "while pending" is a request that never left the queue
    timeout,
    /// The response body exceeded the client's limit -- on HTTP/2 and HTTP/3 the client reset the stream for it: 502
    body_limit,
    /// The response exceeded the connection's read buffer cap, QB_MAX_READ_BUFFER_SIZE (HTTP/1.1): 502
    read_cap,
    /// The connection ended before the response completed with no error of its own: the request may have been
    /// processed. HTTP/1.1: 502 -- a FIN before the response began or inside a body its length or its chunks frame --,
    /// 503 for the application's own `disconnect()`; HTTP/2: 503 -- its end, `disconnect()`, the client's destruction,
    /// and a GOAWAY carrying an error for a stream at or below its last identifier, that error named in the text;
    /// HTTP/3: 503 -- every end of its connection (QUIC tells no error), `disconnect()`, the client's destruction, a
    /// connection that ended during the request's submission once its stream was opened; HTTP/2 and HTTP/3: 503 for a
    /// stream on which a response had begun and which a GOAWAY then places above its identifier (a server that
    /// contradicts itself: the client claims nothing), the text saying so
    connection_closed,
    /// The client cannot take the server's response: 502 -- one its protocol refused (a malformed head or framing, while
    /// the request was still being written included; on HTTP/2 the stream the client reset for it), a protocol switch
    /// the request did not offer, a `Content-Encoding` it cannot decode; HTTP/3: the stream the client refused (a
    /// malformed response -- its own validator's or nghttp3's --, a field or a section past its limits); HTTP/2 and
    /// HTTP/3: 503 for the connection the client ended for an error of the server's
    protocol,
    /// The server says it did not process the request, and nothing of a response was received on its stream: safe to
    /// send again. HTTP/2: 502 for RST_STREAM(REFUSED_STREAM) (RFC 9113 §8.7), 503 for a stream above a GOAWAY's last
    /// stream identifier (§6.8); HTTP/3: 502 for H3_REQUEST_REJECTED (RFC 9114 §4.1.1), 503 for a request at or above a
    /// GOAWAY's identifier (§5.2). A stream on which a response had begun is never this: `connection_closed` or `stream_reset`
    not_processed,
    /// The server reset the request's stream with another code, or refused it once a response had begun on it, the code
    /// named in the text: the request may have been processed. HTTP/2 and HTTP/3: 502
    stream_reset,
    /// The application gave the request up. HTTP/2: 502, a request a push that threw takes back (its answer unheard);
    /// HTTP/3: 499, `cancel_request()`
    cancelled,
};

/// The category of `client_errc`: "qb.http.client". Defined in the library, out of line: a category is compared by its
/// address, and an inline one has an instance in every image that hides inline symbols -- a failure the library made
/// compared false with the application's own value. Constant-initialized and never destroyed, as qb-io's
/// categories are: usable at any time, before or after `main()` (Huly QB-1284).
[[nodiscard]] std::error_category const &client_category() noexcept;

[[nodiscard]] inline std::error_code
make_error_code(client_errc value) noexcept {
    return {static_cast<int>(value), client_category()};
}

/// The one rule of `client_errc`'s values (its @details), as the one function that reads it: true for `unavailable`
/// and `not_processed` -- no server processed the application's request: safe to send again --, false for every other
/// value, for a code of another category (a connection error qb-io told: the request may have been processed) and for
/// no failure. A queued HTTP/1.1 timeout stays false: the value alone does not tell it from one written. The module's
/// unit test answers every value by name and compares each, from the first to the last, with this function: a value
/// appended refuses to build there until its answer and the test's bound are written, and fails it if they differ (Huly QB-1284).
[[nodiscard]] inline bool
safe_to_send_again(std::error_code const &failure) noexcept {
    if (!failure || failure.category() != client_category()) {
        return false;
    }
    switch (static_cast<client_errc>(failure.value())) {
        case client_errc::unavailable:
        case client_errc::not_processed:
            return true;
        case client_errc::refused:
        case client_errc::timeout:
        case client_errc::body_limit:
        case client_errc::read_cap:
        case client_errc::connection_closed:
        case client_errc::protocol:
        case client_errc::stream_reset:
        case client_errc::cancelled:
            return false;
    }
    return false; // a number no value of the category carries
}

namespace detail {
/// An error qb-io told, for people: @p error's message, and qb-io's own @p message when it says more -- OpenSSL's reason
/// for a TLS failure, "certificate verify failed: self-signed certificate" (Huly QB-1284).
[[nodiscard]] inline std::string
error_text(std::error_code const &error, std::string_view message) {
    auto text = error.message();
    if (message.empty() || text.find(message) != std::string::npos)
        return text;
    if (message.find(text) != std::string_view::npos)
        return std::string(message);
    return text.append(" (").append(message).append(")");
}

/// error_text() for a line of the log: empty when there is no memory for it. The operand of a log line is composed by its
/// caller: one that throws would leave the end of a connection half handled (Huly QB-1284).
[[nodiscard]] inline std::string
logged_error_text(std::error_code const &error, std::string_view const message) noexcept {
    try {
        return error_text(error, message);
    } catch (std::exception const &) {
        return {};
    }
}

/// A text for people, @p parts one after the other: the reason of a cancellation, of a failure. What there is no memory for
/// is left out, from the first part that does not fit: the request is cancelled, or fails, all the same (Huly QB-1284).
template <typename... Parts>
[[nodiscard]] std::string
reason_text(Parts const &...parts) noexcept {
    std::string text;
    try {
        (text.append(std::string_view(parts)), ...);
    } catch (std::exception const &) {
        // what was put is kept
    }
    return text;
}

/// A number for such a text, in decimal or hexadecimal digits, lower case: no memory is asked for.
struct digits {
    char        text[20];
    std::size_t size;

    template <std::integral Number>
    explicit digits(Number const value, int const base = 10) noexcept
        : size(static_cast<std::size_t>(std::to_chars(text, text + sizeof(text), value, base).ptr - text)) {}
    operator std::string_view() const noexcept {
        return {text, size};
    }
};

/// Whether @p why is a refusal of memory: the request it stopped is not at fault, and may be sent again (Huly QB-1284).
[[nodiscard]] inline bool
refused_memory(std::exception const &why) noexcept {
    return dynamic_cast<std::bad_alloc const *>(&why) != nullptr;
}

/// What a connect that failed told its completion (Huly QB-1284, qb-io's connector since 3.4), to NAME it: the connect's
/// own error, handed TYPED to a completion that takes `(Socket &&, std::error_code const &)` -- what TLS recorded, the
/// resolver's answer for a name that resolved to no address (`qb::io::resolver_category()`), the system's error of the
/// attempt that ended the run -- and, for a TLS handshake that failed, OpenSSL's reason the never-open socket carries
/// (`tls_failure_message()`). No slot of the thread is read: a call between the failure and the completion cannot move
/// the text. The requests the connection was for fail `client_errc::unavailable` whatever it says: never written, safe to
/// send again -- the cause is the text's, the value says whether the server may have processed them.
struct failed_connect {
    std::error_code error;   ///< The handshake's, else the system's; empty when the completion was told nothing.
    std::string     message; ///< OpenSSL's reason for a handshake's error; empty otherwise.

    /// For people: the error and OpenSSL's reason (error_text()); empty when nothing was told.
    [[nodiscard]] std::string
    text() const {
        return error ? error_text(error, message) : std::string();
    }
};

/// Read @p code, the error a failed connect hands its typed completion, and @p socket, the never-open socket beside it,
/// for OpenSSL's reason when that error is the TLS failure the socket recorded.
template <typename Socket>
[[nodiscard]] failed_connect
failed_connect_of(Socket const &socket, std::error_code const &code) {
    failed_connect told;
    told.error = code;
    if constexpr (requires {
                      { socket.tls_failure() } -> std::convertible_to<std::error_code>;
                      { socket.tls_failure_message() } -> std::convertible_to<std::string>;
                  }) {
        if (std::error_code const failure = socket.tls_failure(); failure && (!told.error || told.error == failure)) {
            told.error = failure;
            try {
                told.message = socket.tls_failure_message();
            } catch (...) {
                // the reason could not be kept: the error alone
            }
        }
    }
    return told;
}
} // namespace detail

/**
 * @brief Represents an HTTP response message (owning `std::string` headers / body).
 *
 * Provides access to status, headers, body and a `CookieJar` whose
 * entries are serialised to `Set-Cookie` headers. Inherits common
 * message properties from `internal::MessageBase`.
 */
class Response : public internal::MessageBase {
public:
    /** @brief Indicates that this message type is an HTTP response, used by parsers. */
    constexpr static http_type type = HTTP_RESPONSE;

    /**
     * @brief The error an HTTP client made this response for, instead of receiving it (Huly QB-1284): empty for a
     *        response a server sent. A connection error is the error qb-io told (a reset: `std::errc::connection_reset`;
     *        over TLS `qb::io::ssl::error::stream_truncated`, OpenSSL's error); a failure of the client's own a
     *        `client_errc`. Its status and body stay for people -- the body's text is
     *        the platform's message, which varies with the system and, on Windows, the locale: test this value.
     *        Set by every client: the HTTP/1.1 clients (`qb::http1::Client`, the one-shot verbs, awaited or not, the
     *        redirect follower), `qb::http2::Client` and `qb::http3::Client`.
     */
    std::error_code failure{};

private:
    /** @brief The HTTP status code of the response (e.g., 200, 404). */
    Status _status;
    /** @brief A collection of cookies to be sent with this response via `Set-Cookie` headers. */
    CookieJar _cookies;

public:
    /**
     * @brief Default constructor.
     *
     * Initializes an HTTP response with a status code of `200 OK`.
     * The reason phrase (`status`) is initially empty (it will typically be set by
     * the server or inferred from `status_code` during serialization).
     * The cookie jar is empty. HTTP version defaults to 1.1 via `MessageBase`.
     */
    Response() noexcept
        : internal::MessageBase()
        , _status(Status::OK)
        , _cookies() {
        // MessageBase() is already what MessageBase::reset() makes of a message: resetting it again
        // here was an out-of-line call per message built -- every parse (Huly QB-1073).
    }

    /**
     * @brief A response of status @p s, with headers @p h and body @p b when they are given.
     * @details Three forms, not one with two defaulted arguments: a response with no body is built without one,
     *          where an empty `Body` -- and, with no headers, an empty map -- was made for the call and moved in
     *          (`internal::MessageBase`'s headers-only constructor says what that cost; Huly QB-1270). Implicit from a
     *          status, as before.
     */
    Response(Status s) noexcept
        : internal::MessageBase()
        , _status(s) {}

    Response(Status s, qb::icase_unordered_map<std::vector<std::string>> h)
        : internal::MessageBase(std::move(h))
        , _status(s) {}

    Response(Status s, qb::icase_unordered_map<std::vector<std::string>> h, Body b)
        : internal::MessageBase(std::move(h), std::move(b))
        , _status(s) {}

    Response(const Response &) = default;

    Response(Response &&) noexcept        = default;
    Response &operator=(const Response &) = default;

    Response &operator=(Response &&) noexcept = default;

    [[nodiscard]] const Status &
    status() const noexcept {
        return _status;
    }
    Status &
    status() noexcept {
        return _status;
    }

    /**
     * @brief Resets the response to a default state.
     *
     * - Sets the `status_code` to `200 OK`.
     * - Clears the `status` (reason phrase) string.
     * - Clears `failure`.
     * - Clears all cookies from the internal `CookieJar`.
     * - Clears the body content.
     * - Calls `MessageBase::reset()`, which clears all headers and resets Content-Type.
     *   It also clears transport metadata such as stream id, upgrade and keep-alive flags.
     */
    void
    reset() noexcept {
        _status = Status::OK;
        failure.clear();
        _cookies.clear();
        this->body().clear();
        this->internal::MessageBase::reset();
    }

    /**
     * @brief Parses `Set-Cookie` headers present in `this->_headers` and populates the internal `CookieJar`.
     *
     * This method is useful if a `Response` object is populated from an existing set of raw headers
     * that might already contain `Set-Cookie` directives (e.g., when proxying or modifying a response).
     * It clears the internal `_cookies` jar before parsing.
     * @note This can throw if `parse_set_cookie` or `CookieJar::add` throws.
     */
    void parse_set_cookie_headers();

    /**
     * @brief Adds a cookie to be sent with the response.
     *
     * This method adds the cookie to the internal `CookieJar` and also appends a corresponding
     * `Set-Cookie` header string to `this->_headers`.
     * @param cookie The `Cookie` object to add (copied).
     */
    void
    add_cookie(const Cookie &cookie) {
        _cookies.add(cookie); // Adds or replaces in jar
        update_cookie_header(cookie.name());
    }

    /**
     * @brief Adds a cookie to be sent with the response using move semantics.
     * @param cookie The `Cookie` object to add (moved).
     */
    void
    add_cookie(Cookie &&cookie) {
        std::string cookie_name = cookie.name();
        _cookies.add(std::move(cookie)); // Add to jar
        update_cookie_header(cookie_name);
    }

    /**
     * @brief Creates a new cookie with the given name and value, and adds it to the response.
     * @param name The name of the cookie. Copied.
     * @param value The value of the cookie. Copied.
     * @return A mutable reference to the newly created `Cookie` object within the `CookieJar`,
     *         allowing further modification of its attributes (e.g., path, domain, expires).
     *         Remember to call `update_cookie_header()` or `update_cookie_headers()` if you modify it further.
     */
    Cookie &
    add_cookie(const std::string &name, const std::string &value) {
        // Add to jar first to get a stable reference to the Cookie object
        Cookie &new_cookie_in_jar = _cookies.add(name, value);
        update_cookie_header(new_cookie_in_jar.name());
        return new_cookie_in_jar;
    }

    /**
     * @brief Instructs the client to remove a cookie by its name.
     *
     * This is achieved by sending a `Set-Cookie` header for the given `name`
     * with an expiration date in the past and Max-Age of 0.
     * @param name The name of the cookie to remove.
     */
    /** Offset used by `remove_cookie()` to force immediate expiry. */
    static constexpr int EXPIRED_COOKIE_OFFSET_SECONDS = -86400; // one day in the past
    /** `Max-Age` value used by `remove_cookie()`. */
    static constexpr int EXPIRED_COOKIE_MAX_AGE = 0;

    void remove_cookie(const std::string &name);

    /**
     * @brief Instructs the client to remove a cookie by name, considering its domain and path.
     * To effectively remove a cookie, the `Domain` and `Path` attributes in the `Set-Cookie`
     * header must match those of the cookie to be removed.
     * @param name The name of the cookie.
     * @param domain The domain of the cookie to remove.
     * @param path The path of the cookie to remove. Defaults to "/".
     */
    void remove_cookie(const std::string &name, const std::string &domain, const std::string &path = "/");

    /**
     * @brief Retrieves a constant pointer to a cookie intended to be set by this response.
     * @param name The name of the cookie (case-insensitive lookup in the internal `CookieJar`).
     * @return A `const Cookie*` if a cookie with that name is scheduled to be set, otherwise `nullptr`.
     */
    [[nodiscard]] const Cookie *
    cookie(const std::string &name) const noexcept {
        return _cookies.get(name);
    }

    /**
     * @brief Retrieves a mutable pointer to a cookie intended to be set by this response.
     *
     * Allows modification of a cookie's attributes after it has been added.
     * @param name The name of the cookie (case-insensitive lookup).
     * @return A `Cookie*` if found, otherwise `nullptr`.
     * @warning If you modify the `Cookie` object obtained via this pointer, you **must** call
     *          `update_cookie_header(name)` or `update_cookie_headers()` afterwards to ensure
     *          the `Set-Cookie` headers in the response are updated to reflect the changes.
     */
    [[nodiscard]] Cookie *
    cookie(const std::string &name) noexcept {
        return _cookies.get(name);
    }

    /**
     * @brief Updates the `Set-Cookie` header for a specific cookie after it has been modified.
     *
     * If a cookie was retrieved using the non-const `cookie(name)` method and then modified,
     * this function should be called with the cookie's name to regenerate its corresponding
     * `Set-Cookie` header string in `this->_headers`. It removes old header entries for this
     * cookie name and adds the new one.
     * @param name The name of the cookie whose `Set-Cookie` header needs to be updated.
     */
    void update_cookie_header(const std::string &name);

    /**
     * @brief Checks if a cookie with the given name is scheduled to be set by this response.
     * @param name The name of the cookie (case-insensitive lookup).
     * @return `true` if the cookie exists in the internal `CookieJar`, `false` otherwise.
     */
    [[nodiscard]] bool
    has_cookie(const std::string &name) const noexcept {
        return _cookies.has(name);
    }

    /**
     * @brief Gets a constant reference to the `CookieJar` containing all cookies to be set.
     * @return `const CookieJar&`.
     */
    [[nodiscard]] const CookieJar &
    cookies() const noexcept {
        return _cookies;
    }

    /**
     * @brief Gets a mutable reference to the `CookieJar` associated with this response.
     *
     * Allows direct manipulation of the cookies to be set.
     * @return `CookieJar&`.
     * @warning If you modify the `CookieJar` directly (e.g., adding/removing cookies),
     *          you **must** call `update_cookie_headers()` afterwards to synchronize these
     *          changes with the actual `Set-Cookie` headers in the response.
     */
    [[nodiscard]] CookieJar &
    cookies() noexcept {
        return _cookies;
    }

    /**
     * @brief Rebuilds all `Set-Cookie` headers from the current state of the internal `CookieJar`.
     *
     * This method should be called if cookies were added, removed, or modified directly
     * through the `CookieJar` reference obtained from `cookies()` (non-const version),
     * to ensure the raw `Set-Cookie` headers in `this->_headers` are synchronized.
     * It clears all existing `Set-Cookie` headers and re-adds them based on the jar.
     */
    void update_cookie_headers();

    /**
     * @brief Sets the HTTP status for the response.
     * @param s The HTTP status to set.
     * @return A reference to the response object.
     *
     * @note Only `with_status` is genuinely non-throwing; the other
     * `with_*` methods previously claimed `noexcept` although their
     * bodies performed allocations (`add_header`, `CookieJar::add`,
     * body assignment). `std::bad_alloc` would therefore have
     * triggered `std::terminate`. `noexcept` is now reserved for
     * operations that are actually non-throwing.
     */
    Response &
    with_status(Status s) noexcept {
        _status = s;
        return *this;
    }

    /**
     * @brief Adds a cookie to the response (same wire semantics as add_cookie()).
     * @param c The cookie to add.
     * @return A reference to the response object.
     */
    Response &
    with_cookie(const Cookie &c) {
        add_cookie(c);
        return *this;
    }

    /**
     * @brief Replaces the response cookie jar and synchronises all Set-Cookie headers.
     * @param cookies The cookies to set.
     * @return A reference to the response object.
     */
    Response &
    with_cookies(const CookieJar &cookies) {
        _cookies = cookies;
        update_cookie_headers();
        return *this;
    }

    /**
     * @brief Adds a header to the response.
     * @param name The name of the header.
     * @param value The value of the header.
     * @return A reference to the response object.
     */
    Response &
    with_header(std::string name, std::string value) {
        this->add_header(std::move(name), std::move(value));
        return *this;
    }

    /**
     * @brief Sets the headers for the response.
     * @param h The headers to set.
     * @return A reference to the response object.
     */
    Response &
    with_headers(qb::icase_unordered_map<std::vector<std::string>> h) {
        this->headers() = std::move(h);
        this->refresh_content_type();
        return *this;
    }

    /**
     * @brief Sets the body for the response.
     * @param b The body to set.
     * @return A reference to the response object.
     */
    template <typename BodyType>
    Response &
    with_body(BodyType &&b) {
        this->body() = std::forward<BodyType>(b);
        return *this;
    }
};

/** @brief Shorthand alias for `Response`. */
using response = Response;

namespace detail {
/// The response a client makes itself for a request no server answered: @p status, @p failure and, for people, @p text as
/// its body. Never throws: what there is no memory for is left out -- a header, the body --, never the status nor the
/// failure, the two the program decides on. A request whose failure is memory is told of it all the same (Huly QB-1284).
[[nodiscard]] inline Response
made_by_the_client(Status const status, std::string_view const text, std::error_code const &failure) noexcept {
    Response response(status);
    response.failure = failure;
    try {
        response.body() = text;
        response.set_header("content-type", "text/plain");
        response.set_header("content-length", std::to_string(text.size()));
    } catch (std::exception const &) {
        // left out, as said above
    }
    return response;
}

/// Makes @p response a @p status that carries nothing of the answer it held: no body, and no header that describes one --
/// type, framing, coding, range, language, location, disposition, validators, caching policy. A length kept without its body
/// leaves the peer waiting for bytes that never come, or reading the next answer as this one's; a validator lets a cache
/// refresh a stored error with the resource's. What answers in the place of a task that threw starts from here (Huly
/// QB-1284), and what answers a stream cancelled before its head left (Huly QB-101).
void answer_afresh(Response &response, Status status) noexcept;
/// The same, saying @p text, plain. The text is left out when there is no memory for it: the one who asked is answered all the
/// same, and a coroutine that answers for its handler has nobody to tell.
void answer_afresh(Response &response, Status status, std::string_view text) noexcept;

/// Leaves of @p response what an HTTP/1.1 answer to a HEAD sends: the head that describes the content a GET would carry (RFC
/// 9110 §9.3.2), the body's length its Content-Length -- unless it declares its framing already, a Transfer-Encoding
/// included: the two never go together (RFC 9112 §6.2) --, and no body. Written as a `MessageHead`.
void keep_the_head_of(Response &response);
} // namespace detail
} // namespace qb::http

namespace qb::allocator {
/**
 * @brief HTTP Response serialization specialization
 *
 * Formats the HTTP response according to the HTTP/1.1 specification,
 * including status line, headers, and body. Used to serialize responses
 * for transmission over the network.
 *
 * The implementation handles all aspects of HTTP response formatting:
 * - Status line with HTTP version, status code, and reason phrase
 * - Header fields with proper formatting
 * - Content compression if requested in Content-Encoding header
 * - Content-Length header for the body
 * - Body content if present
 *
 * @param r HTTP response to serialize
 * @return Reference to the pipe for method chaining
 * @throws std::length_error if the message exceeds qb::http::protocol_limits
 *         (oversized body, headers, or estimated wire size).
 */
template <>
pipe<char> &pipe<char>::put<qb::http::Response>(const qb::http::Response &r);

/**
 * @brief HTTP Response head serialization: the status line and header section of
 *        `r.message`, and nothing after them (see `qb::http::MessageHead`).
 * @param r The response to serialize without its content
 * @return Reference to the pipe for method chaining
 * @throws std::length_error on the same validation failures as the full serialization.
 */
template <>
pipe<char> &pipe<char>::put<qb::http::MessageHead<qb::http::Response>>(const qb::http::MessageHead<qb::http::Response> &r);
} // namespace qb::allocator

/// `qb::http::client_errc` converts to `std::error_code` (`Response::failure == qb::http::client_errc::timeout`).
namespace std {
template <>
struct is_error_code_enum<qb::http::client_errc> : true_type {};
} // namespace std
