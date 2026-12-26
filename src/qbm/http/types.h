/**
 * @file qbm/http/types.h
 * @brief Core HTTP type definitions and utilities
 *
 * This file defines fundamental types, constants, and utility functions
 * for the HTTP module, including HTTP methods, status codes, and
 * related helper functions.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#pragma once

#include <cstdint>                             // For std::uint8_t (drain_outcome)
#include <functional>                          // For std::hash
#include <qbm/http/vendor/llhttp.h>            // For http_method, http_status, http_method_name, http_status_name
#include <ostream>                             // For std::ostream
#include <string>                              // For std::string, std::to_string
#include <string_view>                         // For std::string_view
#include <qb/system/container/unordered_map.h> // For qb::icase_unordered_map
#include <qb/utility/compat.h>
#include "./logger.h"

namespace qb::http {
namespace detail {
/**
 * @brief Process-wide empty string, used as the safe default for by-reference "not found" returns
 *        (`Headers::header()`, `Request::query()`).
 *
 * Being a single static object, a reference to it never dangles. A naive `const std::string& = ""`
 * default would instead materialize a fresh `std::string` temporary at each call site (the `""`
 * literal is `const char[1]`, not a `std::string`), so returning that default by reference on a miss
 * would dangle once the call's full-expression ends. Defaulting to this static avoids that entirely.
 */
inline const std::string empty_string_value{};

/**
 * @brief Reason phrase for an HTTP status code, or nullptr if the code is not one llhttp's
 *        HTTP_STATUS_MAP holds.
 *
 * The phrase the HTTP/1.1 status line carries (RFC 9112 §4) and every `Status` string
 * conversion returns: the IANA HTTP Status Code Registry's text for a registered code (RFC 9110
 * §15 names it -- 413 "Content Too Large", 422 "Unprocessable Content"); for 306, 418 (both
 * "(Unused)" in the registry) and the unregistered codes llhttp also maps, the phrase of the
 * document or vendor that defined them, else the identifier's words. llhttp's map spells only
 * enum identifiers (`BAD_REQUEST`), which the status line carried until Huly QB-1062.
 *
 * The domain is exactly llhttp's map, which `StatusTest.EveryMappedCodeHasAReasonPhrase`
 * holds the table to. llhttp's own `http_status_name()` calls `abort()` on a code outside it,
 * and the map is sparse (209-213, 227, 399, 512, 550 are absent); `Status` accepts any int and
 * a peer can put any 3-digit code on the wire, so a stringified status must never reach that
 * call. This lookup returns nullptr instead, and callers fall back to "Unknown Status".
 */
[[nodiscard]] inline const char *
status_reason(int code) noexcept {
    switch (code) {
        // 1xx; 110-113, 199, 214 and 299 are the warn-codes of RFC 7234 §5.5, which llhttp maps too
        case 100:
            return "Continue";
        case 101:
            return "Switching Protocols";
        case 102:
            return "Processing";
        case 103:
            return "Early Hints";
        case 110:
            return "Response is Stale";
        case 111:
            return "Revalidation Failed";
        case 112:
            return "Disconnected Operation";
        case 113:
            return "Heuristic Expiration";
        case 199:
            return "Miscellaneous Warning";
        // 2xx
        case 200:
            return "OK";
        case 201:
            return "Created";
        case 202:
            return "Accepted";
        case 203:
            return "Non-Authoritative Information";
        case 204:
            return "No Content";
        case 205:
            return "Reset Content";
        case 206:
            return "Partial Content";
        case 207:
            return "Multi-Status";
        case 208:
            return "Already Reported";
        case 214:
            return "Transformation Applied";
        case 226:
            return "IM Used";
        case 299:
            return "Miscellaneous Persistent Warning";
        // 3xx
        case 300:
            return "Multiple Choices";
        case 301:
            return "Moved Permanently";
        case 302:
            return "Found";
        case 303:
            return "See Other";
        case 304:
            return "Not Modified";
        case 305:
            return "Use Proxy";
        case 306:
            return "Switch Proxy";
        case 307:
            return "Temporary Redirect";
        case 308:
            return "Permanent Redirect";
        // 4xx
        case 400:
            return "Bad Request";
        case 401:
            return "Unauthorized";
        case 402:
            return "Payment Required";
        case 403:
            return "Forbidden";
        case 404:
            return "Not Found";
        case 405:
            return "Method Not Allowed";
        case 406:
            return "Not Acceptable";
        case 407:
            return "Proxy Authentication Required";
        case 408:
            return "Request Timeout";
        case 409:
            return "Conflict";
        case 410:
            return "Gone";
        case 411:
            return "Length Required";
        case 412:
            return "Precondition Failed";
        case 413:
            return "Content Too Large";
        case 414:
            return "URI Too Long";
        case 415:
            return "Unsupported Media Type";
        case 416:
            return "Range Not Satisfiable";
        case 417:
            return "Expectation Failed";
        case 418:
            return "I'm a teapot";
        case 419:
            return "Page Expired";
        case 420:
            return "Enhance Your Calm";
        case 421:
            return "Misdirected Request";
        case 422:
            return "Unprocessable Content";
        case 423:
            return "Locked";
        case 424:
            return "Failed Dependency";
        case 425:
            return "Too Early";
        case 426:
            return "Upgrade Required";
        case 428:
            return "Precondition Required";
        case 429:
            return "Too Many Requests";
        case 430:
            return "Request Header Fields Too Large";
        case 431:
            return "Request Header Fields Too Large";
        case 440:
            return "Login Time-out";
        case 444:
            return "No Response";
        case 449:
            return "Retry With";
        case 450:
            return "Blocked by Windows Parental Controls";
        case 451:
            return "Unavailable For Legal Reasons";
        case 460:
            return "Client Closed Load Balanced Request";
        case 463:
            return "Invalid X-Forwarded-For";
        case 494:
            return "Request Header Too Large";
        case 495:
            return "SSL Certificate Error";
        case 496:
            return "SSL Certificate Required";
        case 497:
            return "HTTP Request Sent to HTTPS Port";
        case 498:
            return "Invalid Token";
        case 499:
            return "Client Closed Request";
        // 5xx
        case 500:
            return "Internal Server Error";
        case 501:
            return "Not Implemented";
        case 502:
            return "Bad Gateway";
        case 503:
            return "Service Unavailable";
        case 504:
            return "Gateway Timeout";
        case 505:
            return "HTTP Version Not Supported";
        case 506:
            return "Variant Also Negotiates";
        case 507:
            return "Insufficient Storage";
        case 508:
            return "Loop Detected";
        case 509:
            return "Bandwidth Limit Exceeded";
        case 510:
            return "Not Extended";
        case 511:
            return "Network Authentication Required";
        case 520:
            return "Web Server Returned an Unknown Error";
        case 521:
            return "Web Server Is Down";
        case 522:
            return "Connection Timed Out";
        case 523:
            return "Origin Is Unreachable";
        case 524:
            return "A Timeout Occurred";
        case 525:
            return "SSL Handshake Failed";
        case 526:
            return "Invalid SSL Certificate";
        case 527:
            return "Railgun Error";
        case 529:
            return "Site is overloaded";
        case 530:
            return "Site is frozen";
        case 561:
            return "Identity Provider Authentication Error";
        case 598:
            return "Network Read Timeout Error";
        case 599:
            return "Network Connect Timeout Error";
        default:
            return nullptr;
    }
}
} // namespace detail

/**
 * @brief HTTP method type alias for the underlying enum `http_method_t`.
 *
 * Represents standard HTTP methods like GET, POST, PUT, DELETE, etc., as defined in
 * RFC 7231.
 * The underlying type `http_method` is an alias for `http_method_t` from the `llhttp` library.
 */
class Method {
public:
    /**
     * @brief Enum representing supported HTTP methods.
     * @see https://developer.mozilla.org/en-US/docs/Web/HTTP/Methods
     */
    enum class Value : int {
        UNINITIALIZED = ::HTTP_UNINITIALIZED, ///< Uninitialized method.
        DEL           = ::HTTP_DELETE,        ///< DELETE method. "DEL" is used as "DELETE" is a C++ reserved keyword.
        GET           = ::HTTP_GET,           ///< GET method.
        HEAD          = ::HTTP_HEAD,          ///< HEAD method.
        POST          = ::HTTP_POST,          ///< POST method.
        PUT           = ::HTTP_PUT,           ///< PUT method.
        CONNECT       = ::HTTP_CONNECT,       ///< CONNECT method.
        OPTIONS       = ::HTTP_OPTIONS,       ///< OPTIONS method.
        TRACE         = ::HTTP_TRACE,         ///< TRACE method.
        COPY          = ::HTTP_COPY,          ///< COPY method (WebDAV).
        LOCK          = ::HTTP_LOCK,          ///< LOCK method (WebDAV).
        MKCOL         = ::HTTP_MKCOL,         ///< MKCOL method (WebDAV).
        MOVE          = ::HTTP_MOVE,          ///< MOVE method (WebDAV).
        PROPFIND      = ::HTTP_PROPFIND,      ///< PROPFIND method (WebDAV).
        PROPPATCH     = ::HTTP_PROPPATCH,     ///< PROPPATCH method (WebDAV).
        SEARCH        = ::HTTP_SEARCH,        ///< SEARCH method.
        UNLOCK        = ::HTTP_UNLOCK,        ///< UNLOCK method (WebDAV).
        BIND          = ::HTTP_BIND,          ///< BIND method.
        REBIND        = ::HTTP_REBIND,        ///< REBIND method.
        UNBIND        = ::HTTP_UNBIND,        ///< UNBIND method.
        ACL           = ::HTTP_ACL,           ///< ACL method.
        REPORT        = ::HTTP_REPORT,        ///< REPORT method.
        MKACTIVITY    = ::HTTP_MKACTIVITY,    ///< MKACTIVITY method.
        CHECKOUT      = ::HTTP_CHECKOUT,      ///< CHECKOUT method.
        MERGE         = ::HTTP_MERGE,         ///< MERGE method.
        MSEARCH       = ::HTTP_MSEARCH,       ///< M-SEARCH method (UPnP).
        NOTIFY        = ::HTTP_NOTIFY,        ///< NOTIFY method.
        SUBSCRIBE     = ::HTTP_SUBSCRIBE,     ///< SUBSCRIBE method.
        UNSUBSCRIBE   = ::HTTP_UNSUBSCRIBE,   ///< UNSUBSCRIBE method.
        PATCH         = ::HTTP_PATCH,         ///< PATCH method (RFC 5789).
        PURGE         = ::HTTP_PURGE,         ///< PURGE method.
        MKCALENDAR    = ::HTTP_MKCALENDAR,    ///< MKCALENDAR method (CalDAV).
        LINK          = ::HTTP_LINK,          ///< LINK method.
        UNLINK        = ::HTTP_UNLINK,        ///< UNLINK method.
        SOURCE        = ::HTTP_SOURCE,        ///< SOURCE method.
        // The following are from llhttp but might be less common or specific
        PRI           = ::HTTP_PRI,
        DESCRIBE      = ::HTTP_DESCRIBE,
        ANNOUNCE      = ::HTTP_ANNOUNCE,
        SETUP         = ::HTTP_SETUP,
        PLAY          = ::HTTP_PLAY,
        PAUSE         = ::HTTP_PAUSE,
        TEARDOWN      = ::HTTP_TEARDOWN,
        GET_PARAMETER = ::HTTP_GET_PARAMETER,
        SET_PARAMETER = ::HTTP_SET_PARAMETER,
        REDIRECT      = ::HTTP_REDIRECT,
        RECORD        = ::HTTP_RECORD,
        FLUSH         = ::HTTP_FLUSH,
        QUERY         = ::HTTP_QUERY
    };

    /// Default constructor, initializes to UNINITIALIZED.
    constexpr Method()
        : _value(Value::UNINITIALIZED) {}

    /// Construct from qb::http::Method::Value enum.
    constexpr Method(Value v)
        : _value(v) {}

    /// Construct from raw ::http_method (from llhttp).
    constexpr Method(::http_method m)
        : _value(static_cast<Value>(m)) {}

    /// Construct from std::string_view (case-insensitive). Unrecognized names
    /// leave the method at UNINITIALIZED.
    explicit Method(std::string_view sv);

    /// Assign from qb::http::Method::Value enum.
    constexpr Method &
    operator=(Value v) {
        _value = v;
        return *this;
    }

    /// Assign from raw ::http_method.
    constexpr Method &
    operator=(::http_method m) {
        _value = static_cast<Value>(m);
        return *this;
    }

    /// Equality comparison with another Method object.
    constexpr bool
    operator==(Method other) const {
        return _value == other._value;
    }

    /// Inequality comparison with another Method object.
    constexpr bool
    operator!=(Method other) const {
        return !(*this == other);
    }

    /// Less-than comparison (for sorting, maps, sets, etc.).
    constexpr bool
    operator<(const Method &other) const {
        return qb::to_underlying(_value) < qb::to_underlying(other._value);
    }

    /// Equality comparison with qb::http::Method::Value enum.
    constexpr bool
    operator==(Value v) const {
        return _value == v;
    }

    /// Inequality comparison with qb::http::Method::Value enum.
    constexpr bool
    operator!=(Value v) const {
        return !(*this == v);
    }

    /// Equality comparison with raw ::http_method.
    constexpr bool
    operator==(::http_method m) const {
        return static_cast<::http_method>(*this) == m;
    }

    /// Inequality comparison with raw ::http_method.
    constexpr bool
    operator!=(::http_method m) const {
        return !(*this == m);
    }

    /// Convert to raw ::http_method (from llhttp).
    [[nodiscard]] constexpr
    operator ::http_method() const {
        return static_cast<::http_method>(_value);
    }

    /// Convert to qb::http::Method::Value enum.
    [[nodiscard]] constexpr
    operator Value() const {
        return _value;
    }

    /// Convert to std::string (e.g., "GET", "POST").
    [[nodiscard]]
    operator std::string() const {
        return std::string(name_view());
    }

    /// Convert to std::string_view (e.g., "GET", "POST").
    [[nodiscard]]
    operator std::string_view() const {
        return name_view();
    }

    /// Output stream operator (writes method name).
    friend std::ostream &
    operator<<(std::ostream &os, const Method &m) {
        return os << std::string_view(m);
    }

    // Static accessors for convenient use of enum values (e.g., Method::POST).
    static constexpr Value UNINITIALIZED = Value::UNINITIALIZED; ///< @see Value::UNINITIALIZED
    static constexpr Value DEL           = Value::DEL;           ///< @see Value::DEL
    /// Same as `DEL` — readable name for the HTTP DELETE verb (avoids the C++ `delete` keyword).
    static constexpr Value DELETE_METHOD = Value::DEL;
    static constexpr Value GET           = Value::GET;           ///< @see Value::GET
    static constexpr Value HEAD          = Value::HEAD;          ///< @see Value::HEAD
    static constexpr Value POST          = Value::POST;          ///< @see Value::POST
    static constexpr Value PUT           = Value::PUT;           ///< @see Value::PUT
    static constexpr Value CONNECT       = Value::CONNECT;       ///< @see Value::CONNECT
    static constexpr Value OPTIONS       = Value::OPTIONS;       ///< @see Value::OPTIONS
    static constexpr Value TRACE         = Value::TRACE;         ///< @see Value::TRACE
    static constexpr Value COPY          = Value::COPY;          ///< @see Value::COPY
    static constexpr Value LOCK          = Value::LOCK;          ///< @see Value::LOCK
    static constexpr Value MKCOL         = Value::MKCOL;         ///< @see Value::MKCOL
    static constexpr Value MOVE          = Value::MOVE;          ///< @see Value::MOVE
    static constexpr Value PROPFIND      = Value::PROPFIND;      ///< @see Value::PROPFIND
    static constexpr Value PROPPATCH     = Value::PROPPATCH;     ///< @see Value::PROPPATCH
    static constexpr Value SEARCH        = Value::SEARCH;        ///< @see Value::SEARCH
    static constexpr Value UNLOCK        = Value::UNLOCK;        ///< @see Value::UNLOCK
    static constexpr Value BIND          = Value::BIND;          ///< @see Value::BIND
    static constexpr Value REBIND        = Value::REBIND;        ///< @see Value::REBIND
    static constexpr Value UNBIND        = Value::UNBIND;        ///< @see Value::UNBIND
    static constexpr Value ACL           = Value::ACL;           ///< @see Value::ACL
    static constexpr Value REPORT        = Value::REPORT;        ///< @see Value::REPORT
    static constexpr Value MKACTIVITY    = Value::MKACTIVITY;    ///< @see Value::MKACTIVITY
    static constexpr Value CHECKOUT      = Value::CHECKOUT;      ///< @see Value::CHECKOUT
    static constexpr Value MERGE         = Value::MERGE;         ///< @see Value::MERGE
    static constexpr Value MSEARCH       = Value::MSEARCH;       ///< @see Value::MSEARCH
    static constexpr Value NOTIFY        = Value::NOTIFY;        ///< @see Value::NOTIFY
    static constexpr Value SUBSCRIBE     = Value::SUBSCRIBE;     ///< @see Value::SUBSCRIBE
    static constexpr Value UNSUBSCRIBE   = Value::UNSUBSCRIBE;   ///< @see Value::UNSUBSCRIBE
    static constexpr Value PATCH         = Value::PATCH;         ///< @see Value::PATCH
    static constexpr Value PURGE         = Value::PURGE;         ///< @see Value::PURGE
    static constexpr Value MKCALENDAR    = Value::MKCALENDAR;    ///< @see Value::MKCALENDAR
    static constexpr Value LINK          = Value::LINK;          ///< @see Value::LINK
    static constexpr Value UNLINK        = Value::UNLINK;        ///< @see Value::UNLINK
    static constexpr Value SOURCE        = Value::SOURCE;        ///< @see Value::SOURCE
    static constexpr Value PRI           = Value::PRI;           ///< @see Value::PRI
    static constexpr Value DESCRIBE      = Value::DESCRIBE;      ///< @see Value::DESCRIBE
    static constexpr Value ANNOUNCE      = Value::ANNOUNCE;      ///< @see Value::ANNOUNCE
    static constexpr Value SETUP         = Value::SETUP;         ///< @see Value::SETUP
    static constexpr Value PLAY          = Value::PLAY;          ///< @see Value::PLAY
    static constexpr Value PAUSE         = Value::PAUSE;         ///< @see Value::PAUSE
    static constexpr Value TEARDOWN      = Value::TEARDOWN;      ///< @see Value::TEARDOWN
    static constexpr Value GET_PARAMETER = Value::GET_PARAMETER; ///< @see Value::GET_PARAMETER
    static constexpr Value SET_PARAMETER = Value::SET_PARAMETER; ///< @see Value::SET_PARAMETER
    static constexpr Value REDIRECT      = Value::REDIRECT;      ///< @see Value::REDIRECT
    static constexpr Value RECORD        = Value::RECORD;        ///< @see Value::RECORD
    static constexpr Value FLUSH         = Value::FLUSH;         ///< @see Value::FLUSH
    static constexpr Value QUERY         = Value::QUERY;         ///< @see Value::QUERY

private:
    Value _value;

    /// Safe method-name lookup. Vendored llhttp's `http_method_name()` runs a switch
    /// with `default: abort()`, so any value not in its map — including the
    /// default-constructed `UNINITIALIZED` (-1) — would terminate the process. Guard
    /// the unmapped state here and return a readable placeholder instead.
    [[nodiscard]] std::string_view name_view() const;

    /// Process-wide, lazily-initialized case-insensitive map from canonical HTTP
    /// method name to `Value`. Used by the `std::string_view` constructor.
    static const qb::icase_unordered_map<Value> &get_string_to_method_map();
};

using method = Method;

/**
 * @brief HTTP status code type alias for the underlying enum `http_status_t`.
 *
 * Represents standard HTTP status codes like 200 OK, 404 Not Found, etc.,
 * as defined in RFC 7231 and other relevant RFCs.
 * The underlying type `http_status` is an alias for `http_status_t` from the `llhttp` library.
 */
class Status {
public:
    /**
     * @brief Enum representing supported HTTP status codes.
     * @see https://developer.mozilla.org/en-US/docs/Web/HTTP/Status
     */
    enum class Value : int {
        // Informational 1xx
        CONTINUE            = ::HTTP_STATUS_CONTINUE,            ///< 100 Continue
        SWITCHING_PROTOCOLS = ::HTTP_STATUS_SWITCHING_PROTOCOLS, ///< 101 Switching Protocols
        PROCESSING          = ::HTTP_STATUS_PROCESSING,          ///< 102 Processing (WebDAV)
        EARLY_HINTS         = ::HTTP_STATUS_EARLY_HINTS,         ///< 103 Early Hints

        // Successful 2xx
        OK                            = ::HTTP_STATUS_OK,       ///< 200 OK
        CREATED                       = ::HTTP_STATUS_CREATED,  ///< 201 Created
        ACCEPTED                      = ::HTTP_STATUS_ACCEPTED, ///< 202 Accepted
        NON_AUTHORITATIVE_INFORMATION = ::HTTP_STATUS_NON_AUTHORITATIVE_INFORMATION,
        ///< 203 Non-Authoritative Information
        NO_CONTENT       = ::HTTP_STATUS_NO_CONTENT,       ///< 204 No Content
        RESET_CONTENT    = ::HTTP_STATUS_RESET_CONTENT,    ///< 205 Reset Content
        PARTIAL_CONTENT  = ::HTTP_STATUS_PARTIAL_CONTENT,  ///< 206 Partial Content
        MULTI_STATUS     = ::HTTP_STATUS_MULTI_STATUS,     ///< 207 Multi-Status (WebDAV)
        ALREADY_REPORTED = ::HTTP_STATUS_ALREADY_REPORTED, ///< 208 Already Reported (WebDAV)
        IM_USED          = ::HTTP_STATUS_IM_USED,          ///< 226 IM Used (HTTP Delta encoding)

        // Redirection 3xx
        MULTIPLE_CHOICES   = ::HTTP_STATUS_MULTIPLE_CHOICES,   ///< 300 Multiple Choices
        MOVED_PERMANENTLY  = ::HTTP_STATUS_MOVED_PERMANENTLY,  ///< 301 Moved Permanently
        FOUND              = ::HTTP_STATUS_FOUND,              ///< 302 Found (Previously "Moved temporarily")
        SEE_OTHER          = ::HTTP_STATUS_SEE_OTHER,          ///< 303 See Other
        NOT_MODIFIED       = ::HTTP_STATUS_NOT_MODIFIED,       ///< 304 Not Modified
        USE_PROXY          = ::HTTP_STATUS_USE_PROXY,          ///< 305 Use Proxy (deprecated)
        TEMPORARY_REDIRECT = ::HTTP_STATUS_TEMPORARY_REDIRECT, ///< 307 Temporary Redirect
        PERMANENT_REDIRECT = ::HTTP_STATUS_PERMANENT_REDIRECT, ///< 308 Permanent Redirect

        // Client Error 4xx
        BAD_REQUEST                   = ::HTTP_STATUS_BAD_REQUEST,        ///< 400 Bad Request
        UNAUTHORIZED                  = ::HTTP_STATUS_UNAUTHORIZED,       ///< 401 Unauthorized
        PAYMENT_REQUIRED              = ::HTTP_STATUS_PAYMENT_REQUIRED,   ///< 402 Payment Required
        FORBIDDEN                     = ::HTTP_STATUS_FORBIDDEN,          ///< 403 Forbidden
        NOT_FOUND                     = ::HTTP_STATUS_NOT_FOUND,          ///< 404 Not Found
        METHOD_NOT_ALLOWED            = ::HTTP_STATUS_METHOD_NOT_ALLOWED, ///< 405 Method Not Allowed
        NOT_ACCEPTABLE                = ::HTTP_STATUS_NOT_ACCEPTABLE,     ///< 406 Not Acceptable
        PROXY_AUTHENTICATION_REQUIRED = ::HTTP_STATUS_PROXY_AUTHENTICATION_REQUIRED,
        ///< 407 Proxy Authentication Required
        REQUEST_TIMEOUT                 = ::HTTP_STATUS_REQUEST_TIMEOUT,        ///< 408 Request Timeout
        CONFLICT                        = ::HTTP_STATUS_CONFLICT,               ///< 409 Conflict
        GONE                            = ::HTTP_STATUS_GONE,                   ///< 410 Gone
        LENGTH_REQUIRED                 = ::HTTP_STATUS_LENGTH_REQUIRED,        ///< 411 Length Required
        PRECONDITION_FAILED             = ::HTTP_STATUS_PRECONDITION_FAILED,    ///< 412 Precondition Failed
        PAYLOAD_TOO_LARGE               = ::HTTP_STATUS_PAYLOAD_TOO_LARGE,      ///< 413 Payload Too Large
        URI_TOO_LONG                    = ::HTTP_STATUS_URI_TOO_LONG,           ///< 414 URI Too Long
        UNSUPPORTED_MEDIA_TYPE          = ::HTTP_STATUS_UNSUPPORTED_MEDIA_TYPE, ///< 415 Unsupported Media Type
        RANGE_NOT_SATISFIABLE           = ::HTTP_STATUS_RANGE_NOT_SATISFIABLE,  ///< 416 Range Not Satisfiable
        EXPECTATION_FAILED              = ::HTTP_STATUS_EXPECTATION_FAILED,     ///< 417 Expectation Failed
        IM_A_TEAPOT                     = ::HTTP_STATUS_IM_A_TEAPOT,            ///< 418 I'm a teapot (RFC 2324)
        MISDIRECTED_REQUEST             = ::HTTP_STATUS_MISDIRECTED_REQUEST,    ///< 421 Misdirected Request
        UNPROCESSABLE_ENTITY            = ::HTTP_STATUS_UNPROCESSABLE_ENTITY,   ///< 422 Unprocessable Entity (WebDAV)
        LOCKED                          = ::HTTP_STATUS_LOCKED,                 ///< 423 Locked (WebDAV)
        FAILED_DEPENDENCY               = ::HTTP_STATUS_FAILED_DEPENDENCY,      ///< 424 Failed Dependency (WebDAV)
        TOO_EARLY                       = ::HTTP_STATUS_TOO_EARLY,              ///< 425 Too Early (RFC 8470)
        UPGRADE_REQUIRED                = ::HTTP_STATUS_UPGRADE_REQUIRED,       ///< 426 Upgrade Required
        PRECONDITION_REQUIRED           = ::HTTP_STATUS_PRECONDITION_REQUIRED,  ///< 428 Precondition Required (RFC 6585)
        TOO_MANY_REQUESTS               = ::HTTP_STATUS_TOO_MANY_REQUESTS,      ///< 429 Too Many Requests (RFC 6585)
        REQUEST_HEADER_FIELDS_TOO_LARGE = ::HTTP_STATUS_REQUEST_HEADER_FIELDS_TOO_LARGE,
        ///< 431 Request Header Fields Too Large (RFC 6585)
        UNAVAILABLE_FOR_LEGAL_REASONS = ::HTTP_STATUS_UNAVAILABLE_FOR_LEGAL_REASONS,
        ///< 451 Unavailable For Legal Reasons (RFC 7725)

        // Server Error 5xx
        INTERNAL_SERVER_ERROR           = ::HTTP_STATUS_INTERNAL_SERVER_ERROR,      ///< 500 Internal Server Error
        NOT_IMPLEMENTED                 = ::HTTP_STATUS_NOT_IMPLEMENTED,            ///< 501 Not Implemented
        BAD_GATEWAY                     = ::HTTP_STATUS_BAD_GATEWAY,                ///< 502 Bad Gateway
        SERVICE_UNAVAILABLE             = ::HTTP_STATUS_SERVICE_UNAVAILABLE,        ///< 503 Service Unavailable
        GATEWAY_TIMEOUT                 = ::HTTP_STATUS_GATEWAY_TIMEOUT,            ///< 504 Gateway Timeout
        HTTP_VERSION_NOT_SUPPORTED      = ::HTTP_STATUS_HTTP_VERSION_NOT_SUPPORTED, ///< 505 HTTP Version Not Supported
        VARIANT_ALSO_NEGOTIATES         = ::HTTP_STATUS_VARIANT_ALSO_NEGOTIATES,    ///< 506 Variant Also Negotiates (RFC 2295)
        INSUFFICIENT_STORAGE            = ::HTTP_STATUS_INSUFFICIENT_STORAGE,       ///< 507 Insufficient Storage (WebDAV)
        LOOP_DETECTED                   = ::HTTP_STATUS_LOOP_DETECTED,              ///< 508 Loop Detected (WebDAV)
        NOT_EXTENDED                    = ::HTTP_STATUS_NOT_EXTENDED,               ///< 510 Not Extended (RFC 2774)
        NETWORK_AUTHENTICATION_REQUIRED = ::HTTP_STATUS_NETWORK_AUTHENTICATION_REQUIRED,
        ///< 511 Network Authentication Required (RFC 6585)

        // llhttp specific or less common status codes (may not be standard or universally recognized)
        RESPONSE_IS_STALE      = ::HTTP_STATUS_RESPONSE_IS_STALE,   ///< (llhttp specific) Response is stale.
        REVALIDATION_FAILED    = ::HTTP_STATUS_REVALIDATION_FAILED, ///< (llhttp specific) Revalidation failed.
        DISCONNECTED_OPERATION = ::HTTP_STATUS_DISCONNECTED_OPERATION,
        ///< (llhttp specific) Disconnected operation.
        HEURISTIC_EXPIRATION   = ::HTTP_STATUS_HEURISTIC_EXPIRATION,  ///< (llhttp specific) Heuristic expiration.
        MISCELLANEOUS_WARNING  = ::HTTP_STATUS_MISCELLANEOUS_WARNING, ///< (llhttp specific) Miscellaneous warning.
        TRANSFORMATION_APPLIED = ::HTTP_STATUS_TRANSFORMATION_APPLIED,
        ///< (llhttp specific) Transformation applied.
        MISCELLANEOUS_PERSISTENT_WARNING = ::HTTP_STATUS_MISCELLANEOUS_PERSISTENT_WARNING,
        ///< (llhttp specific) Miscellaneous persistent warning.
        SWITCH_PROXY = ::HTTP_STATUS_SWITCH_PROXY,
        ///< (llhttp specific, possibly related to 306 Switch Proxy, which is unused)
        PAGE_EXPIRED                               = ::HTTP_STATUS_PAGE_EXPIRED,      ///< (llhttp specific) Page expired.
        ENHANCE_YOUR_CALM                          = ::HTTP_STATUS_ENHANCE_YOUR_CALM, ///< (llhttp specific, Twitter API) Enhance Your Calm.
        REQUEST_HEADER_FIELDS_TOO_LARGE_UNOFFICIAL = ::HTTP_STATUS_REQUEST_HEADER_FIELDS_TOO_LARGE_UNOFFICIAL,
        ///< (llhttp specific, unofficial) Request header fields too large.
        LOGIN_TIMEOUT               = ::HTTP_STATUS_LOGIN_TIMEOUT, ///< (llhttp specific) Login timeout.
        NO_RESPONSE                 = ::HTTP_STATUS_NO_RESPONSE,   ///< (llhttp specific) No response.
        RETRY_WITH                  = ::HTTP_STATUS_RETRY_WITH,    ///< (llhttp specific, Microsoft) Retry With.
        BLOCKED_BY_PARENTAL_CONTROL = ::HTTP_STATUS_BLOCKED_BY_PARENTAL_CONTROL,
        ///< (llhttp specific, Microsoft) Blocked by Windows Parental Controls.
        CLIENT_CLOSED_LOAD_BALANCED_REQUEST = ::HTTP_STATUS_CLIENT_CLOSED_LOAD_BALANCED_REQUEST,
        ///< (llhttp specific) Client closed load balanced request.
        INVALID_X_FORWARDED_FOR = ::HTTP_STATUS_INVALID_X_FORWARDED_FOR,
        ///< (llhttp specific) Invalid X-Forwarded-For.
        REQUEST_HEADER_TOO_LARGE = ::HTTP_STATUS_REQUEST_HEADER_TOO_LARGE,
        ///< (llhttp specific) Request header too large (potentially distinct from 431).
        SSL_CERTIFICATE_ERROR    = ::HTTP_STATUS_SSL_CERTIFICATE_ERROR, ///< (llhttp specific) SSL certificate error.
        SSL_CERTIFICATE_REQUIRED = ::HTTP_STATUS_SSL_CERTIFICATE_REQUIRED,
        ///< (llhttp specific) SSL certificate required.
        HTTP_REQUEST_SENT_TO_HTTPS_PORT = ::HTTP_STATUS_HTTP_REQUEST_SENT_TO_HTTPS_PORT,
        ///< (llhttp specific) HTTP request sent to HTTPS port.
        INVALID_TOKEN            = ::HTTP_STATUS_INVALID_TOKEN,         ///< (llhttp specific) Invalid token.
        CLIENT_CLOSED_REQUEST    = ::HTTP_STATUS_CLIENT_CLOSED_REQUEST, ///< (llhttp specific) Client closed request.
        BANDWIDTH_LIMIT_EXCEEDED = ::HTTP_STATUS_BANDWIDTH_LIMIT_EXCEEDED,
        ///< (llhttp specific) Bandwidth limit exceeded.
        WEB_SERVER_UNKNOWN_ERROR = ::HTTP_STATUS_WEB_SERVER_UNKNOWN_ERROR,
        ///< (llhttp specific) Web server unknown error.
        WEB_SERVER_IS_DOWN      = ::HTTP_STATUS_WEB_SERVER_IS_DOWN,    ///< (llhttp specific) Web server is down.
        CONNECTION_TIMEOUT      = ::HTTP_STATUS_CONNECTION_TIMEOUT,    ///< (llhttp specific) Connection timeout.
        ORIGIN_IS_UNREACHABLE   = ::HTTP_STATUS_ORIGIN_IS_UNREACHABLE, ///< (llhttp specific) Origin is unreachable.
        TIMEOUT_OCCURED         = ::HTTP_STATUS_TIMEOUT_OCCURED,       ///< (llhttp specific) Timeout occurred.
        SSL_HANDSHAKE_FAILED    = ::HTTP_STATUS_SSL_HANDSHAKE_FAILED,  ///< (llhttp specific) SSL handshake failed.
        INVALID_SSL_CERTIFICATE = ::HTTP_STATUS_INVALID_SSL_CERTIFICATE,
        ///< (llhttp specific) Invalid SSL certificate.
        RAILGUN_ERROR                          = ::HTTP_STATUS_RAILGUN_ERROR,      ///< (llhttp specific) Railgun error.
        SITE_IS_OVERLOADED                     = ::HTTP_STATUS_SITE_IS_OVERLOADED, ///< (llhttp specific) Site is overloaded.
        SITE_IS_FROZEN                         = ::HTTP_STATUS_SITE_IS_FROZEN,     ///< (llhttp specific) Site is frozen.
        IDENTITY_PROVIDER_AUTHENTICATION_ERROR = ::HTTP_STATUS_IDENTITY_PROVIDER_AUTHENTICATION_ERROR,
        ///< (llhttp specific) Identity provider authentication error.
        NETWORK_READ_TIMEOUT    = ::HTTP_STATUS_NETWORK_READ_TIMEOUT, ///< (llhttp specific) Network read timeout.
        NETWORK_CONNECT_TIMEOUT = ::HTTP_STATUS_NETWORK_CONNECT_TIMEOUT
        ///< (llhttp specific) Network connect timeout.
    };

    /// Default constructor, initializes to 200 OK.
    constexpr Status()
        : _value(Value::OK) {}

    /// Construct from qb::http::Status::Value enum.
    constexpr Status(Value v)
        : _value(v) {}

    /// Construct from raw ::http_status (from llhttp).
    constexpr Status(::http_status s)
        : _value(static_cast<Value>(s)) {}

    /// Construct from an integer status code.
    constexpr Status(int i)
        : _value(static_cast<Value>(i)) {}

    /// Assign from qb::http::Status::Value enum.
    constexpr Status &
    operator=(Value v) {
        _value = v;
        return *this;
    }

    /// Assign from raw ::http_status.
    constexpr Status &
    operator=(::http_status s) {
        _value = static_cast<Value>(s);
        return *this;
    }

    /// Assign from an integer status code.
    constexpr Status &
    operator=(int i) {
        _value = static_cast<Value>(i);
        return *this;
    }

    /// Equality comparison with another Status object.
    constexpr bool
    operator==(Status other) const {
        return _value == other._value;
    }
    /// Inequality comparison with another Status object.
    constexpr bool
    operator!=(Status other) const {
        return !(*this == other);
    }

    /// Less-than comparison (for sorting, maps, sets, etc.).
    constexpr bool
    operator<(const Status &other) const {
        return qb::to_underlying(_value) < qb::to_underlying(other._value);
    }

    /// Equality comparison with qb::http::Status::Value enum.
    constexpr bool
    operator==(Value v) const {
        return _value == v;
    }
    /// Inequality comparison with qb::http::Status::Value enum.
    constexpr bool
    operator!=(Value v) const {
        return !(*this == v);
    }

    /// Less-than comparison with qb::http::Status::Value enum.
    constexpr bool
    operator<(Value v) const {
        return qb::to_underlying(_value) < qb::to_underlying(v);
    }

    /// Equality comparison with raw ::http_status.
    constexpr bool
    operator==(::http_status s) const {
        return static_cast<::http_status>(*this) == s;
    }
    /// Inequality comparison with raw ::http_status.
    constexpr bool
    operator!=(::http_status s) const {
        return !(*this == s);
    }

    /// Equality comparison with an integer status code.
    constexpr bool
    operator==(int i) const {
        return qb::to_underlying(_value) == i;
    }
    /// Inequality comparison with an integer status code.
    constexpr bool
    operator!=(int i) const {
        return !(*this == i);
    }

    /// Convert to raw ::http_status (from llhttp).
    [[nodiscard]] constexpr
    operator ::http_status() const {
        return static_cast<::http_status>(_value);
    }
    /// Convert to qb::http::Status::Value enum.
    [[nodiscard]] constexpr
    operator Value() const {
        return _value;
    }

    /// Convert to std::string (e.g., "OK", "Not Found").
    [[nodiscard]]
    operator std::string() const {
        const char *name = detail::status_reason(code());
        return name ? name : "Unknown Status";
    }

    /// Convert to std::string_view (e.g., "OK", "Not Found").
    [[nodiscard]]
    operator std::string_view() const {
        const char *name = detail::status_reason(code());
        return name ? name : "Unknown Status";
    }

    /// Convert to int (e.g., 200, 404).
    [[nodiscard]] constexpr int
    code() const {
        return qb::to_underlying(_value);
    }
    /// Convert to std::string_view (e.g., "OK", "Not Found").
    [[nodiscard]] std::string_view
    str() const {
        return std::string_view(*this);
    }

    /// Output stream operator (writes status code and name).
    friend std::ostream &
    operator<<(std::ostream &os, const Status &s) {
        return os << std::string_view(s); // Outputs status code string e.g. "OK", "Not Found"
    }

    // Static accessors for convenient use of enum values (e.g., Status::OK).
    // Informational 1xx
    static constexpr Value CONTINUE            = Value::CONTINUE;            ///< @see Value::CONTINUE
    static constexpr Value SWITCHING_PROTOCOLS = Value::SWITCHING_PROTOCOLS; ///< @see Value::SWITCHING_PROTOCOLS
    static constexpr Value PROCESSING          = Value::PROCESSING;          ///< @see Value::PROCESSING
    static constexpr Value EARLY_HINTS         = Value::EARLY_HINTS;         ///< @see Value::EARLY_HINTS
    // Successful 2xx
    static constexpr Value OK                            = Value::OK;       ///< @see Value::OK
    static constexpr Value CREATED                       = Value::CREATED;  ///< @see Value::CREATED
    static constexpr Value ACCEPTED                      = Value::ACCEPTED; ///< @see Value::ACCEPTED
    static constexpr Value NON_AUTHORITATIVE_INFORMATION = Value::NON_AUTHORITATIVE_INFORMATION;
    ///< @see Value::NON_AUTHORITATIVE_INFORMATION
    static constexpr Value NO_CONTENT       = Value::NO_CONTENT;       ///< @see Value::NO_CONTENT
    static constexpr Value RESET_CONTENT    = Value::RESET_CONTENT;    ///< @see Value::RESET_CONTENT
    static constexpr Value PARTIAL_CONTENT  = Value::PARTIAL_CONTENT;  ///< @see Value::PARTIAL_CONTENT
    static constexpr Value MULTI_STATUS     = Value::MULTI_STATUS;     ///< @see Value::MULTI_STATUS
    static constexpr Value ALREADY_REPORTED = Value::ALREADY_REPORTED; ///< @see Value::ALREADY_REPORTED
    static constexpr Value IM_USED          = Value::IM_USED;          ///< @see Value::IM_USED
    // Redirection 3xx
    static constexpr Value MULTIPLE_CHOICES   = Value::MULTIPLE_CHOICES;   ///< @see Value::MULTIPLE_CHOICES
    static constexpr Value MOVED_PERMANENTLY  = Value::MOVED_PERMANENTLY;  ///< @see Value::MOVED_PERMANENTLY
    static constexpr Value FOUND              = Value::FOUND;              ///< @see Value::FOUND
    static constexpr Value SEE_OTHER          = Value::SEE_OTHER;          ///< @see Value::SEE_OTHER
    static constexpr Value NOT_MODIFIED       = Value::NOT_MODIFIED;       ///< @see Value::NOT_MODIFIED
    static constexpr Value USE_PROXY          = Value::USE_PROXY;          ///< @see Value::USE_PROXY
    static constexpr Value TEMPORARY_REDIRECT = Value::TEMPORARY_REDIRECT; ///< @see Value::TEMPORARY_REDIRECT
    static constexpr Value PERMANENT_REDIRECT = Value::PERMANENT_REDIRECT; ///< @see Value::PERMANENT_REDIRECT
    // Client Error 4xx
    static constexpr Value BAD_REQUEST                   = Value::BAD_REQUEST;        ///< @see Value::BAD_REQUEST
    static constexpr Value UNAUTHORIZED                  = Value::UNAUTHORIZED;       ///< @see Value::UNAUTHORIZED
    static constexpr Value PAYMENT_REQUIRED              = Value::PAYMENT_REQUIRED;   ///< @see Value::PAYMENT_REQUIRED
    static constexpr Value FORBIDDEN                     = Value::FORBIDDEN;          ///< @see Value::FORBIDDEN
    static constexpr Value NOT_FOUND                     = Value::NOT_FOUND;          ///< @see Value::NOT_FOUND
    static constexpr Value METHOD_NOT_ALLOWED            = Value::METHOD_NOT_ALLOWED; ///< @see Value::METHOD_NOT_ALLOWED
    static constexpr Value NOT_ACCEPTABLE                = Value::NOT_ACCEPTABLE;     ///< @see Value::NOT_ACCEPTABLE
    static constexpr Value PROXY_AUTHENTICATION_REQUIRED = Value::PROXY_AUTHENTICATION_REQUIRED;
    ///< @see Value::PROXY_AUTHENTICATION_REQUIRED
    static constexpr Value REQUEST_TIMEOUT        = Value::REQUEST_TIMEOUT;     ///< @see Value::REQUEST_TIMEOUT
    static constexpr Value CONFLICT               = Value::CONFLICT;            ///< @see Value::CONFLICT
    static constexpr Value GONE                   = Value::GONE;                ///< @see Value::GONE
    static constexpr Value LENGTH_REQUIRED        = Value::LENGTH_REQUIRED;     ///< @see Value::LENGTH_REQUIRED
    static constexpr Value PRECONDITION_FAILED    = Value::PRECONDITION_FAILED; ///< @see Value::PRECONDITION_FAILED
    static constexpr Value PAYLOAD_TOO_LARGE      = Value::PAYLOAD_TOO_LARGE;   ///< @see Value::PAYLOAD_TOO_LARGE
    static constexpr Value URI_TOO_LONG           = Value::URI_TOO_LONG;        ///< @see Value::URI_TOO_LONG
    static constexpr Value UNSUPPORTED_MEDIA_TYPE = Value::UNSUPPORTED_MEDIA_TYPE;
    ///< @see Value::UNSUPPORTED_MEDIA_TYPE
    static constexpr Value RANGE_NOT_SATISFIABLE = Value::RANGE_NOT_SATISFIABLE;
    ///< @see Value::RANGE_NOT_SATISFIABLE
    static constexpr Value EXPECTATION_FAILED    = Value::EXPECTATION_FAILED;   ///< @see Value::EXPECTATION_FAILED
    static constexpr Value IM_A_TEAPOT           = Value::IM_A_TEAPOT;          ///< @see Value::IM_A_TEAPOT
    static constexpr Value MISDIRECTED_REQUEST   = Value::MISDIRECTED_REQUEST;  ///< @see Value::MISDIRECTED_REQUEST
    static constexpr Value UNPROCESSABLE_ENTITY  = Value::UNPROCESSABLE_ENTITY; ///< @see Value::UNPROCESSABLE_ENTITY
    static constexpr Value LOCKED                = Value::LOCKED;               ///< @see Value::LOCKED
    static constexpr Value FAILED_DEPENDENCY     = Value::FAILED_DEPENDENCY;    ///< @see Value::FAILED_DEPENDENCY
    static constexpr Value TOO_EARLY             = Value::TOO_EARLY;            ///< @see Value::TOO_EARLY
    static constexpr Value UPGRADE_REQUIRED      = Value::UPGRADE_REQUIRED;     ///< @see Value::UPGRADE_REQUIRED
    static constexpr Value PRECONDITION_REQUIRED = Value::PRECONDITION_REQUIRED;
    ///< @see Value::PRECONDITION_REQUIRED
    static constexpr Value TOO_MANY_REQUESTS               = Value::TOO_MANY_REQUESTS; ///< @see Value::TOO_MANY_REQUESTS
    static constexpr Value REQUEST_HEADER_FIELDS_TOO_LARGE = Value::REQUEST_HEADER_FIELDS_TOO_LARGE;
    ///< @see Value::REQUEST_HEADER_FIELDS_TOO_LARGE
    static constexpr Value UNAVAILABLE_FOR_LEGAL_REASONS = Value::UNAVAILABLE_FOR_LEGAL_REASONS;
    ///< @see Value::UNAVAILABLE_FOR_LEGAL_REASONS
    // Server Error 5xx
    static constexpr Value INTERNAL_SERVER_ERROR = Value::INTERNAL_SERVER_ERROR;
    ///< @see Value::INTERNAL_SERVER_ERROR
    static constexpr Value NOT_IMPLEMENTED            = Value::NOT_IMPLEMENTED;     ///< @see Value::NOT_IMPLEMENTED
    static constexpr Value BAD_GATEWAY                = Value::BAD_GATEWAY;         ///< @see Value::BAD_GATEWAY
    static constexpr Value SERVICE_UNAVAILABLE        = Value::SERVICE_UNAVAILABLE; ///< @see Value::SERVICE_UNAVAILABLE
    static constexpr Value GATEWAY_TIMEOUT            = Value::GATEWAY_TIMEOUT;     ///< @see Value::GATEWAY_TIMEOUT
    static constexpr Value HTTP_VERSION_NOT_SUPPORTED = Value::HTTP_VERSION_NOT_SUPPORTED;
    ///< @see Value::HTTP_VERSION_NOT_SUPPORTED
    static constexpr Value VARIANT_ALSO_NEGOTIATES = Value::VARIANT_ALSO_NEGOTIATES;
    ///< @see Value::VARIANT_ALSO_NEGOTIATES
    static constexpr Value INSUFFICIENT_STORAGE            = Value::INSUFFICIENT_STORAGE; ///< @see Value::INSUFFICIENT_STORAGE
    static constexpr Value LOOP_DETECTED                   = Value::LOOP_DETECTED;        ///< @see Value::LOOP_DETECTED
    static constexpr Value NOT_EXTENDED                    = Value::NOT_EXTENDED;         ///< @see Value::NOT_EXTENDED
    static constexpr Value NETWORK_AUTHENTICATION_REQUIRED = Value::NETWORK_AUTHENTICATION_REQUIRED;
    ///< @see Value::NETWORK_AUTHENTICATION_REQUIRED

    // --- Less common / llhttp specific static accessors ---
    // (These match the enum but are not part of the primary HTTP status code sets)
    static constexpr Value RESPONSE_IS_STALE                          = Value::RESPONSE_IS_STALE;
    static constexpr Value REVALIDATION_FAILED                        = Value::REVALIDATION_FAILED;
    static constexpr Value DISCONNECTED_OPERATION                     = Value::DISCONNECTED_OPERATION;
    static constexpr Value HEURISTIC_EXPIRATION                       = Value::HEURISTIC_EXPIRATION;
    static constexpr Value MISCELLANEOUS_WARNING                      = Value::MISCELLANEOUS_WARNING;
    static constexpr Value TRANSFORMATION_APPLIED                     = Value::TRANSFORMATION_APPLIED;
    static constexpr Value MISCELLANEOUS_PERSISTENT_WARNING           = Value::MISCELLANEOUS_PERSISTENT_WARNING;
    static constexpr Value SWITCH_PROXY                               = Value::SWITCH_PROXY;
    static constexpr Value PAGE_EXPIRED                               = Value::PAGE_EXPIRED;
    static constexpr Value ENHANCE_YOUR_CALM                          = Value::ENHANCE_YOUR_CALM;
    static constexpr Value REQUEST_HEADER_FIELDS_TOO_LARGE_UNOFFICIAL = Value::REQUEST_HEADER_FIELDS_TOO_LARGE_UNOFFICIAL;
    static constexpr Value LOGIN_TIMEOUT                              = Value::LOGIN_TIMEOUT;
    static constexpr Value NO_RESPONSE                                = Value::NO_RESPONSE;
    static constexpr Value RETRY_WITH                                 = Value::RETRY_WITH;
    static constexpr Value BLOCKED_BY_PARENTAL_CONTROL                = Value::BLOCKED_BY_PARENTAL_CONTROL;
    static constexpr Value CLIENT_CLOSED_LOAD_BALANCED_REQUEST        = Value::CLIENT_CLOSED_LOAD_BALANCED_REQUEST;
    static constexpr Value INVALID_X_FORWARDED_FOR                    = Value::INVALID_X_FORWARDED_FOR;
    // Note: REQUEST_HEADER_TOO_LARGE is intentionally omitted if REQUEST_HEADER_FIELDS_TOO_LARGE is preferred.
    // If both needed, add: static constexpr Value REQUEST_HEADER_TOO_LARGE = Value::REQUEST_HEADER_TOO_LARGE;
    static constexpr Value SSL_CERTIFICATE_ERROR                  = Value::SSL_CERTIFICATE_ERROR;
    static constexpr Value SSL_CERTIFICATE_REQUIRED               = Value::SSL_CERTIFICATE_REQUIRED;
    static constexpr Value HTTP_REQUEST_SENT_TO_HTTPS_PORT        = Value::HTTP_REQUEST_SENT_TO_HTTPS_PORT;
    static constexpr Value INVALID_TOKEN                          = Value::INVALID_TOKEN;
    static constexpr Value CLIENT_CLOSED_REQUEST                  = Value::CLIENT_CLOSED_REQUEST;
    static constexpr Value BANDWIDTH_LIMIT_EXCEEDED               = Value::BANDWIDTH_LIMIT_EXCEEDED;
    static constexpr Value WEB_SERVER_UNKNOWN_ERROR               = Value::WEB_SERVER_UNKNOWN_ERROR;
    static constexpr Value WEB_SERVER_IS_DOWN                     = Value::WEB_SERVER_IS_DOWN;
    static constexpr Value CONNECTION_TIMEOUT                     = Value::CONNECTION_TIMEOUT;
    static constexpr Value ORIGIN_IS_UNREACHABLE                  = Value::ORIGIN_IS_UNREACHABLE;
    static constexpr Value TIMEOUT_OCCURED                        = Value::TIMEOUT_OCCURED;
    static constexpr Value SSL_HANDSHAKE_FAILED                   = Value::SSL_HANDSHAKE_FAILED;
    static constexpr Value INVALID_SSL_CERTIFICATE                = Value::INVALID_SSL_CERTIFICATE;
    static constexpr Value RAILGUN_ERROR                          = Value::RAILGUN_ERROR;
    static constexpr Value SITE_IS_OVERLOADED                     = Value::SITE_IS_OVERLOADED;
    static constexpr Value SITE_IS_FROZEN                         = Value::SITE_IS_FROZEN;
    static constexpr Value IDENTITY_PROVIDER_AUTHENTICATION_ERROR = Value::IDENTITY_PROVIDER_AUTHENTICATION_ERROR;
    static constexpr Value NETWORK_READ_TIMEOUT                   = Value::NETWORK_READ_TIMEOUT;
    static constexpr Value NETWORK_CONNECT_TIMEOUT                = Value::NETWORK_CONNECT_TIMEOUT;

private:
    Value _value;
};

using status = Status;

/**
 * @brief HTTP line ending sequence (CRLF).
 *
 * As defined in the HTTP specification (RFC 7230, Section 3.5), lines must end with CR+LF.
 */
constexpr char endl[] = "\r\n";

/**
 * @brief HTTP separator character (space).
 *
 * Used between parts of the request/status line in HTTP messages
 * (e.g., "GET / HTTP/1.1").
 */
constexpr char sep = ' ';

/**
 * @brief HTTP disconnection reason codes
 *
 * Defines possible reasons for disconnection of HTTP sessions.
 * These codes help with debugging and proper handling of session termination.
 * Used to provide context when a disconnection event is triggered, allowing
 * the application to react appropriately based on the reason.
 */
enum DisconnectedReason : int {
    ByUser = 0,          ///< Reason 0: the peer's end; an application's disconnect() is told 1 (Huly QB-1284)
    ByTimeout,           ///< Disconnected due to timeout
    ResponseTransmitted, ///< Disconnected after the whole response was written to the socket -- not that the peer read it
    ServerError,         ///< Disconnected due to server error
    ByProtocolError,     ///< Disconnected due to protocol error
    Undefined,           ///< No other value names it: a request not routed, one whose handling threw, no memory to queue it
    /// The server drains (`drain()`, Huly QB-167): an idle connection closed, or one still open at the deadline
    /// aborted. A connection whose last response was answered `Connection: close` reports ResponseTransmitted.
    ServerDraining
};

/**
 * @brief How a server's drain ended (`drain()`, Huly QB-167).
 */
enum class drain_outcome : std::uint8_t {
    drained,  ///< Every HTTP session closed before the deadline.
    deadline, ///< The deadline came first: the sessions still open were aborted.
};
namespace detail {
/// A status whose response carries no content, whatever the request (RFC 9110 §15: 1xx, 204, 304). The one rule of the three
/// protocols, of the parser and of a streamed response, which such a status never begins.
[[nodiscard]] constexpr bool
status_carries_no_body(int code) noexcept {
    return (code >= 100 && code < 200) || code == 204 || code == 304;
}
} // namespace detail

} // namespace qb::http

namespace std {
/**
 * @brief Specialization of `std::hash` for `qb::http::method`.
 *
 * Allows `qb::http::method` to be used as a key in unordered STL containers.
 */
template <>
struct hash<qb::http::method> {
    /**
     * @brief Computes the hash value for a given HTTP method.
     * @param m The HTTP method.
     * @return The hash value.
     */
    [[nodiscard]] size_t
    operator()(qb::http::method const &m) const noexcept {
        return static_cast<size_t>(m.operator qb::http::Method::Value());
    }
};

/**
 * @brief Specialization of `std::hash` for `qb::http::status`.
 *
 * Allows `qb::http::status` to be used as a key in unordered STL containers.
 */
template <>
struct hash<qb::http::status> {
    /**
     * @brief Computes the hash value for a given HTTP status code.
     * @param s The HTTP status code.
     * @return The hash value.
     */
    [[nodiscard]] size_t
    operator()(qb::http::status const &s) const noexcept {
        return static_cast<size_t>(s.operator qb::http::Status::Value());
    }
};

/**
 * @brief Converts a `qb::http::method` enum to its string representation.
 * @param m The HTTP method.
 * @return A string representing the HTTP method (e.g., "GET", "POST").
 * @see http_method_name from `llhttp.h`
 */
[[nodiscard]] inline std::string
to_string(qb::http::method m) {
    return std::string(m);
}

/**
 * @brief Converts a `qb::http::status` enum to its string representation.
 * @param s The HTTP status code.
 * @return A string representing the HTTP status code (e.g., "OK", "Not Found").
 * @see http_status_name from `llhttp.h`
 */
[[nodiscard]] inline std::string
to_string(qb::http::status s) {
    // Use qb's own status→reason lookup, NOT llhttp's http_status_name (which abort()s on
    // any code absent from its sparse map — a remote-triggerable process crash, since a peer
    // can put an arbitrary 3-digit status on the wire). Returns "Unknown Status" for gaps.
    const char *name = qb::http::detail::status_reason(s.code());
    return name ? name : "Unknown Status";
}
} // namespace std
