/**
 * @file qbm/http/1.1/protocol/base.h
 * @brief HTTP/1.1 protocol base implementation for qb-io framework
 *
 * This file provides the foundational HTTP/1.1 protocol parsing and handling
 * infrastructure built on top of the qb-io asynchronous framework. It includes:
 *
 * - Complete HTTP/1.1 message parsing using llhttp
 * - Event-driven callback architecture for efficient processing
 * - Support for chunked transfer encoding
 * - Header field and value parsing with case-insensitive handling
 * - Content-Length detection and body allocation optimization
 * - Support for both request and response parsing
 * - Proper HTTP version detection and upgrade protocol handling
 *
 * The parser implements the HTTP/1.1 specification (RFC 7230-7235) and provides
 * a robust foundation for both client and server implementations.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#pragma once

#include <algorithm>
#include <array>
#include <bit>
#include <climits>
#include <cstdint>
#include <cstring>
#include <exception>
#include <limits>
#include <new>
#include <string>
#include <string_view>
#include <vector>

/**
 * @brief Security limits for HTTP/1.1 protocol handling
 *
 * These limits help prevent various DoS attacks and ensure stable operation.
 * Values are chosen based on RFC recommendations and common server configurations.
 *
 * @note These limits are designed to be:
 * - **RFC Compliant**: Based on HTTP/1.1 specifications (RFC 7230-7235)
 * - **DoS Resistant**: Prevent resource exhaustion attacks
 * - **Production Ready**: Used by major web servers (nginx, Apache)
 * - **Configurable**: they are the defaults of `qb::http::request_limits`, which a server takes at run time
 *   (`set_request_limits`, Huly QB-94); a client reads its responses under these values
 */
namespace qb::http::protocol_limits {
/** @brief Maximum URL length (8KB) - per RFC 7230 guidance for URI length */
constexpr std::size_t MAX_URL_LENGTH = 8192;

/** @brief Maximum header name length (1KB) - prevents memory exhaustion */
constexpr std::size_t MAX_HEADER_NAME_LENGTH = 1024;

/** @brief Maximum header value length (8KB) - prevents memory exhaustion */
constexpr std::size_t MAX_HEADER_VALUE_LENGTH = 8192;

/** @brief Maximum number of headers per message (100) - RFC recommendation */
constexpr std::size_t MAX_HEADERS_COUNT = 100;

/** @brief A chunk limit (16MB) for a program that sets one (`request_limits::max_chunk_size`): none is set by default (Huly QB-1421) */
constexpr std::size_t MAX_CHUNK_SIZE = 16 * 1024 * 1024;

/** @brief Maximum total body size (100MB) - default upload limit */
constexpr std::size_t MAX_BODY_SIZE = 100 * 1024 * 1024;

/**
 * @brief Upper bound (64KB) on how much body buffer a declared `Content-Length` may pre-reserve.
 * @details `Content-Length` is attacker-controlled all the way up to `MAX_BODY_SIZE`, and it is
 *          known at headers-complete — i.e. before a single body byte has arrived. Honouring it
 *          verbatim lets a ~40-byte request that then sends nothing pin `MAX_BODY_SIZE` of heap
 *          per connection until the idle timeout: ~2.6 million times amplification, and trivially
 *          multiplied by the connection count.
 *
 *          Capping the hint keeps the optimisation that matters — the overwhelming majority of real bodies fit in
 *          one allocation and never regrow — while making the pre-body commitment independent of what the peer
 *          claims. Anything larger simply grows geometrically as bytes actually arrive, so memory tracks delivered
 *          traffic. The cap bounds a Parser driven directly: the h1 protocol copies a declared body and reserves none.
 */
constexpr std::size_t MAX_BODY_RESERVE_HINT = 64 * 1024;
} // namespace qb::http::protocol_limits

namespace qb::http::detail {
/// A byte a field name may carry: a token character (RFC 9110 section 5.6.2), in either case.
[[nodiscard]] constexpr bool
is_field_name_byte(const unsigned char c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '!' || c == '#' || c == '$' || c == '%'
           || c == '&' || c == '\'' || c == '*' || c == '+' || c == '-' || c == '.' || c == '^' || c == '_' || c == '`' || c == '|' || c == '~';
}

/// A byte a field value may carry: HTAB, SP and every byte above it but DEL -- not CR, LF, NUL, another control byte or
/// DEL (RFC 9110 section 5.5).
[[nodiscard]] constexpr bool
is_field_value_byte(const unsigned char c) noexcept {
    return c == '\t' || (c >= 0x20 && c != 0x7F);
}

/**
 * @brief Whether a request field's name can be sent: the HTTP/1.1 serializer's rule, which the three clients apply
 *        (Huly QB-1191): not empty, at most `MAX_HEADER_NAME_LENGTH` octets, token characters alone. A name a client
 *        cannot send refuses its request, 400 (unsendable_field()).
 * @details Inline, in each caller's field loop: the serializer's own copy was kept apart for that (a second caller of
 *          it made g++ stop inlining it into the serializer's loop).
 */
[[nodiscard]] inline bool
sendable_field_name(const std::string_view name) noexcept {
    return !name.empty() && name.size() <= protocol_limits::MAX_HEADER_NAME_LENGTH
           && std::all_of(name.begin(), name.end(), [](const char c) { return is_field_name_byte(static_cast<unsigned char>(c)); });
}

/// Whether a request field's value can be sent: the HTTP/1.1 serializer's rule, at most `MAX_HEADER_VALUE_LENGTH`
/// octets of is_field_value_byte(); see sendable_field_name(). SP and HTAB at its edges are not part of the value (RFC
/// 9110 section 5.5): HTTP/1.1 writes them, the receiver strips them, and HTTP/2 and HTTP/3 send the value without them.
[[nodiscard]] inline bool
sendable_field_value(const std::string_view value) noexcept {
    return value.size() <= protocol_limits::MAX_HEADER_VALUE_LENGTH
           && std::all_of(value.begin(), value.end(), [](const char c) { return is_field_value_byte(static_cast<unsigned char>(c)); });
}

/**
 * @brief Why a field cannot be sent, naming it: "request header field `x-a` cannot be sent: its value carries LF" --
 *        the reason the three clients answer such a request with, 400 (Huly QB-1191). For a field
 *        sendable_field_name() or sendable_field_value() refuses; a byte that cannot be printed is written `\xNN`. Cold,
 *        out of line (request.cpp).
 * @param section What the field is in: "request header", "response header" (the Response serializer's), "request
 *        trailer", or "trailer" (a serializer's, for a request or a response).
 * @param name The field's name.
 * @param value The value refused, or none when the name is.
 */
[[nodiscard]] std::string unsendable_field(std::string_view section, std::string_view name, const std::string_view *value);
} // namespace qb::http::detail

namespace qb::http {
/**
 * @brief The limits a server applies to every request it reads, on HTTP/1.1, HTTP/2 and HTTP/3 alike (Huly QB-94).
 * @details A value type: a server keeps one (`set_request_limits` / `request_limits()` on the HTTP/1.1, HTTP/2,
 *          HTTP/3 and dual-stack servers) and reads it as each request arrives, so a change applies to the
 *          requests that follow, never to one half read. 0 means no limit of that kind: the default for a chunk,
 *          which is then held to what the body may still take (Huly QB-1421). A request over a limit is answered,
 *          never dropped, once it is known well-formed -- a malformed request stays the error it is, whatever limit
 *          it also passes (Huly QB-1195, QB-1197): `414 URI Too Long` for the target, `431 Request Header Fields Too
 *          Large` for a field name, a field value or the number of regular fields of a section (the header section, the
 *          trailer section), `413 Content Too Large` for the body or -- HTTP/1.1 only -- a chunk. HTTP/1.1 then
 *          closes the connection after that answer, HTTP/2 resets the stream with NO_ERROR, HTTP/3 sends
 *          STOP_SENDING with H3_NO_ERROR. The other defaults are `protocol_limits`' constants; the HTTP/3 server's
 *          body default is its own 64 MiB. Clients read responses under the defaults. HTTP/2 keeps its 1 MiB
 *          HPACK header-list cap (`qb::http2::protocol_limits::MAX_HEADER_LIST_SIZE`) under these, HTTP/3 the 1 MiB
 *          field section it advertises, a section past it answered 431 (Huly QB-1196; 64 KiB until QB-1203).
 */
struct request_limits {
    std::size_t max_url_length          = protocol_limits::MAX_URL_LENGTH;          ///< the request target, in bytes (414)
    std::size_t max_header_name_length  = protocol_limits::MAX_HEADER_NAME_LENGTH;  ///< one field name, in bytes (431)
    std::size_t max_header_value_length = protocol_limits::MAX_HEADER_VALUE_LENGTH; ///< one field value, in bytes (431)
    std::size_t max_headers_count       = protocol_limits::MAX_HEADERS_COUNT;       ///< regular fields per section (431)
    std::size_t max_chunk_size          = 0;                                        ///< one chunk, HTTP/1.1 (413): none of its own
    std::size_t max_body_size           = protocol_limits::MAX_BODY_SIZE;           ///< the whole body, in bytes (413)

    /// The same limits with every 0 ("none") read as the largest size, so each check stays one comparison.
    [[nodiscard]] constexpr request_limits
    normalized() const noexcept {
        constexpr auto none = [](std::size_t v) noexcept {
            return v == 0 ? std::numeric_limits<std::size_t>::max() : v;
        };
        return {none(max_url_length),    none(max_header_name_length), none(max_header_value_length),
                none(max_headers_count), none(max_chunk_size),         none(max_body_size)};
    }
};
} // namespace qb::http

#include <qb/io/async.h>
#include <qb/system/allocator/pipe.h>
#include <qb/utility/branch_hints.h> // QB_MSVC_FORCEINLINE (the Host check's helpers, Huly QB-1186), QB_NOINLINE (QB-1248)
#include "../../headers.h"           // detail::is_forbidden_trailer_field (trailer sections, Huly QB-1067)
#include "../../logger.h"            // LOG_HTTP_ERROR (what ends a connection, refuse_both())
#include "../../message_base.h"      // detail::store_received_trailer (trailers(), Huly QB-1073)
#include "../../origin.h"            // origin::request_target_uri (Huly QB-1177), is_request_authority (QB-1186)
#include "../../types.h"
#include "../../utility.h"

/**
 * @brief HTTP module namespace for the QB C++ Actor Framework
 *
 * This namespace provides a comprehensive set of classes and functions for HTTP protocol
 * handling, including client and server implementations, request/response processing,
 * header management, content negotiation, and routing. The implementation follows
 * HTTP/1.1 standards and supports advanced features such as:
 *
 * - Complete HTTP request and response handling with headers and body processing
 * - Content compression and decompression (with zlib support)
 * - Cookie parsing and management (RFC 6265)
 * - Multipart form data handling (RFC 7578)
 * - Date handling for HTTP headers (RFC 7231)
 * - RESTful API routing with path parameter extraction
 * - Asynchronous client and server implementations
 * - Support for both string and string_view based operations for performance
 * optimization
 *
 * The HTTP module is built on top of the QB Actor Framework's asynchronous I/O system,
 * making it fully non-blocking and suitable for high-performance applications.
 */
namespace qb::http {
namespace detail {
struct header_section;
}

/**
 * @brief HTTP message parser
 * @tparam MessageType The message type to parse (Request or Response)
 *
 * Parser based on llhttp that handles HTTP messages. It processes
 * headers, body chunks, and status information according to the
 * HTTP protocol specification. Key features include:
 *
 * - High-performance message parsing using the llhttp library
 * - Event-driven callback architecture for efficient processing
 * - Support for chunked transfer encoding
 * - Header field and value parsing with case-insensitive handling
 * - Content-Length detection and body allocation optimization
 * - Support for both request and response parsing
 * - Proper HTTP version detection
 * - Upgrade protocol handling (e.g., for WebSockets)
 *
 * The parser implements the HTTP/1.1 specification and correctly handles
 * all standard HTTP message elements, providing a robust foundation for
 * both client and server implementations.
 *
 * A Parser holds no pointer to itself, so its implicit copy and move are complete at
 * every phase (request line, header block, body): the copy continues the parse into its
 * own message and leaves the source alone.
 *
 * Every callback llhttp calls is noexcept, and one that fails to allocate refuses the message --
 * 503 (refuse_for_exception()) -- so no exception unwinds through llhttp's C frames.
 */
template <typename MessageType>
struct Parser : public http_t {
    using String = std::string;

private:
    /// The Parser an llhttp callback runs for. llhttp hands each callback the state it is
    /// executing, which IS this object's `http_t` base — whatever the Parser was copied or moved
    /// from. Nothing is read through `http_t::data`: a self-pointer stored there was copied
    /// verbatim by the implicit copy and move, so a copy parsed into its source (Huly QB-510).
    [[nodiscard]] static Parser *
    self_of(http_t *parser) noexcept {
        return static_cast<Parser *>(parser);
    }

    static int
    fail_with_reason(http_t *parser, const char *reason) noexcept {
        http_set_error_reason(parser, self_of(parser)->_failure_reason = reason); // kept: parse() restores it (Huly QB-1279)
        return HPE_USER;
    }

    /// Fails the message for a size limit, a target that names no resource, a Host field that names no authority or
    /// a major version other than 1, and records the status it answers (refusal_status()): the server's session answers it,
    /// then closes, instead of closing on silence (Huly QB-168, QB-1186).
    static int
    refuse_with_status(http_t *parser, const char *reason, http_status status) noexcept {
        self_of(parser)->_refusal_status = status;
        return fail_with_reason(parser, reason);
    }

protected:
    /// Refuses the message for the exception a callback caught. llhttp is C and calls every callback from its own
    /// frames, which no exception may unwind: each callback is noexcept, and each that allocates -- the target, a field
    /// line, the Host value it rewrites, a chunk, a trailer field -- ends in a handler that calls this. The exception
    /// used to unwind through llhttp up to the protocol's noexcept getMessageSize(), which terminated the process
    /// (Huly QB-1186). An allocation failure is 503: the server cannot take the request now, which a client may send
    /// again (RFC 9110 §15.6.4), not a request it judged; any other exception 500, a condition it did not expect
    /// (§15.6.1). The session answers it as any refusal, and closes the connection if it cannot build the answer.
    /// The h1 protocol refuses a body it cannot keep with it too (keep_body(), Huly QB-1284).
    static int
    refuse_for_exception(http_t *parser) noexcept {
        try {
            throw;
        } catch (std::bad_alloc const &) {
            return refuse_with_status(parser, "HTTP parser could not allocate", HTTP_STATUS_SERVICE_UNAVAILABLE);
        } catch (...) {
            return refuse_with_status(parser, "HTTP parser callback threw", HTTP_STATUS_INTERNAL_SERVER_ERROR);
        }
    }

private:
    /// Ends @p value at its last octet that is no whitespace: the OWS around a field line value is not part of it (RFC
    /// 9112 §5), and llhttp drops only the run before it -- `Host: a ` was the value `a `, no host (Huly QB-1186).
    /// Forced inline on MSVC, as note_header_field() and check_host_field() are: left out of line there -- three calls
    /// on the header-complete path of every request, where g++ inlines them -- the Host check cost a 2-line GET 38 ns
    /// (+12 %) a parse on MSVC 19.51 against the 7..10 ns of the check itself on g++ 14 (Huly QB-1186).
    static QB_MSVC_FORCEINLINE String &
    without_trailing_whitespace(String &value) noexcept {
        if (!value.empty() && (value.back() == ' ' || value.back() == '\t')) [[unlikely]]
            value.erase(value.find_last_not_of(" \t") + 1); // npos + 1 is 0 (llhttp hands no value of whitespace alone)
        return value;
    }

    static int // the status a message's Transfer-Encoding is refused with, 0 for `chunked` alone (RFC 9112 §6.1, §6.3; QB-1248)
    transfer_encoding_refusal(http_t const *parser, MessageType const &msg) {
        auto it = msg.headers().find("Transfer-Encoding");
        if (it == msg.headers().end())
            return 0;
        const bool  connect = parser->type == HTTP_REQUEST && parser->method == HTTP_CONNECT; // no content, so no coding (RFC 9110 §9.3.6)
        std::size_t tokens  = 0; // the non-empty tokens of every field line, scanned in place: nothing allocated (Huly QB-1248)
        std::size_t chunked = 0; // how many of them are `chunked`: applied twice it is no framing (§6.1), 400 whatever llhttp let through
        for (const auto &value : it->second) {
            for (std::size_t from = 0; from != std::string_view::npos;) {
                const auto comma = value.find(',', from);
                const auto token = utility::trim_http_whitespace(std::string_view(value).substr(from, comma - from));
                tokens += !token.empty();
                chunked += utility::iequals(token, "chunked");
                from = comma == std::string_view::npos ? comma : comma + 1;
            }
        }
        return connect ? 400 : tokens == 1 && chunked == 1 ? 0 : chunked < 2 && (parser->flags & F_CHUNKED) ? 501 : 400; // 501: §6.1
    }

    /**
     * @brief Default callback for HTTP data
     *
     * The parser calls this for data that the message does not store.
     * Examples include the protocol and chunk extension names.
     *
     * The parser pointer, data pointer and byte count are unused.
     * The callback leaves the message unchanged.
     * Parsing continues with the next event.
     * @return Always returns 0 (success)
     */
    static int
    default_http_data_cb(http_t *, const char *, size_t) noexcept {
        return 0;
    }

    /**
     * @brief Default callback for HTTP events
     *
     * Use this callback when an event needs no processing.
     * It leaves the message unchanged and lets parsing continue.
     *
     * The parser pointer is unused.
     * @return Always returns 0 (success)
     */
    static int
    default_http_cb(http_t *) noexcept {
        return 0;
    }

    /**
     * @brief URL parsing callback
     * @param parser Parser instance
     * @param at Pointer to URL data
     * @param length Length of URL data
     * @return Result code (0 for success)
     *
     * Called when the URL portion of a request is parsed, possibly in several pieces: each is appended to
     * the target, which on_url_complete() reads once it has ended. This is only used for request messages;
     * for response messages, this callback does nothing.
     */
    static int
    on_url(http_t *parser, const char *at, size_t length) noexcept try {
        if constexpr (MessageType::type == HTTP_REQUEST) {
            auto      *self          = self_of(parser);
            const auto next_url_size = self->_url_bytes_seen + length;
            if (next_url_size > self->_limits.max_url_length) {
                return refuse_with_status(parser, "HTTP URL exceeds configured size limit", HTTP_STATUS_URI_TOO_LONG);
            }
            self->msg.method() = static_cast<http_method>(parser->method);
            if (self->_url_bytes_seen == 0) {
                self->_url_buffer.clear();
                self->_url_buffer.reserve(std::min(next_url_size, protocol_limits::MAX_URL_LENGTH)); // a hint, not the limit
            }
            self->_url_buffer.append(at, length);
            self->_url_bytes_seen = next_url_size;
        } else {
            (void) at;
            (void) length;
        }
        return 0;
    } catch (...) {
        return refuse_for_exception(parser);
    }

    /**
     * @brief Builds the request's URI once its target has ended
     * @param parser Parser instance
     * @return 0, or the refusal of the request: 400, or 503 for a target that cannot be stored (Huly QB-1248)
     *
     * The target's form decides what is an authority (RFC 9112 §3.2), and origin::request_target_uri()
     * reads it: an origin-form target (`/path?query`) by qb::io::uri::origin_form(), so `//a/b` is the
     * path `//a/b` and the authority is the Host field's, never the `a` a URI reference names (Huly
     * QB-1177); an absolute-form one as a URI with an authority and no userinfo; the authority-form of a
     * CONNECT request as a host and a port; the asterisk-form of an OPTIONS request as `*`. A path may hold
     * `[`, `]` and `|`, which a browser sends unencoded (QB-1187). Any other target names no resource and
     * is answered 400 (one with a byte the URI parser refuses reached the route of the empty path, a
     * fragment the route of its path, a GET `*` a 404). The target is read into the request's own uri, in
     * place: a uri built apart and moved in cost 830 instructions a request.
     */
    static int
    on_url_complete(http_t *parser) noexcept try {
        if constexpr (MessageType::type == HTTP_REQUEST) {
            auto *self = self_of(parser);
            if (!qb::http::origin::request_target_uri(self->msg.uri(), self->_url_buffer, parser->method == HTTP_CONNECT,
                                                      parser->method == HTTP_OPTIONS))
                return refuse_with_status(parser, "HTTP request target names no resource", HTTP_STATUS_BAD_REQUEST);
        }
        return 0;
    } catch (...) {
        return refuse_for_exception(parser);
    }

    /// Whether the four octets at @p name spell `host` in any case: one 32-bit load OR'd with 0x20202020 against `host`.
    /// The only octets that fold to `h`, `o`, `s` and `t` under that OR are the two cases of each letter, so the verdict is
    /// utility::iequals()'s on a name of four octets -- which MSVC 19.51 rendered as four byte compares with three branches
    /// each, on the header-complete path of every request (Huly QB-1186). Forced inline on MSVC, as its callers are.
    static QB_MSVC_FORCEINLINE bool
    is_host_name(char const *const name) noexcept {
        std::uint32_t word;
        std::memcpy(&word, name, sizeof word);
        return (word | 0x20202020u) == std::bit_cast<std::uint32_t>(std::array<char, 4>{'h', 'o', 's', 't'});
    }

    /// Notes, as the header section stores each field, what every message is asked: whether it has a Transfer-Encoding, and a
    /// request its Host, counted and read, and whether it has a Cookie. The message's fields were asked for them by name, a fold,
    /// a hash and a probe each time (Huly QB-1284); here a name of another length costs its length's comparison. A trailer field
    /// is none of them: store_trailer_field() stores it. Forced inline on MSVC, which kept it out of line
    /// (without_trailing_whitespace()).
    static QB_MSVC_FORCEINLINE void
    note_header_field(Parser *self, String const &name, String const &value) noexcept {
        if (name.size() == 17 && utility::iequals(name, "transfer-encoding")) [[unlikely]]
            self->_transfer_encoding = true;
        if constexpr (MessageType::type == HTTP_REQUEST) {
            if (name.size() == 4 && is_host_name(name.data())) {
                ++self->_host_fields;
                if (value != self->_host_accepted) // a connection names one host, request after request: read once
                    self->read_host(value);
            } else if (name.size() == 6 && utility::iequals(name, "cookie")) {
                self->_cookie = true;
            }
        }
    }

    /// Reads a Host value other than the last one accepted, and keeps it when it is accepted too. What is kept is the text
    /// itself, never a refused one, and one of at most `kept_host_size`, so that an idle connection holds no more than that.
    /// The verdict depends on the octets alone (origin::is_request_authority()), so it is the same on every request, and on
    /// another connection. Keeping is an economy: where the copy cannot be allocated the request is served, and the next one's
    /// value is read.
    QB_NOINLINE void
    read_host(String const &value) noexcept {
        if (value.empty())
            return; // a target URI with no authority (RFC 9112 §3.2)
        if (!qb::http::origin::is_request_authority(value)) {
            _host_malformed = true;
            return;
        }
        if (value.size() > kept_host_size)
            return;
        try {
            if (value.size() > _host_accepted.capacity())
                String(value).swap(_host_accepted); // of its own size: assign() may take twice the old one
            else
                _host_accepted = value;
        } catch (...) {
        }
    }

    /**
     * @brief Checks a request's Host field once its header section has ended
     * @param parser Parser instance
     * @param msg The request
     * @return 0, or the refusal of the request: 400
     *
     * The Host field names the request's authority (RFC 9112 §3.2): an HTTP/1.1 request carries one (HTTP/1.0 may
     * send none), no request carries two field lines of it, and its value is empty -- a target URI with no
     * authority -- or a host and an optional port, as origin::is_request_authority() reads one. An origin-form
     * target's authority IS that field (§3.3): with two lines, `header("Host")` read the first while a proxy before
     * the server may have routed by the other (Huly QB-1186). A target that names its authority itself -- the
     * absolute-form (§3.2.2), or a CONNECT request's authority-form (§3.3) -- overrides the field, which is still
     * required and checked: the field then reads the target's authority as the client wrote it, so no reader of it
     * takes the host it named instead (an HTTP/1.0 request that sends none has none: the URI names it).
     *
     * Forced inline on MSVC, which kept it out of line (without_trailing_whitespace()).
     */
    static QB_MSVC_FORCEINLINE int
    check_host_field(http_t *parser, MessageType &msg) {
        auto const *self = self_of(parser);
        if (self->_host_fields == 0) {
            if (parser->http_major > 1 || (parser->http_major == 1 && parser->http_minor >= 1))
                return refuse_with_status(parser, "HTTP/1.1 request has no Host field", HTTP_STATUS_BAD_REQUEST);
            return 0;
        }
        if (self->_host_fields != 1)
            return refuse_with_status(parser, "HTTP request has more than one Host field", HTTP_STATUS_BAD_REQUEST);
        if (self->_host_malformed)
            return refuse_with_status(parser, "HTTP Host field is not a host and an optional port", HTTP_STATUS_BAD_REQUEST);
        if (!msg.uri().host().empty()) { // the target's authority, as the client wrote it (§3.3)
            std::string_view const target = msg.uri().source();
            auto const             scheme = target.find("://");
            auto const             begin  = scheme == std::string_view::npos ? 0 : scheme + 3;
            msg.headers().find("host")->second.front().assign(target.substr(begin, target.find_first_of("/?", begin) - begin));
        }
        return 0;
    }

    /**
     * @brief Record the numeric status of a response.
     * @param parser Parser holding the status code.
     * The remaining arguments describe the reason phrase.
     * The callback ignores those bytes.
     * @return Zero to continue parsing.
     *
     * The parser supplies the code separately from the phrase.
     * A response stores that code in its status field.
     * For a request the callback leaves the message unchanged.
     * Both parser configurations use the same callback.
     */
    static int
    on_status(http_t *parser, const char *, size_t) noexcept {
        if constexpr (MessageType::type == HTTP_RESPONSE) {
            auto &msg    = self_of(parser)->msg;
            msg.status() = static_cast<http_status>(parser->status_code);
            // The reason phrase does not affect the status code.
        }
        return 0;
    }

    /**
     * @brief Stores the trailer field the parser holds, if any, into the message's trailer section.
     * @param parser Parser instance
     * @return 0, or the refusal of the message
     *
     * A header-section field is stored when the next one begins or when the section ends (inline
     * in on_header_field / on_headers_complete); a trailer-section field when its value ends, here
     * through on_value_end: the last one is followed by neither, and it was dropped (Huly QB-1067).
     * A trailer field goes to the message's `trailers()` -- and to its header fields too, for 3.x
     * compatibility -- as HTTP/2 and HTTP/3 store theirs (detail::store_received_trailer, Huly
     * QB-1073); one a trailer section must not carry (framing, connection, routing, proxy
     * authentication: detail::is_forbidden_trailer_field) refuses the message, as they refuse
     * their stream -- merged, a trailer `Content-Length` would sit beside the chunked framing.
     */
    static int
    store_trailer_field(http_t *parser) {
        auto *self = self_of(parser);
        if (self->_last_header_token != HeaderToken::VALUE || self->_last_header_key.empty()) {
            return 0;
        }
        if (self->_last_header_value.size() > self->_limits.max_header_value_length) {
            return refuse_with_status(parser, "HTTP header value exceeds configured size limit", HTTP_STATUS_REQUEST_HEADER_FIELDS_TOO_LARGE);
        }
        if (qb::http::detail::is_forbidden_trailer_field(self->_last_header_key)) // a request's: 400 (Huly QB-1248)
            return refuse_with_status(parser, "HTTP trailer section carries a field it must not (framing, connection, routing)",
                                      HTTP_STATUS_BAD_REQUEST);
        qb::http::detail::store_received_trailer(self->msg, self->_last_header_key, without_trailing_whitespace(self->_last_header_value));
        self->_last_header_key.clear();
        self->_last_header_value.clear();
        return 0;
    }

    /**
     * @brief Header value complete callback (llhttp's on_header_value_complete) of a trailer section:
     *        stores the field as soon as its value ends, so the last one is not lost and a refusal is
     *        the parser's error (a refusal returned from on_message_complete would read as the
     *        completion llhttp signals there). Installed only after the header section of a chunked
     *        message (trailer_settings, by on_headers_complete): a header-section field keeps its lazy
     *        store, inline in on_header_field / on_headers_complete, at no cost per field.
     * @param parser Parser instance
     * @return 0, or the refusal of the message
     */
    static int
    on_value_end(http_t *parser) noexcept try {
        return store_trailer_field(parser);
    } catch (...) {
        return refuse_for_exception(parser);
    }

    /**
     * @brief Header field name parsing callback
     * @param parser Parser instance
     * @param at Pointer to header field name data
     * @param length Length of header field name data
     * @return Result code (0 for success)
     *
     * Called when a header field name is parsed.
     * Stores the header field name for association with its value.
     * Header field names are case-insensitive as per HTTP specification.
     */
    static int
    on_header_field(http_t *parser, const char *at, size_t length) noexcept try {
        auto *self = self_of(parser);
        if (self->_last_header_token == HeaderToken::VALUE && !self->_last_header_key.empty()) {
            if (self->_last_header_value.size() > self->_limits.max_header_value_length) {
                return refuse_with_status(parser, "HTTP header value exceeds configured size limit",
                                          HTTP_STATUS_REQUEST_HEADER_FIELDS_TOO_LARGE);
            }
            note_header_field(self, self->_last_header_key, without_trailing_whitespace(self->_last_header_value));
            // The name is given to the map, which folds it where it is; what is left in either buffer -- the name, when the map
            // has it already -- is cleared where the next name, and the next value, begin.
            self->msg.headers()[std::move(self->_last_header_key)].push_back(self->_last_header_value);
        }

        if (self->_last_header_token != HeaderToken::FIELD) {
            if (++self->_header_pairs_seen > self->_limits.max_headers_count) {
                return refuse_with_status(parser, "HTTP header count exceeds configured limit", HTTP_STATUS_REQUEST_HEADER_FIELDS_TOO_LARGE);
            }
            self->_last_header_key.clear();
        }

        self->_last_header_key.append(at, length);
        if (self->_last_header_key.size() > self->_limits.max_header_name_length) {
            return refuse_with_status(parser, "HTTP header name exceeds configured size limit", HTTP_STATUS_REQUEST_HEADER_FIELDS_TOO_LARGE);
        }
        self->_last_header_token = HeaderToken::FIELD;
        return 0;
    } catch (...) {
        return refuse_for_exception(parser);
    }

    /**
     * @brief Header value parsing callback
     * @param parser Parser instance
     * @param at Pointer to header value data
     * @param length Length of header value data
     * @return Result code (0 for success)
     *
     * Called when a header value is parsed.
     * Associates the value with the previously parsed header field name.
     * Multiple values for the same header are stored as a vector.
     */
    static int
    on_header_value(http_t *parser, const char *at, size_t length) noexcept try {
        auto *self = self_of(parser);
        if (self->_last_header_token != HeaderToken::VALUE) {
            self->_last_header_value.clear();
        }
        self->_last_header_value.append(at, length);
        if (self->_last_header_value.size() > self->_limits.max_header_value_length) {
            return refuse_with_status(parser, "HTTP header value exceeds configured size limit", HTTP_STATUS_REQUEST_HEADER_FIELDS_TOO_LARGE);
        }
        self->_last_header_token = HeaderToken::VALUE;
        return 0;
    } catch (...) {
        return refuse_for_exception(parser);
    }

    /**
     * @brief Headers complete callback
     * @param parser Parser instance
     * @return HPE_PAUSED to pause the parser after headers
     *
     * Called when all headers have been parsed.
     * Finalizes header processing and prepares for body parsing.
     * This callback:
     * 1. Sets the HTTP version, and refuses a request whose major version is not 1: 505
     * 2. Checks a request's Host field (check_host_field()); reads a response's declared length as none for 1xx, 204, 304
     *    and a HEAD's (`_body_forbidden`), marking it and a 1xx F_SKIPBODY (no body); refuses a declared length past the limit: 413
     * 3. For a Parser driven directly, reserves memory for the declared body (the h1 protocol copies it: none); sets upgrade
     * 4. Marks headers as completed and pauses the parser
     *
     * The parser is paused to allow the application to process headers
     * before continuing with the body. The message's typed Content-Type is set neither here
     * nor anywhere else in the parser: `content_type()` derives it from the raw header on its
     * first read (Huly QB-506), on every framing path -- the protocol frames Content-Length,
     * empty, HEAD and close-delimited bodies itself and never reaches on_message_complete --
     * and a message nobody asks never parses it.
     */
    static int
    on_headers_complete(http_t *parser) noexcept try {
        auto *self = self_of(parser);
        auto &msg  = self->msg;
        if (self->_last_header_token == HeaderToken::VALUE && !self->_last_header_key.empty()) {
            if (self->_last_header_value.size() > self->_limits.max_header_value_length) {
                return refuse_with_status(parser, "HTTP header value exceeds configured size limit",
                                          HTTP_STATUS_REQUEST_HEADER_FIELDS_TOO_LARGE);
            }
            note_header_field(self, self->_last_header_key, without_trailing_whitespace(self->_last_header_value));
            msg.headers()[std::move(self->_last_header_key)].push_back(self->_last_header_value); // as on_header_field() does
        }
        self->_last_header_token = HeaderToken::NONE;
        self->_header_pairs_seen = 0; // a trailer section counts its fields on its own, as HTTP/2 and HTTP/3 do (Huly QB-94)
        msg.major_version        = parser->http_major;
        msg.minor_version        = parser->http_minor;
        if constexpr (MessageType::type == HTTP_REQUEST) {
            // A major version other than 1 is one the server does not support: 505 (RFC 9110 §15.6.6). llhttp reads two,
            // HTTP/0.9 -- a request line with no version, read with the field lines after it, or 0.9 written out -- and
            // HTTP/2.0, which is no text protocol; both were served as HTTP/1.x.
            if (parser->http_major != 1) [[unlikely]]
                return refuse_with_status(parser, "HTTP request version is not 1.x", HTTP_STATUS_HTTP_VERSION_NOT_SUPPORTED);
        }
        if (self->_transfer_encoding) { // a HEAD's response, a 1xx, a 204, a 304: nothing follows to decode, whatever it names
            if (msg.has_header("Content-Length"))
                return refuse_with_status(parser, "HTTP Transfer-Encoding with Content-Length is forbidden", HTTP_STATUS_BAD_REQUEST);
            if (const int code = transfer_encoding_refusal(parser, msg); // 501 or 400 (RFC 9112 §6.1, §6.3; Huly QB-1248)
                code && !(self->_body_forbidden || qb::http::detail::status_carries_no_body(parser->status_code)))
                return refuse_with_status(parser, "Unsupported HTTP Transfer-Encoding", static_cast<http_status>(code));
            parser->flags    = static_cast<uint16_t>(parser->flags & ~F_CONNECTION_KEEP_ALIVE); // faulty framing before HTTP/1.1: close (§6.1)
            parser->settings = const_cast<http_settings_s *>(&trailer_settings); // a chunked body's trailers (QB-1067); harmless on no body
        }
        if constexpr (MessageType::type == HTTP_REQUEST) {
            if (int const refused = check_host_field(parser, msg); refused != 0) {
                return refused;
            }
            // A request with neither Content-Length nor Transfer-Encoding has no body (RFC 9112 §6.3), and llhttp says so: it starts
            // every message at a length of 0 and writes a declared length alone. No length is rewritten here (Huly QB-1280): 2^64-1
            // is a length a peer declares, as any other, and every declared length meets the body's bound below (413 past it);
            // getMessageSize() checks that the header section and the declared length fit together under its io's read cap -- in a
            // size_t, when it has none -- before it adds them.
            if (parser->content_length != 0 && parser->method == HTTP_CONNECT) [[unlikely]] // a CONNECT has no content (RFC 9110 §9.3.6)
                return refuse_with_status(parser, "HTTP CONNECT request declares content", HTTP_STATUS_BAD_REQUEST);
        } else if constexpr (MessageType::type == HTTP_RESPONSE) {
            const auto status = parser->status_code;
            if (self->_body_forbidden || (status >= 100 && status < 200)) // a HEAD's response, a 1xx: llhttp's no-body mark (QB-1248)
                parser->flags |= F_SKIPBODY;
            if (self->_body_forbidden || qb::http::detail::status_carries_no_body(status)) { // or answers a HEAD (QB-1248)
                parser->content_length = 0;
            }
        }
        if (parser->content_length > self->_body_bound) {
            return refuse_with_status(parser, "HTTP Content-Length exceeds configured body size limit", HTTP_STATUS_PAYLOAD_TOO_LARGE);
        }
        // Reserve on `_chunked`, which a Parser driven directly reads the body into (the protocol copies it: reserve off).
        // The message adopts `_chunked` in on_message_complete (Huly QB-1216): a reserve on its own buffer would be lost.
        //
        // And cap the hint: see MAX_BODY_RESERVE_HINT. `content_length` is peer-supplied and is
        // known before any body byte arrives, so an unbounded reserve turns a ~40-byte request
        // into a 100 MB allocation held for the connection's lifetime.
        const auto hint = std::min<std::size_t>(static_cast<std::size_t>(parser->content_length), protocol_limits::MAX_BODY_RESERVE_HINT);
        if (hint != 0 && self->_reserve_declared_body) // not for a declared 0, nor for the protocol, which copies it (QB-1248)
            self->body_buffer(hint).reserve(hint);
        msg.upgrade              = static_cast<bool>(parser->upgrade);
        msg.keep_alive           = http_should_keep_alive(parser) && !(parser->flags & F_CONNECTION_CLOSE); // `close` first (§9.3)
        self->_headers_completed = true;
        return HPE_PAUSED;
    } catch (...) {
        return refuse_for_exception(parser);
    }

    /// llhttp's on_chunk_header, where a chunk's size line ends: the chunk's framing credit (Huly QB-1280). A request's chunk past
    /// the chunk limit, or past what the body may still take (QB-1421), is refused 413 before a byte of it is read (QB-1248), once its
    /// size line's own verdict is settled -- a framing refused is 400 wherever a bound stands: credit_chunk() pauses llhttp for it, as
    /// at the last chunk, and finish_parse() answers.
    static int
    on_chunk_header(http_t *parser) noexcept {
        return self_of(parser)->credit_chunk(parser->content_length);
    }

    /**
     * @brief Message body parsing callback: a piece of the body, accumulated in the chunked buffer under the body limit; 0 or a refusal
     * @param parser Parser instance
     * @param at Pointer to body data
     * @param length Length of body data
     */
    static int
    on_body(http_t *parser, const char *at, size_t length) noexcept try {
        auto *self = self_of(parser);
        if (parser->flags & F_CHUNKED) // the size line before this data, settled before the body's bound is met (Huly QB-1280)
            if (const int refused = self->settle_framing(at, length); refused != 0) [[unlikely]]
                return refused;
        const auto next_total = self->_body_bytes_seen + length;
        if (next_total > self->_body_bound) {
            return refuse_with_status(parser, "HTTP body exceeds configured size limit", HTTP_STATUS_PAYLOAD_TOO_LARGE);
        }
        auto &chunked = self->body_buffer(length);
        std::copy_n(at, length, chunked.allocate_back(length));
        self->_body_bytes_seen = next_total;
        return 0;
    } catch (...) {
        return refuse_for_exception(parser);
    }

    /**
     * @brief Message complete callback
     * @param parser Parser instance
     * @return 1 to signal message completion
     *
     * Called when the entire HTTP message has been parsed.
     * Finalizes message processing by:
     * 1. Moving the accumulated body data to the message body
     * 2. Returning 1 to signal message completion
     *
     * The typed Content-Type is derived from the raw header when first read; nothing is
     * re-written here, so a message without a Content-Type does not gain an empty one.
     */
    static int
    on_message_complete(http_t *parser) noexcept {
        auto p        = self_of(parser);
        p->msg.body() = std::move(p->_chunked); // the body adopts the buffer: no pipe is created to be replaced (Huly QB-1216)
        return 1;
    }

protected:
    MessageType msg; ///< The message being constructed (Request or Response)

private:
    /**
     * @brief HTTP parser settings with callback functions
     *
     * This static configuration defines all the callbacks used by the llhttp parser. Most callbacks are set to default
     * no-op functions, while the essential ones are set to the specific handlers defined in this class.
     */
    static const http_settings_s inline settings{
        &Parser::default_http_cb,      // on message begin
        &Parser::default_http_data_cb, // on protocol
        &Parser::on_url,               // on url
        &Parser::on_status,            // on status
        &Parser::default_http_data_cb, // on method
        &Parser::default_http_data_cb, // on version
        &Parser::on_header_field,      // on header field
        &Parser::on_header_value,      // on header value
        &Parser::default_http_data_cb, // on chunk extention name
        &Parser::default_http_data_cb, // on chunk extension value
        &Parser::on_headers_complete,  // on headers complete
        &Parser::on_body,              // on body
        &Parser::on_message_complete,  // on message complete
        &Parser::default_http_cb,      // on protocol complete
        &Parser::on_url_complete,      // on url complete: builds the request's URI
        &Parser::default_http_cb,      // on status complete
        &Parser::default_http_cb,      // on method complete
        &Parser::default_http_cb,      // on version complete
        &Parser::default_http_cb,      // on header field complete
        &Parser::default_http_cb,      // on header value complete
        &Parser::default_http_cb,      // on chunk extention name complete
        &Parser::default_http_cb,      // on chunk extension value complete
        &Parser::on_chunk_header,      // on chunk header: a chunk declared past the limit is refused
        &Parser::default_http_cb,      // on chunk complete
        &Parser::default_http_cb       // on reset
    };

    /**
     * @brief The settings of a chunked message's body and trailer section: settings, with on_value_end storing each trailer field
     *        when its value ends. on_headers_complete installs them for a chunked message; reset() restores settings (Huly QB-1067).
     */
    static const http_settings_s inline trailer_settings{
        &Parser::default_http_cb,      // on message begin
        &Parser::default_http_data_cb, // on protocol
        &Parser::on_url,               // on url
        &Parser::on_status,            // on status
        &Parser::default_http_data_cb, // on method
        &Parser::default_http_data_cb, // on version
        &Parser::on_header_field,      // on header field
        &Parser::on_header_value,      // on header value
        &Parser::default_http_data_cb, // on chunk extention name
        &Parser::default_http_data_cb, // on chunk extension value
        &Parser::on_headers_complete,  // on headers complete
        &Parser::on_body,              // on body
        &Parser::on_message_complete,  // on message complete
        &Parser::default_http_cb,      // on protocol complete
        &Parser::on_url_complete,      // on url complete: builds the request's URI
        &Parser::default_http_cb,      // on status complete
        &Parser::default_http_cb,      // on method complete
        &Parser::default_http_cb,      // on version complete
        &Parser::default_http_cb,      // on header field complete
        &Parser::on_value_end,         // on header value complete: stores the trailer field
        &Parser::default_http_cb,      // on chunk extention name complete
        &Parser::default_http_cb,      // on chunk extension value complete
        &Parser::on_chunk_header,      // on chunk header: a chunk declared past the limit is refused
        &Parser::default_http_cb,      // on chunk complete
        &Parser::default_http_cb       // on reset
    };
    enum class HeaderToken { NONE, FIELD, VALUE };
    String                    _last_header_key;   ///< Storage for the current header field name
    String                    _last_header_value; ///< Storage for the current header field value
    String                    _url_buffer;        ///< Storage for request-target when URL callback is fragmented
    HeaderToken               _last_header_token = HeaderToken::NONE;
    bool                      _headers_completed = false; ///< Flag indicating if headers have been fully parsed
    qb::allocator::pipe<char> _chunked;                   ///< Buffer for body content
    std::size_t               _header_pairs_seen = 0;     ///< Number of parsed header fields in the current message
    std::size_t               _body_bytes_seen   = 0;     ///< Total parsed body bytes for the current message
    std::size_t               _url_bytes_seen    = 0;     ///< Total URL bytes seen across fragmented on_url callbacks
    /// The next message's limits: set_request_limits(), normalized (0 = the largest size: one comparison each); kept by reset().
    qb::http::request_limits _limits            = qb::http::request_limits{}.normalized();
    int                      _refusal_status    = 0;       ///< The status a refusal of the current message answers (refusal_status())
    const char              *_failure_reason    = nullptr; ///< The reason a refusal of the current message gave, restored by parse() (QB-1279)
    std::size_t              _host_fields       = 0;       ///< Host field lines of the current request's header section (check_host_field())
    bool                     _host_malformed    = false;   ///< One of them names no authority (read_host())
    bool                     _transfer_encoding = false;   ///< The header section has a Transfer-Encoding field (note_header_field())
    bool                     _cookie            = false;   ///< A request's has a Cookie field (note_header_field())
    /// The longest Host value kept: a name of 253 octets (RFC 1035 §2.3.4), `:` and a port. A longer one is read each time.
    static constexpr std::size_t kept_host_size = 253 + 1 + 5;
    String                       _host_accepted; ///< The last Host value accepted, kept by reset() (read_host())
    friend struct detail::header_section;        // what the h1 protocol asks of the two flags above
    QB_MSVC_FORCEINLINE qb::allocator::pipe<char> &
    body_buffer(std::size_t expected) { // `_chunked`; restored when null and a first write of `expected` fits: the test in line (QB-1248)
        if (_chunked.capacity() == 0) [[unlikely]]
            restore_body_buffer(expected);
        return _chunked;
    }
    QB_NOINLINE QB_COLD void restore_body_buffer(std::size_t expected); ///< body_buffer()'s cold half: the pipe's initial buffer (QB-1248)

protected:
    /// Reserve a declared body at the end of its header section; the h1 protocol (it copies it) turns this off; kept by reset() (QB-1248).
    bool _reserve_declared_body = true;
    bool _body_forbidden        = false; ///< A HEAD's response: no body whatever it names; set per response, kept by reset() (QB-1248)

public:
    /// Constructor: initializes the parser and immediately calls reset() to prepare it for parsing a new message.
    /// @throws std::bad_alloc There is no memory for the body's buffer (Huly QB-1284).
    Parser()
        : http__internal_s() {
        reset();
    };

    /**
     * @brief Parse an HTTP message
     * @param buffer Buffer containing the message data
     * @param size Size of the buffer
     * @return HTTP parser error code or HPE_OK on success
     *
     * Parses HTTP message data according to HTTP/1.1 specification. This method can handle both full messages and
     * partial messages: it may be called again with each next chunk of data until a complete message is parsed. When a
     * parsing error occurs, the error_pos field is set to point to the position in the buffer where the error occurred,
     * which can be useful for debugging.
     */
    http_errno_t
    parse(const char *buffer, std::size_t const size) {
        _framing_from     = buffer; // this read's bytes, where a chunked body's size line is counted from (Huly QB-1280)
        _framing_end      = buffer + size;
        const auto result = http_execute(static_cast<http_t *>(this), buffer, size);
        return (flags & F_CHUNKED) || _failure_reason ? finish_parse(result) : result; // the cold half, out of line (QB-1280, QB-1279)
    }

private:
    /// parse()'s cold half: a chunked body's size line in progress, its last chunk's settled; a refusal's reason restored (the tail)
    QB_NOINLINE http_errno_t finish_parse(http_errno_t result) noexcept;

public:
    /**
     * @brief Reset the parser state for a new message
     *
     * llhttp's (http_init(), its error and reason with it), the message, the headers_completed flag, the body data, the refusal
     * status and the reason a refusal gave. Call it before reusing the parser or after an error. `http_t::data` is left as
     * http_init() sets it: the callbacks find this object through the state llhttp executes, never through a stored self-pointer
     * (Huly QB-510).
     */
    void
    reset() noexcept {
        http_init(static_cast<http_t *>(this), MessageType::type, &settings);
        // Explicitly destroy and reconstruct msg instead of calling msg.reset().
        // server::onMessage() moves msg out (via std::move) before calling reset(),
        // leaving msg in a moved-from state.  Calling assignment operators on a
        // moved-from std::string crashes in MSVC debug mode due to iterator-proxy
        // corruption in _Orphan_all.  Placement-new avoids all assignment operators
        // on the moved-from object entirely, guaranteeing a clean initial state.
        msg.~MessageType();
        ::new (static_cast<void *>(&msg)) MessageType{};
        _headers_completed = false;
        _chunked.clear();
        _header_pairs_seen = 0;
        _body_bytes_seen   = 0;
        _last_header_key.clear();
        _last_header_value.clear();
        _url_buffer.clear();
        _last_header_token = HeaderToken::NONE;
        _url_bytes_seen    = 0;
        _refusal_status    = 0;
        _failure_reason    = nullptr;
        _host_fields       = 0;
        _host_malformed    = false;
        _transfer_encoding = false;
        _cookie            = false;
        _framing_debt = _framing_credit = _trailer_octets = _section_cut = 0;
        _framing_line = _framing_digits = 0;
    }

    /**
     * @brief Set the limits of the messages parsed from now on (Huly QB-94).
     * @param limits The limits; a 0 in any of them means no limit of that kind.
     *
     * A breach fails the message and records the status that answers it as the refusal_status(): 414 for the request target,
     * 431 for a field name, a field value or the field count (trailer fields included) and for a header or a trailer section
     * whose raw octets pass what those limits allow (section_bound()), 413 for a chunk -- the size its line declares -- or the
     * body: a declared `Content-Length` above the body limit at the end of the header section, before a body byte is read; a
     * chunked body when the bytes it delivered pass it. The defaults are `protocol_limits`' constants. A server installs its
     * own before each request (`set_request_limits`); reset() keeps them.
     */
    void
    set_request_limits(qb::http::request_limits const &limits) noexcept {
        _body_bound    = (_limits = limits.normalized()).max_body_size; // the body's bound is its limit again (set_body_ceiling())
        _header_bound  = section_bound(_limits, true);                  // and the raw octets its sections may take (Huly QB-1280)
        _trailer_bound = section_bound(_limits, false);
    }

    /**
     * @brief The limits set_request_limits() installed, each "none" read as the largest size.
     */
    [[nodiscard]] qb::http::request_limits const &
    request_limits() const noexcept {
        return _limits;
    }

    /**
     * @brief Set the body limit alone (set_request_limits() for the rest); 0 means none (Huly QB-168).
     */
    void
    set_max_body_size(std::size_t value) noexcept {
        _body_bound = _limits.max_body_size = value == 0 ? std::numeric_limits<std::size_t>::max() : value;
    }

    /**
     * @brief The body limit installed; the largest size when there is none.
     */
    [[nodiscard]] std::size_t
    max_body_size() const noexcept {
        return _limits.max_body_size;
    }

    /// The body's bound, what a declared length and a chunked body's decoded octets are held to (413): the body limit, or the
    /// ceiling set_body_ceiling() gave when it is lower (Huly QB-1280).
    [[nodiscard]] std::size_t
    body_bound() const noexcept {
        return _body_bound;
    }

    /**
     * @brief The HTTP status a refusal of the current message answers, or 0.
     *
     * Set when the parse failed on a limit the peer can be told about (set_request_limits()): 414,
     * 431 -- a section past its raw bound included (section_bound()) -- or 413; on a target origin::request_target_uri() refuses: 400
     * (on_url_complete()); on a Host field that names no authority: 400 (check_host_field()); on a major version other than 1: 505; on a
     * framing: 400, 501 for a coding before a final chunked (on_headers_complete(), store_trailer_field()). 0 for any other failure: the
     * protocol's fail_message() answers a request llhttp refuses as malformed with 400 (Huly QB-1248). reset() clears it.
     */
    [[nodiscard]] int
    refusal_status() const noexcept {
        return _refusal_status;
    }

    /// Holds the body under @p ceiling when the body limit is higher, or none: what bounds the message beside its limit. The
    /// protocol gives its io's read cap as each message begins; a limit set after it is the bound again (Huly QB-1280).
    void
    set_body_ceiling(std::size_t ceiling) noexcept {
        _body_bound = std::min(_limits.max_body_size, ceiling);
    }

    /// Refuses the message whose header section just ended, 413: its declared length is one its reader cannot hold -- the
    /// protocol's verdict, for its io's read cap and the header section in front of the body (Huly QB-1280).
    void
    refuse_declared_length() noexcept {
        error = refuse_with_status(static_cast<http_t *>(this), "HTTP Content-Length exceeds the read cap", HTTP_STATUS_PAYLOAD_TOO_LARGE);
    }

    /// The raw octets the header section may take, from the message's first octet to the CRLF that ends the section: what its
    /// limits allow (section_bound(), Huly QB-1280). Its reader hands the parser no octet past it, and refuses the section that
    /// has not ended there (refuse_header_section()): the verdict is the section's, wherever the reads cut it.
    [[nodiscard]] std::size_t
    header_section_bound() const noexcept {
        return _header_bound;
    }

    /// Refuses the message whose header section did not end within header_section_bound(), 431: it holds octets that no field
    /// limit counts -- the whitespace before a field value, the empty lines before a start line -- and its reader kept them all.
    void                      refuse_header_section() noexcept;
    [[nodiscard]] std::size_t section_cut() const noexcept; ///< The raw bound of the section a 431 refused for its octets, or 0

    /**
     * @brief Resume parsing after headers are completed
     *
     * Transitions the parser from header parsing mode to body parsing mode.
     * This is typically called after headers_completed() returns true and
     * the application has processed the headers but wants to continue
     * parsing the message body.
     *
     * This is particularly useful for handling chunked transfer encoding
     * or when processing a message in multiple stages, such as:
     * 1. Parse headers
     * 2. Examine Content-Type, Content-Length, etc.
     * 3. Decide how to handle the body
     * 4. Resume parsing to process the body
     */
    void
    resume() noexcept {
        http_resume(static_cast<http_t *>(this));
    }

    /**
     * @brief Get the parsed message
     * @return Reference to the parsed message
     *
     * Provides access to the message object (Request or Response) that has
     * been constructed from the parsed HTTP data. After successful parsing,
     * this message contains all headers, body content, and metadata such as
     * status code or HTTP method.
     *
     * This method is typically used after parsing is complete to retrieve
     * the resulting HTTP message for further processing or response generation.
     */
    [[nodiscard]] MessageType &
    get_parsed_message() noexcept {
        return msg;
    }

    /**
     * @brief Check if headers have been completely parsed
     * @return true if headers are fully parsed
     *
     * Indicates whether the parser has finished parsing the headers
     * section of the HTTP message. This is useful for determining
     * when header information is available for processing but before
     * the full message (including body) has been parsed.
     *
     * Common uses include:
     * - Early rejection of requests with invalid headers
     * - Content negotiation before processing the body
     * - Determining if a request should be upgraded (e.g., to WebSockets)
     */
    [[nodiscard]] bool
    headers_completed() const noexcept {
        return _headers_completed;
    }

private:
    static constexpr std::size_t chunk_framing_budget = 16 * 1024,
                                 chunk_framing_credit = 16; ///< Go's rule for a chunked body's overhead (settle_framing())
    /// A chunk's size line -- its size, its extensions, its CRLF -- of more octets than this is refused, as one whose size has more
    /// hex digits than a 64-bit length: current Go's (its reader's 4096-octet buffer holds the line, parseHexUint(); 400).
    static constexpr std::ptrdiff_t chunk_line_limit = 4096, chunk_size_digits = 16;
    static constexpr std::size_t    start_line_slack = 64; ///< A start line's octets beside its target: section_bound()
    std::size_t    _framing_debt   = 0; ///< The size lines' octets past their chunks' credits, settled where each line ends (QB-1280)
    std::size_t    _framing_credit = 0; ///< The chunk's whose line just ended, until it is spent: 16 + twice its size (credit_chunk())
    std::ptrdiff_t _framing_line   = 0; ///< The size line's octets earlier reads brought; -2 while the CRLF behind a chunk's data is to come
    std::ptrdiff_t _framing_digits = 0; ///< Of them, the size's hex digits -- every octet of the line so far when they are equal
    const char    *_framing_from = nullptr, *_framing_end = nullptr; ///< In the bytes being parsed: where the size line goes on, where they end
    std::size_t    _trailer_octets = 0, _section_cut = 0; ///< The trailer section's raw octets so far (finish_parse()); section_cut()
    std::size_t    _body_bound   = _limits.max_body_size; ///< The body limit, or a ceiling under it (set_body_ceiling(), QB-1280)
    std::size_t    _header_bound = section_bound(_limits, true), _trailer_bound = section_bound(_limits, false); ///< The sections' raw bounds
    int            credit_chunk(std::uint64_t size) noexcept;                   ///< on_chunk_header()'s job (the file's tail)
    int            settle_framing(const char *at, std::size_t length) noexcept; ///< Where a size line ends: its rules (the file's tail)
    /// settle_framing()'s cold half: the verdict of a line too long to be judged by its length alone (the file's tail).
    QB_NOINLINE int long_line_verdict(std::ptrdiff_t before, const char *from, const char *at, std::ptrdiff_t line) noexcept;

    /// The hex digits a size line begins with, @p counted of them by earlier reads: those of [@p from, @p end) added, to 17 at most.
    [[nodiscard]] static std::ptrdiff_t
    size_digits(std::ptrdiff_t counted, const char *from, const char *end) noexcept {
        const auto hex = [](unsigned char c) noexcept {
            return static_cast<unsigned>(c - '0') < 10u || (c | 0x20u) - 'a' < 6u;
        };
        for (; from < end && counted <= chunk_size_digits && hex(static_cast<unsigned char>(*from)); ++from)
            ++counted;
        return counted;
    }

    /// The raw octets a section may take under @p limits (Huly QB-1280): for each field its name, its value, a colon, a space and
    /// a CRLF, and the CRLF that ends the section; before a header section's fields its start line -- the target's limit, and 64
    /// octets for a method, a version, a status, their separators and an empty line sent first. A section within its field limits
    /// fits; what passes this is octets no field limit counts. The largest size -- no bound -- where a limit is none, or so wide
    /// (2^31 and more) that it bounds nothing: no product overflows.
    [[nodiscard]] static constexpr std::size_t
    section_bound(qb::http::request_limits const &limits, bool with_start_line) noexcept {
        constexpr std::size_t none = std::numeric_limits<std::size_t>::max(), wide = none >> (std::numeric_limits<std::size_t>::digits / 2 + 1);
        if (limits.max_headers_count > wide || limits.max_header_name_length > wide || limits.max_header_value_length > wide
            || (with_start_line && limits.max_url_length > wide))
            return none;
        const auto fields = limits.max_headers_count * (limits.max_header_name_length + limits.max_header_value_length + 4) + 2;
        return with_start_line ? fields + limits.max_url_length + start_line_slack : fields;
    }
};
} // namespace qb::http

namespace qb::http::detail {
/// What the h1 protocol asks its parser about the header section it read, where it asked the message's fields by name (Huly
/// QB-1284). A friend, and no member: a program may derive from Parser, which gains no name.
struct header_section {
    template <typename MessageType>
    [[nodiscard]] static bool
    has_transfer_encoding(Parser<MessageType> const &parser) noexcept {
        return parser._transfer_encoding;
    }
    template <typename MessageType>
    requires(MessageType::type == HTTP_REQUEST)
    [[nodiscard]] static bool
    has_cookie(Parser<MessageType> const &parser) noexcept {
        return parser._cookie;
    }
};

/// What a handler of @p io's threw, the exception being handled, is logged and ends its connection. The protocol that called
/// the handler refuses more, and so does the one the io reads with now, another when the handler switched protocols before it
/// threw: the connection is that one's.
template <typename Protocol, typename IO>
void
refuse_both(Protocol &caller, IO &io) noexcept {
    try {
        throw;
    } catch ([[maybe_unused]] std::exception const &e) {
        LOG_HTTP_ERROR("HTTP/1.1 connection ended: the handler of its message threw: " << e.what());
    } catch (...) {
        LOG_HTTP_ERROR("HTTP/1.1 connection ended: the handler of its message threw an unknown exception");
    }
    caller.not_ok();
    if constexpr (requires { io.protocol()->not_ok(); })
        io.protocol()->not_ok();
}
} // namespace qb::http::detail

namespace qb::protocol::http {
/**
 * @brief Base protocol implementation for HTTP
 * @tparam IO_Handler Handler type for I/O operations
 * @tparam Trait Message trait type (Request or Response)
 *
 * This class implements the core HTTP protocol handling functionality. It parses incoming HTTP messages and extracts
 * headers and body content according to the HTTP/1.1 specification. It handles:
 *
 * - Message header parsing
 * - Content length detection
 * - Chunked transfer encoding
 * - Message completion detection
 * - Buffer management for partial messages
 *
 * The class is used as a base for both client-side (response parsing) and server-side (request parsing) protocol handlers.
 */
template <typename IO_Handler, typename Trait>
class base : public qb::io::async::AProtocol<IO_Handler> {
    using String            = typename qb::http::Parser<std::remove_const_t<Trait>>::String;
    std::size_t body_offset = 0; ///< Current offset for body parsing
    std::size_t _read_cap =
        std::numeric_limits<std::size_t>::max(); ///< The io's read cap as the message began, or lower under its header section (read_cap())
    /// How many bytes of the *current* header block have already been handed to llhttp. The header block is parsed
    /// INCREMENTALLY: each call feeds only the bytes that arrived since the last one. Re-feeding the whole buffer every
    /// time is quadratic in the header size — see getMessageSize().
    std::size_t header_parsed = 0;

    /// True while accumulating a close-delimited response body (no Content-Length, no Transfer-Encoding, body-bearing
    /// status — RFC 9112 §6.3). getMessageSize cannot know the length until the connection closes, so it returns 0 (keep
    /// buffering) and flush_eof() delivers the accumulated body on disconnect.
    bool _close_delimited = false;

    /// True once a request was refused, for a limit, its target, its version, Host or framing (fail_message()): the stream lost
    /// its framing -- the refused body is not read -- so every byte that follows is dropped until the connection ends.
    bool _refused = false;

    /// That refusal is of a header section past what the io takes of a message (refuse_header_past_cap()).
    bool _header_past_cap = false;

    /// The message failed. A request the parser refuses is answered its refusal_status() -- a limit, its target, Host, its
    /// version, its framing -- and one llhttp refuses as malformed 400 (RFC 9112 §2.2, §3, §6.3; QB-1177, QB-1248): it goes to
    /// the io (`http1_refuse_request`), which answers it and ends the connection. An io that cannot answer closes it.
    std::size_t
    fail_message() noexcept {
        if constexpr (requires(IO_Handler &io) { io.http1_refuse_request(qb::http::Status{}); }) {
            int        status = _http_obj.refusal_status(); // the refusal's own: a limit, the target, Host, the version, a framing
            const auto failed = http_get_errno(static_cast<http_t *>(&_http_obj));
            // Any other refusal llhttp makes of a request is of a malformed one, its pause on an HTTP/2 preface included: 400 (RFC 9112
            // §2.2; QB-1248). The pauses left out never get here: HPE_PAUSED ends the headers, on_message_complete()'s 1 stops an upgrade's.
            if (!status && failed != HPE_OK && failed != HPE_PAUSED && failed != HPE_PAUSED_UPGRADE)
                status = HTTP_STATUS_BAD_REQUEST;
            if (status != 0) {
                _refused      = true;
                body_offset   = 0;
                header_parsed = 0;
                _http_obj.reset(); // the refused request: its header section, the body bytes it held
                this->_io.in().reset();
                this->_io.http1_refuse_request(qb::http::Status(status));
                return 0;
            }
        }
        this->not_ok();
        return 0;
    }

protected:
    /// Whether the message was refused for a header section past what the io takes of a message: a client's error names that cap.
    [[nodiscard]] bool
    header_past_cap() const noexcept {
        return _header_past_cap;
    }
    /// The io's cap the message is judged under, that such an error names. A program may have changed the io's since (Huly QB-1435).
    [[nodiscard]] std::size_t
    judged_cap() const noexcept {
        return _read_cap;
    }

    /// Refuses the message onMessage() was given, for which there is no memory: its io answers @p status and ends the
    /// connection, as fail_message() has it do -- what follows the message is dropped by the next getMessageSize(), the
    /// message itself by the read loop, which counted its octets already. An io that cannot answer is closed (Huly QB-1284).
    void
    refuse_complete_message(qb::http::Status const status) noexcept {
        _http_obj.reset();
        if constexpr (requires(IO_Handler &io) { io.http1_refuse_request(qb::http::Status{}); }) {
            _refused = true;
            this->_io.http1_refuse_request(status);
        } else {
            (void) status;
            this->not_ok();
        }
    }

    /// Whether the input holds an octet that ends no line, from its octet @p from on. Ends of line between two messages say
    /// nothing, and leave where the one before them ended in no doubt (RFC 9112 §2.2, §9.2).
    [[nodiscard]] bool
    holds_more_than_line_ends(std::size_t const from) const noexcept {
        auto const &in = this->_io.in();
        return std::string_view(in.begin() + from, in.size() - from).find_first_not_of("\r\n") != std::string_view::npos;
    }

    /// The parser: its declared-body reserve off (this protocol copies a declared body from its input buffer), its HEAD flag exposed (QB-1248).
    struct parser_type : qb::http::Parser<std::remove_const_t<Trait>> {
        using qb::http::Parser<std::remove_const_t<Trait>>::_body_forbidden; // set as each response begins (QB-1248)
        using qb::http::Parser<std::remove_const_t<Trait>>::refuse_for_exception;
        parser_type() {
            this->_reserve_declared_body = false;
        }
    } _http_obj; ///< HTTP parser

public:
    typedef String string_type; ///< String type used for storage

    /// Whether a message is being read: a byte waits in the input -- a header section is kept there until it ends -- or a header
    /// section has ended and its message has not. A chunked body leaves no byte in the input between two reads (getMessageSize()):
    /// an empty input alone says nothing (a server's drain asks).
    [[nodiscard]] bool
    message_begun() const noexcept {
        return this->_io.in().size() != 0 || _http_obj.headers_completed();
    }

    /// The octets of a message the io takes as it is now: its read cap (`max_read_buffer_size()`), the most its input buffer
    /// holds (Huly QB-1280), and its own bound on a message (`max_message_size()`) where its program lowered it -- the framing
    /// loop judges that one on the size it is told, which for a chunked body is only what the last read brought (Huly QB-1380).
    /// The largest size, no cap, for an io that tells neither.
    [[nodiscard]] std::size_t
    read_cap() const noexcept {
        std::size_t cap = std::numeric_limits<std::size_t>::max();
        if constexpr (requires(IO_Handler &io) { io.max_read_buffer_size(); })
            cap = this->_io.max_read_buffer_size();
        if constexpr (requires(IO_Handler &io) { io.max_message_size(); })
            cap = std::min<std::size_t>(cap, this->_io.max_message_size());
        return cap;
    }

    /**
     * @brief Default constructor is deleted
     *
     * A base protocol must be constructed with an IO handler.
     */
    base() = delete;

    /**
     * @brief Construct a protocol handler with an IO handler
     * @param io IO handler to use for I/O operations
     *
     * Creates a protocol handler that uses the given IO handler for reading and writing data.
     * @throws std::bad_alloc There is no memory for its parser: a connection refused it is not served (Huly QB-1284).
     */
    explicit base(IO_Handler &io)
        : qb::io::async::AProtocol<IO_Handler>(io) {}

#if defined(__GNUC__) && !defined(__clang__)
    // g++ 14 at -O3 folds this function for a request and for a response into one body and inlines it into both callers: the
    // smaller protocol is then told to read past its end, as the larger (-Warray-bounds; Huly QB-1435). No octet of it is.
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Warray-bounds"
#endif
    /**
     * @brief Calculate the size of a complete HTTP message
     * @return Size of the complete message if available, 0 otherwise
     *
     * This method implements the AProtocol interface by parsing the input buffer to determine if a complete HTTP message is available.
     *
     * For HTTP, this involves:
     * 1. Parsing headers if not already parsed
     * 2. Determining the body length from Content-Length or Transfer-Encoding
     * 3. Checking if the entire message (headers + body) is available
     *
     * If a complete message is available, returns its size. Otherwise,
     * returns 0 to indicate more data is needed.
     */
    std::size_t
    getMessageSize() noexcept final {
        //
        // Buffer semantics (important, see qb::allocator::pipe):
        //
        //   * `_io.in().begin()` is always the first **unconsumed**
        //     byte of the buffer. `allocate_back()` (called when new
        //     bytes arrive between two `getMessageSize()` invocations)
        //     may `memmove` the content down (reorder) or reallocate
        //     the storage entirely. In both cases the *logical*
        //     position of each unread byte relative to `begin()` is
        //     preserved — but the raw pointer may move.
        //
        //   * llhttp can invoke `on_header_field` / `on_header_value`
        //     multiple times per logical header when a field spans
        //     two `http_execute` calls (see llhttp docs: "may be
        //     called with a partial value"). Our callbacks handle
        //     that: `on_header_field` / `on_header_value` APPEND to
        //     `_last_header_key` / `_last_header_value` and clear
        //     only on a field<->value transition (committing the
        //     completed pair into `msg.headers()` exactly once), and
        //     `on_url` accumulates through `_url_buffer`. So the
        //     header block can be — and is — fed incrementally.
        //
        //     This used to `reset()` the parser and re-feed the WHOLE
        //     buffer on every arrival while the header block was
        //     incomplete. That is O(n^2) in the header size, and the
        //     peer controls the segmentation: a well-formed 793 KB
        //     header block (99 headers, all inside the configured
        //     limits) delivered in 64-byte segments cost 1.5 SECONDS
        //     of parsing for a single request, ~95 s extrapolated to
        //     byte-at-a-time. A `VirtualCore` is single-threaded, so
        //     that stalls every actor on the core — a remote CPU
        //     denial of service out of one legal request per
        //     connection. Feeding only the new bytes makes the cost
        //     linear and keeps llhttp's incremental state, which is
        //     what it is designed for.
        //
        if (_refused) [[unlikely]] {
            this->_io.in().reset(); // a refused request ends the connection: nothing after it is read
            return 0;
        }
        if (!_http_obj.headers_completed()) {
            const auto *const buf   = this->_io.in().begin();
            const auto        total = this->_io.in().size();
            // Nothing new since the last call: the buffer may move between calls, but each unread byte keeps its place from begin().
            if (total <= header_parsed) {
                return 0;
            }
            // A client no request of which waits for a response is sent none: what comes is no response, and its connection is not
            // kept for the next one (RFC 9112 §9.2; Huly QB-1471). Its io says when it is one all the same. Ends of line begin none
            // either, and are dropped: what the next response may be is asked below at an octet of its own (Huly QB-1481).
            if constexpr (requires(IO_Handler &io) { io.http1_unasked_octets(); }) {
                if (!this->_io.http1_response_awaited()) [[unlikely]] {
                    if (holds_more_than_line_ends(header_parsed)) {
                        if (!this->_io.http1_unasked_octets())
                            return 0;
                    } else if (header_parsed == 0) {
                        this->_io.in().reset();
                        return 0;
                    }
                }
            }
            if (header_parsed == 0) { // a message begins
                // A server reads its limits now, from their current value: a change applies to the next request, never to one
                // half read (Huly QB-168, QB-94). A client asks, once, whether the response may have a body: a HEAD's has none (QB-1248).
                if constexpr (requires(IO_Handler &io) { io.http_request_limits(); })
                    _http_obj.set_request_limits(this->_io.http_request_limits());
                _http_obj.set_body_ceiling(_read_cap = read_cap()); // the io's read cap, read now: the body's ceiling (Huly QB-1280)
                if constexpr (requires(IO_Handler &io) { io.http1_response_body_forbidden(); })
                    _http_obj._body_forbidden = this->_io.http1_response_body_forbidden();
                read_progress(); // its first byte: the header section has the whole inactivity timeout from now (Huly QB-1248)
            } else if (const auto now = read_cap(); now < _read_cap) [[unlikely]] {
                _http_obj.set_body_ceiling(_read_cap = now); // lowered under the section: the io takes no more of this message (Huly QB-1435)
            }
            // The parser is handed the section up to its raw bound and no further (Huly QB-1280): one that has not ended there holds
            // octets no field limit counts -- whitespace before a field value -- and is refused, 431, wherever the reads cut it. No
            // further than the io's cap on a message either: a section that has not ended there never will, and what one read brought
            // behind it is not looked at (Huly QB-1435).
            const auto section = _http_obj.header_section_bound();
            const auto bound   = std::min({total, section, _read_cap});
            const auto ret     = header_parsed < bound ? _http_obj.parse(buf + header_parsed, bound - header_parsed) : HPE_OK;
            if (ret == HPE_OK) {
                if (section < _read_cap && total > section) [[unlikely]]
                    return refuse_header_section();
                if (total >= _read_cap) [[unlikely]]
                    return refuse_header_past_cap(); // it needs an octet more than the io takes of a message
                // Header block still incomplete — remember how far llhttp has consumed so the next arrival feeds only what is new.
                header_parsed = total;
                return 0;
            }
            if (!_http_obj.headers_completed()) {
                return fail_message();
            }
            // `error_pos` is an absolute pointer into the same buffer, so it stays correct regardless of where this pass started.
            body_offset   = static_cast<std::size_t>(_http_obj.error_pos - buf);
            header_parsed = 0;
        }

        if constexpr (std::remove_const_t<Trait>::type == HTTP_RESPONSE) {
            if constexpr (requires(IO_Handler &io) { io.http1_response_body_forbidden(); }) {
                if (_http_obj._body_forbidden) { // the answer the response began with (QB-1248)
                    const auto header_size = body_offset;
                    body_offset            = 0;
                    return header_size;
                }
            }
        }

        if (qb::http::detail::header_section::has_transfer_encoding(_http_obj)) {
            const bool trailer = _http_obj.flags & F_TRAILING; // the last chunk was read: what comes now is its trailer section
            _http_obj.resume();
            const auto ret = _http_obj.parse(this->_io.in().begin() + body_offset, this->_io.in().size() - body_offset);
            if (ret == HPE_CB_MESSAGE_COMPLETE) {
                body_offset     = 0;
                const auto size = static_cast<std::size_t>(_http_obj.error_pos - this->_io.in().begin());
                // The body's ceiling has judged the content. The framing loop judges the size it is told, the header section and
                // the chunks' framing with it when one read brought them all: told whole, it ended without an answer a request
                // it serves when two reads bring it. The parser holds the message: its last octet stands for it (Huly QB-1435).
                // The loop's cap is the one in force now, which a program may have lowered since the message began.
                if (size > std::min(_read_cap, read_cap())) [[unlikely]] {
                    this->_io.in().free_front(size - 1);
                    return 1;
                }
                return size;
            }
            if (ret == HPE_OK) {
                body_offset = 0;        // llhttp read it all and keeps no pointer into it: the parser holds the body, the fields,
                this->_io.in().reset(); // and no octet of the framing, the header section or the trailer section is kept (QB-1280)
                // A read of the body restarts the inactivity timeout (Huly QB-1248). One of the trailer section does not: it has
                // the timeout once, from its last chunk, as the header section from its first byte (Huly QB-1280).
                return trailer ? 0 : read_progress();
            }
            return fail_message();
        }

        if constexpr (std::remove_const_t<Trait>::type == HTTP_RESPONSE) {
            // Close-delimited response body (RFC 9112 §6.3): no Content-Length AND no
            // Transfer-Encoding on a body-bearing status → the body runs until the server closes
            // the connection. llhttp flags exactly this via http_message_needs_eof (0 for
            // Content-Length / chunked / bodyless-status responses, so the normal paths below are
            // untouched). We can't frame by size, so keep buffering and let flush_eof() deliver
            // the body on disconnect. Bound the accumulation so a server cannot stream forever.
            if (http_message_needs_eof(&_http_obj)) {
                if (this->_io.in().size() - body_offset > _http_obj.max_body_size()) {
                    // Oversize: fail the message. Clear _close_delimited so flush_eof does NOT
                    // deliver the truncated buffer as a successful response — the caller must see
                    // a failed request, not a silently cut body. (The flag may already be set from
                    // an earlier under-cap read of this same body.)
                    _close_delimited = false;
                    this->not_ok();
                    return 0;
                }
                _close_delimited = true;
                return 0;
            }
        }
        if (_http_obj.content_length > _read_cap - std::min(body_offset, _read_cap)) [[unlikely]]
            return refuse_past_read_cap(); // the read cap cannot hold the declared body behind its header section: 413 (Huly QB-1280)
        const auto full_size = body_offset + static_cast<std::size_t>(_http_obj.content_length);
        if (this->_io.in().size() < full_size) {
            return read_progress(); // incomplete body, keep accumulating: a read of it restarts the inactivity timeout
        }

        if (_http_obj.content_length && !keep_body(_http_obj.content_length)) [[unlikely]]
            return fail_message();

        body_offset = 0;

        return full_size;
    }
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic pop
#endif

    /// Deliver a close-delimited response body on connection EOF: a response with no Content-Length and no Transfer-Encoding
    /// (RFC 9112 §6.3) has its body delimited by the connection close; getMessageSize() buffered it (returning 0) rather than
    /// framing an empty body. The client calls this on disconnect to hand the accumulated body to the message handler exactly
    /// once. No-op unless such a body is pending. One there is no memory for is not delivered: the message fails (not_ok()),
    /// and the client answers its request for it (Huly QB-1284).
    void
    flush_eof() noexcept {
        // this->ok() guards the oversize/error path: getMessageSize calls not_ok() (and clears
        // _close_delimited) when the accumulated body exceeds MAX_BODY_SIZE, so a failed message
        // is never delivered as a truncated success.
        if (!_close_delimited || !_http_obj.headers_completed() || !this->ok()) {
            return;
        }
        _close_delimited = false; // deliver exactly once
        const auto total = this->_io.in().size();
        if (total > body_offset && !keep_body(total - body_offset)) {
            this->not_ok();
            return;
        }
        body_offset = 0;
        this->onMessage(total); // derived onMessage: parse cookies, dispatch to handler, reset()
    }

    /// Reset the protocol handler: any partially parsed message is cleared, for the next one (after a message, or an error).
    void
    reset() noexcept final {
        body_offset      = 0;
        header_parsed    = 0;
        _close_delimited = false;
        _refused         = false;
        _header_past_cap = false;
        _http_obj.reset();
    }

private:
    /// The message keeps the @p size octets of its body, at body_offset of the input buffer: a copy, the buffer goes with the
    /// read. False when there is no memory for it: the message is refused, 503, as for a field or a chunk that cannot be
    /// kept, and the caller ends it (Huly QB-1284).
    [[nodiscard]] bool
    keep_body(std::size_t const size) noexcept {
        try {
            _http_obj.get_parsed_message().body() = std::string_view(this->_io.in().cbegin() + body_offset, size);
            return true;
        } catch (...) {
            parser_type::refuse_for_exception(&_http_obj);
            return false;
        }
    }

    /// A read brought part of a request -- its first byte, a piece of its body: a server's io restarts its inactivity
    /// timeout (`http1_request_progress()`, Huly QB-1248). 0: what getMessageSize() answers while more is needed.
    std::size_t
    read_progress() noexcept {
        if constexpr (requires(IO_Handler &io) { io.http1_request_progress(); })
            this->_io.http1_request_progress();
        return 0;
    }

    /// The header section did not end within the raw octets its limits allow: 431, and the connection ends (Huly QB-1280).
    std::size_t
    refuse_header_section() noexcept {
        _http_obj.refuse_header_section();
        return fail_message();
    }

    /// The header section has not ended within what the io takes of a message: 431, not an end without an answer. A client's
    /// error names that cap (cut_by(), Huly QB-1435).
    std::size_t
    refuse_header_past_cap() noexcept {
        _header_past_cap = true;
        return refuse_header_section();
    }

    /// A declared length the io's read cap cannot hold behind its header section -- or one no buffer can, when its cap is none:
    /// the sum would wrap. 413, as past the body limit, before a byte of the body is read (Huly QB-1280). The parser's bound is
    /// lowered to what the cap leaves, so that a client's error names the cap, not a limit the length is under (cut_by()).
    std::size_t
    refuse_past_read_cap() noexcept {
        if (_read_cap != std::numeric_limits<std::size_t>::max())
            _http_obj.set_body_ceiling(_read_cap - std::min(body_offset, _read_cap));
        _http_obj.refuse_declared_length();
        return fail_message();
    }
};
} // namespace qb::protocol::http

namespace qb::http {
/**
 * @brief body_buffer()'s cold half: `_chunked`, null, given the pipe's initial buffer when the @p expected bytes -- a
 *        declared length's reserve, or a body write -- fit it.
 * @details The buffer is moved into each message (on_message_complete()), so from the second body read through it --
 *          every chunked body of the protocol, every body of a Parser driven directly -- it is null, and the body's
 *          first write took the pipe's slow path: 8 KiB for a body of a few octets, twice what the first message's took
 *          (Huly QB-1248). A first write past the initial size grows from a null pipe as it would from that buffer, so
 *          it is left null; a message that declares no length allocates nothing (a HEAD response that declares one of at
 *          most the initial size, read by a Parser driven directly, gets the initial buffer, unwritten: 8 KiB before).
 *          qb's pipe now does the same: this keeps the parser apart.
 *
 *          body_buffer() keeps the test of the buffer in line and calls this only for a null one (Huly QB-1248: defined
 *          out of line, the test was a call on every message under g++). A write of 0 bytes gets nothing, and a declared
 *          length of 0 makes no call at all. The reserve of a declared length is written only by a Parser driven
 *          directly past its header section (resume(), then parse() over the body); the protocol, server and client,
 *          copies such a body from its input buffer, so its parser reserves none (`_reserve_declared_body`).
 */
template <typename MessageType>
void
Parser<MessageType>::restore_body_buffer(std::size_t expected) {
    static const std::size_t initial = qb::allocator::pipe<char>{}.capacity(); // the pipe's own initial size, read once
    if (expected != 0 && expected <= initial) {
        _chunked = qb::allocator::pipe<char>{};
    }
}

/// parse()'s cold half, out of line for what it cost every parse (Huly QB-1248): a chunked body's rules where no callback
/// stands (Huly QB-1280), then the reason a refusal gave, written back over the one llhttp wrote after a callback it checks itself
/// (Huly QB-1279). credit_chunk() paused llhttp where a size line ended and no data is to settle it -- a pause with a credit
/// unspent, which the header section's never has. The line is settled where it ends (`error_pos`), as every line is: its own
/// verdict first, 400, then the chunk limit's for a chunk past it, 413; behind the last chunk's line the parse goes on with the
/// trailer section. That section's raw octets -- from the end of the last chunk's line, whitespace no field limit counts
/// included -- are held to the bound its limits give (section_bound()): 431 past it, whatever llhttp said of octets it should
/// not have been read to. A read that ends inside a size line, or between a line and its chunk's data, adds what it brought of
/// it, and the line is refused once no end can keep it under its limit, or once its size has a 17th hex digit, wherever the
/// reads cut it. A refusal made here is written into llhttp's own state (`error`, `error_pos`), which latches it: every later
/// parse returns it, and reset() is the only way on.
template <typename MessageType>
http_errno_t
Parser<MessageType>::finish_parse(http_errno_t result) noexcept {
    const char *from = _framing_from; // where the octets this parse read, and no callback settled, begin
    if (result == HPE_PAUSED && _framing_credit != 0) {
        from = error_pos;
        if (settle_framing(from, 0) != 0) {
            result = static_cast<http_errno_t>(error = HPE_USER);
        } else if (content_length != 0) { // a chunk past a limit, its size line sound: 413 before a byte of it (Huly QB-1248, QB-1421)
            refuse_with_status(static_cast<http_t *>(this),
                               content_length > _limits.max_chunk_size ? "HTTP chunk exceeds configured chunk size limit"
                                                                       : "HTTP body exceeds configured size limit",
                               HTTP_STATUS_PAYLOAD_TOO_LARGE);
            result = static_cast<http_errno_t>(error = HPE_CB_CHUNK_HEADER); // what llhttp answers for its callback's refusal
        } else {
            http_resume(static_cast<http_t *>(this));
            result = http_execute(static_cast<http_t *>(this), from, static_cast<std::size_t>(_framing_end - from));
        }
    }
    if (flags & F_TRAILING) {
        _trailer_octets += static_cast<std::size_t>((result == HPE_OK ? _framing_end : error_pos) - from);
        if (_trailer_octets > _trailer_bound) [[unlikely]] {
            error  = refuse_with_status(static_cast<http_t *>(this), "HTTP trailer section exceeds the size its limits allow",
                                        HTTP_STATUS_REQUEST_HEADER_FIELDS_TOO_LARGE);
            result = static_cast<http_errno_t>(error);
        }
    } else if (result == HPE_OK && _headers_completed) {
        const auto before = _framing_line, brought = _framing_end - _framing_from;
        if (before <= 0 || _framing_digits == before) // the size's digits: the line began in this read, or was digits so far
            _framing_digits = size_digits(before > 0 ? before : 0, _framing_from + std::min(before < 0 ? -before : 0, brought), _framing_end);
        _framing_line = before + brought;
        // A line that has ended -- its chunk's credit waits for its data -- is judged whole; one in progress, by what its end adds:
        // an octet at least. The debt is judged where the line is settled.
        if (_framing_line > chunk_line_limit - (_framing_credit == 0) || _framing_digits > chunk_size_digits) [[unlikely]] {
            error_pos = _framing_end;
            error     = refuse_with_status(static_cast<http_t *>(this), "HTTP chunk size line exceeds its limit", HTTP_STATUS_BAD_REQUEST);
            result    = static_cast<http_errno_t>(error);
        }
    }
    if (_failure_reason)
        http_set_error_reason(static_cast<http_t *>(this), _failure_reason);
    return result;
}

/// on_chunk_header()'s job (Huly QB-1280): the chunk whose size line just ended earns 16 octets of framing and twice its
/// declared size, spent where the line is settled (settle_framing()): Go's rule for a chunked body's overhead
/// (net/http/internal/chunked.go). The last chunk has no data to settle its line at, and a request's chunk past the chunk
/// limit, or past what the body's bound leaves, must not reach its data: llhttp is paused, and finish_parse() settles the
/// line where the pause stands.
template <typename MessageType>
int
Parser<MessageType>::credit_chunk(std::uint64_t size) noexcept {
    _framing_credit = chunk_framing_credit + 2 * static_cast<std::size_t>(std::min<std::uint64_t>(size, SIZE_MAX / 4));
    if constexpr (MessageType::type == HTTP_REQUEST)
        if (size > std::min(_limits.max_chunk_size, _body_bound - std::min(_body_bytes_seen, _body_bound))) [[unlikely]]
            return HPE_PAUSED;
    return size != 0 ? 0 : HPE_PAUSED;
}

/// Where a chunk's size line ends (Huly QB-1280) -- @p at, its chunk's first data (on_body()) or the pause credit_chunk() asked
/// for (finish_parse()): Go's rules, each a function of the body's octets alone, whatever reads brought them. The line -- its
/// size with its leading zeros, its extensions, its CRLF -- is 4096 octets at most, and its size has 16 hex digits at most; and
/// its octets join a debt that the chunk's credit pays down to 0 and no further (no credit is banked), refused past 16 KiB: 400
/// each time, a framing malformed, not a content too large. The credit is spent here, once: the later pieces of a chunk's data,
/// which no line precedes, bring 0 and spend nothing. The data is not framing, nor is the CRLF behind a chunk's last octet,
/// which the next line's count skips. A line of 18 octets or fewer has 16 digits at most: only a longer one is read again.
template <typename MessageType>
int
Parser<MessageType>::settle_framing(const char *at, std::size_t length) noexcept {
    const auto        before = _framing_line;
    const char *const from   = _framing_from;
    const auto        line   = before + (at - from);
    _framing_from            = at + length;
    _framing_line            = content_length != 0 ? 0 : -2;
    _framing_debt += static_cast<std::size_t>(line);
    _framing_debt   = _framing_debt > _framing_credit ? _framing_debt - _framing_credit : 0;
    _framing_credit = 0;
    if (line > chunk_size_digits + 2 || _framing_debt > chunk_framing_budget) [[unlikely]]
        return long_line_verdict(before, from, at, line);
    return 0;
}

/// settle_framing()'s cold half: the line of @p line octets that ends at @p at, of which earlier reads brought @p before (or,
/// negative, left the CRLF in front of it to come) and this one the rest, from @p from. Its size's digits are counted -- with
/// what the earlier reads counted of them, when the line was digits so far -- and the three rules applied.
template <typename MessageType>
int
Parser<MessageType>::long_line_verdict(std::ptrdiff_t before, const char *from, const char *at, std::ptrdiff_t line) noexcept {
    auto digits = before > 0 ? _framing_digits : 0;
    if (before <= 0 || digits == before)
        digits = size_digits(before > 0 ? before : 0, from + (before < 0 ? -before : 0), at);
    if (line > chunk_line_limit || digits > chunk_size_digits || _framing_debt > chunk_framing_budget)
        return refuse_with_status(static_cast<http_t *>(this), "HTTP chunked body carries too much framing", HTTP_STATUS_BAD_REQUEST);
    return 0;
}

/// The header section did not end within header_section_bound() (Huly QB-1280): 431, its bound kept for section_cut().
template <typename MessageType>
void
Parser<MessageType>::refuse_header_section() noexcept {
    _section_cut = _header_bound;
    error        = refuse_with_status(static_cast<http_t *>(this), "HTTP header section exceeds the size its limits allow",
                                      HTTP_STATUS_REQUEST_HEADER_FIELDS_TOO_LARGE);
}

/// The raw bound of the section refused 431 for its octets, 0 when none was (Huly QB-1280): the trailer section's, past its bound
/// in finish_parse(), or the header section's (refuse_header_section()). A client's error names it (cut_by()).
template <typename MessageType>
std::size_t
Parser<MessageType>::section_cut() const noexcept {
    return _trailer_octets > _trailer_bound ? _trailer_bound : _section_cut;
}
} // namespace qb::http
