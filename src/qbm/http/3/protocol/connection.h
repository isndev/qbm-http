/**
 * @file qbm/http/3/protocol/connection.h
 * @brief HTTP/3 connection adapter backed by nghttp3.
 *
 * This header-only template layer adapts the libnghttp3 HTTP/3 engine onto the
 * qbm/http message model (`qb::http::Request` / `qb::http::Response`). It is the
 * protocol core shared by the HTTP/3 server (`3/http3.h`) and client
 * (`3/client.h`):
 *   - `qb::protocol::http3::connection<Owner>` is a CRTP adapter. It owns one
 *     `nghttp3_conn`, tracks per-stream state, bridges every nghttp3 C callback
 *     back into the `Owner` (the QUIC transport), and materializes inbound
 *     header/trailer blocks into typed messages. All callbacks run under an
 *     exception guard so a throwing handler never unwinds through C frames.
 *   - The `detail` namespace holds the HTTP/3 framing helpers consumed from the
 *     `connection` template body: header validation/sanitization (RFC 9114),
 *     content-length reconciliation, pseudo-header ordering, and request /
 *     response / trailer field-block construction.
 *
 * Because every definition here is either a template, a member of the
 * `connection<Owner>` template, or a helper invoked from those template bodies,
 * the unit is header-only by design and has no companion translation unit.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#pragma once

#ifndef QBM_HTTP_HAS_HTTP3
#error "qbm/http3 requires QBM_HTTP_HAS_HTTP3"
#endif

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <limits>
#include <memory>
#include <new>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

#include <nghttp3/nghttp3.h>
#include <openssl/rand.h>
#include <qb/io/async/io.h>       // with_timeout: the timer of the stream sweep (Huly QB-1304)
#include <qb/io/async/listener.h> // qb::io::async::defer: what a drain leaves goes on at the loop's next turn
#include <qb/io/quic/types.h>     // settings: the bounds of what a QUIC backend holds unacknowledged
#include <qb/system/container/unordered_map.h>
#include <qb/utility/branch_hints.h> // QB_NOINLINE

#include "../../1.1/protocol/base.h"
#include "../../2/protocol/base.h" // HeaderValidator::is_sent_request_field: a request's fields leave as HTTP/2's (Huly QB-1191)
#include "../../headers.h"
#include "../../logger.h"
#include "../../origin.h" // origin::authority, the :authority every protocol writes (Huly QB-1064); origin::request_uri
#include "../../request.h"
#include "../../response.h"
#include "../../utility.h"

/// The bounds of an HTTP/3 server's streams: those of HTTP/2's (`qb::http2::constants`), under their names (Huly QB-1304).
namespace qb::http3::constants {
/// A response its peer has not taken -- what QUIC holds of it unacknowledged, what waits here for room in QUIC -- is reset
/// once nothing of it was handed to QUIC, and nothing of it acknowledged, for this long.
constexpr qb::duration STREAM_IDLE_TIMEOUT = std::chrono::seconds(30);
/// A request not yet complete is reset once no octet of its body arrived for this long (what brings none -- its header
/// section, an empty DATA frame -- does not count).
constexpr qb::duration STREAM_INCOMPLETE_TIMEOUT = std::chrono::seconds(10);
/// The longest interval between two sweeps of a connection's streams, which these bounds give.
constexpr qb::duration CLEANUP_INTERVAL = std::chrono::seconds(5);
} // namespace qb::http3::constants

namespace qb::protocol::http3 {

/**
 * @brief HTTP/3 framing helpers shared by the `connection` template.
 *
 * These functions implement the RFC 9114 / RFC 7230 field-validation and
 * field-block construction rules. They are consumed exclusively from the
 * `connection<Owner>` template body (and from one another), which is why they
 * live in the header rather than a separate translation unit.
 */
namespace detail {

/// The largest field section a connection reads, the SETTINGS_MAX_FIELD_SECTION_SIZE it advertises (RFC 9114 §4.2.2): 1 MiB, HTTP/2's
/// header-list bound (64 KiB until Huly QB-1203), which nghttp3 does not enforce (`nghttp3_settings::max_field_section_size`): the
/// connection does, a request's section past it answered 431 (QB-1196). A client's fixed limits keep a response below it.
inline constexpr std::uint64_t max_field_section_size = 1024 * 1024;

/// What RFC 9114 §4.2.2 adds to a field's name and value when it counts the size of a field section.
inline constexpr std::uint64_t field_line_overhead = 32;

/// The longest field name nghttp3's QPACK decoder takes, and the longest Huffman code of one it takes: 160 octets, of
/// which 8/5 -- the most a Huffman code can expand, its shortest symbol five bits -- is 256. Past either, a peer's
/// nghttp3 closes the connection, every stream with it (1.18.0 measured, H3_INTERNAL_ERROR): names of 'a' up to 256
/// octets, of 'n' up to 213, of 'x' up to 182 are served, one octet more is not; a name its Huffman code would lengthen
/// (`!`, `~`) is sent as it is, up to 256 (Huly QB-1210).
inline constexpr std::size_t max_sent_field_name_length  = 256;
inline constexpr std::size_t max_sent_field_name_huffman = 160;

/**
 * @brief Whether a field name crosses to a peer's nghttp3: within max_sent_field_name_length, and -- coded by Huffman,
 *        which the QPACK encoder (nghttp3's own) chooses when the code is shorter (RFC 9204 §4.1.2) -- a code within
 *        max_sent_field_name_huffman. A request or a response with a name that does not is refused before anything is
 *        submitted, as one past the other field bounds is: a name of 257 to 1024 bytes -- `MAX_HEADER_NAME_LENGTH` --
 *        was sent, and so was one of 161 to 256 coded past 160, and the peer closed the connection (Huly QB-1210).
 *        Measured only past 160 octets, where the cost is a Huffman count.
 */
inline bool
sent_field_name_fits(std::string_view name) noexcept {
    if (name.size() <= max_sent_field_name_huffman) {
        return true; // within both bounds whichever way it is coded
    }
    if (name.size() > max_sent_field_name_length) {
        return false;
    }
    std::size_t bits = 0; // RFC 7541's code, which QPACK uses (RFC 9204 §4.1.2)
    for (const unsigned char c : name) {
        bits += qb::protocol::hpack::huffman::HUFFMAN_TABLE[c].bits;
    }
    const auto coded = (bits + 7) / 8;
    return coded >= name.size() || coded <= max_sent_field_name_huffman;
}

/**
 * @brief Test whether a header is a connection-specific field banned in HTTP/3.
 * @param name Header name (case-insensitive).
 * @return @c true if @p name is one of the connection-specific fields RFC 9114 section 4.2 names: @c connection,
 *         @c keep-alive, @c proxy-connection, @c transfer-encoding, @c upgrade. The proxy authentication fields are
 *         none of them -- a header section carries them, as HTTP/2's does (RFC 9113 §8.2.2); a trailer section does
 *         not (is_forbidden_h3_trailer). They were on this list: a request carrying @c proxy-authorization was refused
 *         with H3_MESSAGE_ERROR, and served over HTTP/2 (Huly QB-1197).
 */
inline bool
is_forbidden_h3_header(std::string_view name) noexcept {
    // Compared in place by length, then without regard to case: the name was copied and folded on every call -- an
    // allocation past 15 octets, for every field sent and received (Huly QB-1191).
    switch (name.size()) {
        case 7:
            return qb::http::utility::iequals(name, "upgrade");
        case 10:
            return qb::http::utility::iequals(name, "connection") || qb::http::utility::iequals(name, "keep-alive");
        case 16:
            return qb::http::utility::iequals(name, "proxy-connection");
        case 17:
            return qb::http::utility::iequals(name, "transfer-encoding");
        default:
            return false;
    }
}

/**
 * @brief Test whether a name is disallowed as an HTTP/3 trailer field: empty, a pseudo-header, or a
 *        field of the one list HTTP/1.1, HTTP/2 and HTTP/3 share,
 *        `qb::http::detail::is_forbidden_trailer_field` (Huly QB-1073) -- `host` and `te` were
 *        missing here.
 * @param name Trailer field name (case-insensitive).
 */
inline bool
is_forbidden_h3_trailer(std::string_view name) noexcept {
    return name.empty() || name.front() == ':' || qb::http::detail::is_forbidden_trailer_field(name);
}

/**
 * @brief Parse a @c content-length field value as an unsigned 64-bit integer.
 * @param value Raw field value.
 * @return The parsed length, or @c std::nullopt if @p value is not a single
 *         well-formed decimal integer that consumes the entire string.
 */
inline std::optional<std::uint64_t>
parse_content_length(std::string_view value) {
    std::uint64_t parsed = 0;
    auto const   *begin  = value.data();
    auto const   *end    = value.data() + value.size();
    auto [ptr, ec]       = std::from_chars(begin, end, parsed);
    if (ec != std::errc{} || ptr != end) {
        return std::nullopt;
    }
    return parsed;
}

/**
 * @brief Outcome of reconciling all @c content-length fields on a message.
 * @tparam Message Message type (@c qb::http::Request or @c qb::http::Response).
 */
template <typename Message>
struct declared_content_length_result {
    bool                         ok = true; ///< False if any value is malformed or values disagree.
    std::optional<std::uint64_t> value;     ///< The single agreed length, if declared.
};

/**
 * @brief Collapse a message's @c content-length field(s) into one value.
 * @tparam Message Message type exposing @c headers().
 * @param msg Message to inspect.
 * @return A result whose @c ok is false when a value fails to parse or two
 *         declared values disagree; otherwise @c value holds the declared
 *         length (absent when no @c content-length is present).
 */
template <typename Message>
declared_content_length_result<Message>
declared_content_length(Message const &msg) {
    declared_content_length_result<Message> result;
    auto                                    it = msg.headers().find("content-length");
    if (it == msg.headers().end()) {
        return result;
    }
    for (auto const &raw_value : it->second) {
        auto parsed = parse_content_length(raw_value);
        if (!parsed || (result.value && *result.value != *parsed)) {
            result.ok = false;
            return result;
        }
        result.value = *parsed;
    }
    return result;
}

/**
 * @brief A stable-storage HTTP/3 header field block ready for nghttp3.
 *
 * @c storage owns the name/value byte buffers; @c nva holds the
 * @c nghttp3_nv view array that points into that storage. A @c std::deque is
 * used so existing entries keep stable addresses as more fields are appended,
 * which is required because @c nva aliases the stored bytes.
 */
struct header_block {
    std::deque<std::pair<std::string, std::string>> storage; ///< Owning name/value byte buffers.
    std::vector<nghttp3_nv>                         nva;     ///< nghttp3 field views into @c storage.
    /// The section's size as RFC 9114 §4.2.2 counts it -- each name and value, and field_line_overhead: what the peer's
    /// SETTINGS_MAX_FIELD_SECTION_SIZE bounds (Huly QB-1204).
    std::uint64_t section_size = 0;

    /**
     * @brief Append a field, copying ownership into @c storage and adding its view.
     * @param name  Field name (moved into the block).
     * @param value Field value (moved into the block).
     */
    void
    add(std::string name, std::string value) {
        section_size += name.size() + value.size() + field_line_overhead;
        storage.emplace_back(std::move(name), std::move(value));
        auto &[stored_name, stored_value] = storage.back();
        nva.push_back(nghttp3_nv{
            reinterpret_cast<uint8_t *>(stored_name.data()), reinterpret_cast<uint8_t *>(stored_value.data()), stored_name.size(),
            stored_value.size(), NGHTTP3_NV_FLAG_NONE
        });
    }

    /**
     * @brief Append a field of a section READ from the peer: kept in @c storage alone, as nothing reads a received
     *        section's views -- the views of every section read were built, a vector that grew with each (Huly QB-1203).
     * @param name  Field name (moved into the block).
     * @param value Field value (moved into the block).
     */
    void
    add_received(std::string name, std::string value) {
        storage.emplace_back(std::move(name), std::move(value)); // its size is counted as it arrives (field_section_size)
    }

    /**
     * @brief Drop every field and the room they took, allocating nothing: a section read or refused is never read
     *        again (Huly QB-1203). libc++ and MSVC's STL give every block back; libstdc++ keeps the map and the one node
     *        its empty deque holds. An empty block assigned instead allocated that map and node again under libstdc++.
     */
    void
    release() {
        storage.clear();
        storage.shrink_to_fit();
        nva.clear();
        nva.shrink_to_fit();
        section_size = 0;
    }
};

/**
 * @brief Verify pseudo-headers precede all regular headers in a block.
 * @param block Field block to check (inspected in insertion order).
 * @return @c true if no pseudo-header (name starting with ':') appears after a
 *         regular header, as mandated by RFC 9114 section 4.3.
 */
inline bool
pseudo_headers_before_regular_headers(header_block const &block) noexcept {
    bool regular_headers_started = false;
    for (auto const &[name, value] : block.storage) {
        (void) value;
        if (!name.empty() && name.front() == ':') {
            if (regular_headers_started) {
                return false;
            }
        } else {
            regular_headers_started = true;
        }
    }
    return true;
}

/**
 * @brief Check that the mandatory request pseudo-headers are present and non-empty, and @c :authority, if
 *        present, non-empty (RFC 9114 §4.3.1).
 *
 * @c :authority is optional: without it, the request's one @c host field names its authority (Huly QB-1195).
 *
 * @param method    Value of @c :method, if seen.
 * @param scheme    Value of @c :scheme, if seen.
 * @param authority Value of @c :authority, if seen.
 * @param path      Value of @c :path, if seen.
 * @return @c true when @c :method, @c :scheme and @c :path are present and non-empty and @c :authority is absent
 *         or non-empty.
 */
inline bool
has_required_request_pseudo_headers(std::optional<std::string> const &method, std::optional<std::string> const &scheme,
                                    std::optional<std::string> const &authority, std::optional<std::string> const &path) noexcept {
    return method && !method->empty() && scheme && !scheme->empty() && (!authority || !authority->empty()) && path && !path->empty();
}

/**
 * @brief Check that a request names one authority by its `host` fields (RFC 9114 §4.3.1, Huly QB-1195): at most
 *        one `host` field beside @c :authority, exactly one without it.
 * @param has_authority     Whether the request carries @c :authority.
 * @param kept_hosts        The `host` fields among the request's headers: those within the request limits.
 * @param hosts_over_limits The `host` fields over the request limits, each judged when it arrived and dropped (the
 *                          first was kept among @p kept_hosts, whole: Huly QB-1196).
 * @return @c true when the request may be composed: then, without @c :authority, its one `host` field is kept or was
 *         judged an authority when it arrived.
 */
inline bool
has_one_request_authority(bool has_authority, std::size_t kept_hosts, std::size_t hosts_over_limits) noexcept {
    const auto hosts = kept_hosts + hosts_over_limits;
    return hosts <= 1 && (has_authority || hosts == 1);
}

/// The authority materialize_headers() composes a request's URI with when its one `host` field, standing for
/// :authority, was over the request limits: judged an authority when it arrived and dropped, the request answered
/// 431 -- the URI only judges :scheme and :path, and is never routed. A reserved name (RFC 6761 §6.4).
inline constexpr std::string_view judged_authority_stand_in = "authority.invalid";

/**
 * @brief Test whether a byte is a valid HTTP token character for a header name.
 * @param c Byte to test.
 * @return @c true if @p c is a lowercase token character per RFC 7230 (uppercase
 *         letters are intentionally excluded; HTTP/3 names must be lowercase).
 */
inline bool
is_header_name_char(unsigned char c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '!' || c == '#' || c == '$' || c == '%' || c == '&' || c == '\'' || c == '*'
           || c == '+' || c == '-' || c == '.' || c == '^' || c == '_' || c == '`' || c == '|' || c == '~';
}

/**
 * @brief Whether a field value starts or ends with SP or HTAB, which no field value does: RFC 9114 §4.2 holds a value
 *        to RFC 9110 §5.5's field-content, whose first and last octets are visible ones, and RFC 9113 §8.2.1 says so
 *        of HTTP/2's (Huly QB-1191: such a value was sent).
 */
inline bool
has_edge_whitespace(std::string_view value) noexcept {
    return !value.empty() && (value.front() == ' ' || value.front() == '\t' || value.back() == ' ' || value.back() == '\t');
}

/**
 * @brief Validate an outgoing (regular) header field's name and value.
 * @param name  Field name; must be a non-empty lowercase token a peer's nghttp3 decodes (sent_field_name_fits).
 * @param value Field value; must be within limits and free of NUL/CR/LF and
 *              other control characters (TAB allowed), and neither start nor end with SP or TAB
 *              (has_edge_whitespace).
 * @return @c true if the field is safe to emit on the wire.
 */
inline bool
is_valid_header_field(std::string_view name, std::string_view value) noexcept {
    if (name.empty() || value.size() > qb::http::protocol_limits::MAX_HEADER_VALUE_LENGTH || has_edge_whitespace(value)
        || !sent_field_name_fits(name)) {
        return false;
    }

    for (unsigned char c : name) {
        if (!is_header_name_char(c)) {
            return false;
        }
    }

    for (unsigned char c : value) {
        if (c == 0x00 || c == 0x0d || c == 0x0a) {
            return false;
        }
        if ((c < 0x20 && c != 0x09) || c == 0x7f) {
            return false;
        }
    }

    return true;
}

/**
 * @brief Validate an incoming header field's name and value.
 * @param name  Field name; may be a pseudo-header (leading ':') but the part
 *              after any leading colon must be a non-empty lowercase token.
 * @param value Field value; same control-character and edge-whitespace rules as outgoing fields. nghttp3 (1.18.0
 *              read) removes a regular field whose value breaks them before this module sees it, the message
 *              delivered without it; this check holds whatever nghttp3 delivers.
 * @return @c true if the received field is well-formed. Its lengths are the caller's: the connection judges
 *         them against the request limits (a server's `request_limits()`, Huly QB-94), which a breach answers
 *         rather than resets.
 */
inline bool
is_valid_incoming_header_field(std::string_view name, std::string_view value) noexcept {
    if (name.empty() || has_edge_whitespace(value)) {
        return false;
    }

    const bool pseudo = name.front() == ':';
    for (std::size_t i = pseudo ? 1u : 0u; i < name.size(); ++i) {
        if (!is_header_name_char(static_cast<unsigned char>(name[i]))) {
            return false;
        }
    }
    if (pseudo && name.size() == 1u) {
        return false;
    }

    for (unsigned char c : value) {
        if (c == 0x00 || c == 0x0d || c == 0x0a) {
            return false;
        }
        if ((c < 0x20 && c != 0x09) || c == 0x7f) {
            return false;
        }
    }

    return true;
}

/**
 * @brief Copy an nghttp3 reference-counted buffer into a @c std::string.
 * @param buf nghttp3 buffer handle.
 * @return A copy of the buffer's bytes.
 */
inline std::string
rcbuf_to_string(nghttp3_rcbuf *buf) {
    const auto view = nghttp3_rcbuf_get_buf(buf);
    return {reinterpret_cast<const char *>(view.base), view.len};
}

/**
 * @brief Build the @c :path origin-form target (path plus optional query).
 * @param uri Request URI.
 * @return The path (defaulting to "/" when empty), with @c ?query appended when
 *         the URI carries encoded queries.
 */
inline std::string
request_target(qb::io::uri const &uri) {
    std::string path = uri.path().empty() ? "/" : std::string(uri.path());
    if (!uri.encoded_queries().empty()) {
        path.push_back('?');
        path += uri.encoded_queries();
    }
    return path;
}

/**
 * @brief Append a message's regular (non-pseudo, non-trailer) headers to a block.
 * @tparam Message Message type exposing @c headers().
 * @param block  Destination field block.
 * @param msg    Source message.
 * @param fields Running field count, enforced against
 *               @c protocol_limits::MAX_HEADERS_COUNT and updated in place.
 * @param trailers The message's trailer section (qb::http::detail::plan_outgoing_trailers), or
 *               nullptr when it has none: the fields it takes are skipped, and its announcement is
 *               added (Huly QB-1073).
 * @return @c false (leaving @p block partially populated) when the field-count limit is passed, a field name a
 *         peer's nghttp3 cannot decode (sent_field_name_fits()) or a value past @c MAX_HEADER_VALUE_LENGTH, or a
 *         response carries a forbidden field -- a connection-specific one, a @c te -- or an invalid field (its @c host
 *         is sent); @c true on success. A request's fields leave as the HTTP/2 client's do: those
 *         qb::protocol::http2::HeaderValidator::is_sent_request_field() keeps, less the fields its @c connection
 *         header names (qb::protocol::http2::connection_nominated_fields()); a field either rule leaves out is
 *         dropped, @c host (folded into @c :authority) and @c content-length (make_request_headers writes it from
 *         the body) among them. A request's field HTTP/1.1 cannot write refuses it (Huly QB-1191): @c false, and
 *         @p field_refusal, when given, names the field; a value leaves without the SP and HTAB at its edges.
 * @param field_refusal Set when a request is refused for a field HTTP/1.1 cannot write.
 */
template <typename Message>
bool
add_regular_headers(header_block &block, Message const &msg, std::size_t &fields, qb::http::detail::outgoing_trailers const *trailers,
                    std::string *field_refusal = nullptr) {
    std::vector<std::string> nominated; // a request's: a response carrying `connection` is refused below
    if constexpr (std::is_same_v<Message, qb::http::Request>) {
        // A request leaves under the clients' rule, the HTTP/2 client's (append_sendable_request_fields(), Huly
        // QB-1191): a field HTTP/1.1 cannot write refuses the request -- @p field_refusal names it -- before nghttp3
        // sees it; a connection-specific field and those its `connection` field nominates are dropped, as an
        // intermediary translating an HTTP/1.1 message removes them (RFC 9114 §4.2, RFC 9113 §8.2.2); a value leaves
        // without the SP and HTAB at its edges. HTTP/3 refused the whole request for a `connection: keep-alive` copied
        // from an HTTP/1.1 message or a `te: gzip`, which HTTP/2 served; then such a field was dropped, and such a
        // value (Huly QB-1191). A name is lowercase already: the headers map stores it folded. The bounds past those
        // HTTP/1.1 holds stay a refusal, 503: a peer's nghttp3 takes a field past its own (a name past
        // sent_field_name_fits(), Huly QB-1210, or more than MAX_HEADERS_COUNT) for a connection error, every stream
        // with it. A trimmed value is a view of the stored one: it is copied once into the block, as the whole value
        // was.
        nominated = qb::protocol::http2::connection_nominated_fields(msg);
        for (auto const &[name, values] : msg.headers()) {
            if (!qb::http::detail::sendable_field_name(name)) [[unlikely]] {
                if (field_refusal) {
                    *field_refusal = qb::http::detail::unsendable_field("request header", name, nullptr);
                }
                return false;
            }
            const bool skipped = qb::protocol::http2::HeaderValidator::is_dropped_request_field_name(name)
                                 || (!nominated.empty() && std::find(nominated.begin(), nominated.end(), name) != nominated.end())
                                 || (trailers && std::find(trailers->moved.begin(), trailers->moved.end(), name) != trailers->moved.end());
            for (auto const &value : values) {
                if (!qb::http::detail::sendable_field_value(value)) [[unlikely]] {
                    if (field_refusal) {
                        const std::string_view view{value};
                        *field_refusal = qb::http::detail::unsendable_field("request header", name, &view);
                    }
                    return false;
                }
                const auto sent = qb::http::utility::trim_http_whitespace(value);
                if (skipped || (name == "te" && !qb::http::utility::iequals(sent, "trailers"))) [[unlikely]] {
                    continue; // left out, or in the trailer section
                }
                if (++fields > qb::http::protocol_limits::MAX_HEADERS_COUNT || !sent_field_name_fits(name)) {
                    return false;
                }
                block.add(name, std::string(sent));
            }
        }
    } else {
        // A 204 declares no length, 0 included (RFC 9110 §8.6): a client takes another for a malformed message (Huly QB-1284).
        const bool undeclared = msg.status().code() == 204;
        // A name is lowercase already: the headers map stores it folded, and is_valid_header_field() refuses an
        // uppercase one. It was copied and folded again, then copied again by is_forbidden_h3_header() (Huly QB-1191).
        for (auto const &[name, values] : msg.headers()) {
            if (name.empty() || name.front() == ':' || is_forbidden_h3_header(name)) {
                return false;
            }
            if (undeclared && name == "content-length") {
                continue;
            }
            // A response's `host` is sent, as HTTP/1.1 and HTTP/2 send it: no connection-specific field (RFC 9114 §4.2),
            // and no authority a response names. It was dropped, as a request's is (Huly QB-1189).
            if (trailers && std::find(trailers->moved.begin(), trailers->moved.end(), name) != trailers->moved.end()) {
                continue; // in the trailer section
            }
            // `te` is a connection-specific field a request may carry as `trailers` alone (RFC 9114 §4.2) and a
            // response never: a peer's nghttp3 takes it for a malformed message and closes the connection. It was
            // sent as it was (Huly QB-1191).
            if (name == "te") {
                return false;
            }
            for (auto const &value : values) {
                if (++fields > qb::http::protocol_limits::MAX_HEADERS_COUNT || !is_valid_header_field(name, value)) {
                    return false;
                }
                block.add(name, value);
            }
        }
    }
    if (trailers && !trailers->announcement.empty()) {
        // A field the `connection` header names is not announced, as it is not sent (Huly QB-1202).
        auto announced =
            nominated.empty() ? trailers->announcement : qb::protocol::http2::announcement_without(trailers->announcement, nominated);
        if (!announced.empty()) {
            if (++fields > qb::http::protocol_limits::MAX_HEADERS_COUNT) {
                return false;
            }
            block.add("trailer", std::move(announced));
        }
    }
    return true;
}

/**
 * @brief Build the trailer field block of a message's trailer section
 *        (qb::http::detail::plan_outgoing_trailers): the fields its @c trailer header announces that
 *        a trailer section may carry, then its @c trailers() -- the section HTTP/1.1 and HTTP/2
 *        send (Huly QB-1073).
 * @param trailers The message's trailer section.
 * @param nominated The fields a request's @c connection header names (qb::protocol::http2::connection_nominated_fields):
 *        left out, as they are of its header section (Huly QB-1202).
 * @param clients_rule A client's request: a field HTTP/1.1 cannot write refuses it, and a value leaves without the SP and
 *        HTAB at its edges (Huly QB-1191). False for a response: HTTP/3's own rule.
 * @param field_refusal Set, with @p clients_rule, to which field refused the request and why.
 * @return The trailer field block -- empty when the section has no field (announced, not set) or
 *         only nominated ones -- or @c std::nullopt on an invalid field or a count-limit breach.
 */
inline std::optional<header_block>
make_trailer_block(qb::http::detail::outgoing_trailers const &trailers, std::vector<std::string> const &nominated = {},
                   bool clients_rule = false, std::string *field_refusal = nullptr) {
    header_block block;
    std::size_t  fields = 0;
    for (auto const &[name, value] : trailers.fields) {
        if (!nominated.empty() && std::find(nominated.begin(), nominated.end(), name) != nominated.end()) {
            continue;
        }
        if (clients_rule && (!qb::http::detail::sendable_field_name(name) || !qb::http::detail::sendable_field_value(value))) [[unlikely]] {
            if (field_refusal) {
                *field_refusal =
                    qb::http::detail::unsendable_field("request trailer", name, qb::http::detail::sendable_field_name(name) ? &value : nullptr);
            }
            return std::nullopt;
        }
        const auto sent = clients_rule ? qb::http::utility::trim_http_whitespace(value) : value;
        if (++fields > qb::http::protocol_limits::MAX_HEADERS_COUNT || !is_valid_header_field(name, sent)) {
            return std::nullopt;
        }
        block.add(std::string(name), std::string(sent));
    }
    return block;
}

/**
 * @brief The trailer section a message sends, or @c std::nullopt when it has none (no @c trailer
 *        header, no @c trailers()): a message without trailers pays one lookup.
 */
template <typename Message>
std::optional<qb::http::detail::outgoing_trailers>
plan_trailers(Message const &msg) {
    if (!msg.has_trailers() && !msg.has_header("trailer")) {
        return std::nullopt;
    }
    return qb::http::detail::plan_outgoing_trailers(msg, msg.has_trailers() ? &msg.trailers() : nullptr);
}

/**
 * @brief Build the request header field block (pseudo-headers + regular headers).
 * @param request Request to serialize.
 * @param trailers Its trailer section (plan_trailers): the fields it takes are left out, its
 *        announcement added.
 * @return The field block, or @c std::nullopt if the path and the query exceed @c MAX_URL_LENGTH, @c :authority
 *         (qb::http::origin::authority, Huly QB-1064) @c MAX_HEADER_VALUE_LENGTH as a `host` field does -- a peer's
 *         nghttp3 closes the connection past 64 KiB --, the regular fields @c MAX_HEADERS_COUNT, the pseudo-headers
 *         aside as a server reads them (both Huly QB-1266), or @c trailers() carries a field a trailer section must
 *         not. The regular fields are those add_regular_headers() keeps -- the HTTP/2 client's rule (Huly QB-1191) --
 *         and @c content-length is the body's, written when the body is non-empty, as the HTTP/2 client writes it: a
 *         declared one is left out (it was sent, and a request whose body contradicted it refused).
 * @param field_refusal Set when the request is refused for a field HTTP/1.1 cannot write (add_regular_headers()).
 */
inline std::optional<header_block>
make_request_headers(qb::http::Request const &request, std::optional<qb::http::detail::outgoing_trailers> const &trailers,
                     std::string *field_refusal = nullptr) {
    if (trailers && !trailers->forbidden.empty()) {
        if (field_refusal) {
            // 400, naming the field, as HTTP/1.1 refuses it. It was 503 (Huly QB-1246).
            *field_refusal = qb::http::detail::forbidden_trailer_field_reason("request trailer", trailers->forbidden);
        }
        return std::nullopt;
    }
    header_block block;
    std::size_t  fields = 0; // the regular fields alone, as a server reads them: pseudo-headers counted until Huly QB-1266
    std::string  target = request_target(request.uri()), authority = qb::http::origin::authority(request.uri());
    // The target's bound is the HTTP/1.1 serializer's, on what it measures -- the path and the query, the `?` between
    // them not counted: one limit for the three clients (Huly QB-1246). Measured on the target, a path and a query of
    // MAX_URL_LENGTH together were refused here, and sent by the two other clients.
    if (request.uri().path().size() + request.uri().encoded_queries().size() > qb::http::protocol_limits::MAX_URL_LENGTH
        || authority.size() > qb::http::protocol_limits::MAX_HEADER_VALUE_LENGTH) {
        return std::nullopt;
    }
    block.add(":method", std::string(request.method()));
    block.add(":scheme", request.uri().scheme().empty() ? "https" : std::string(request.uri().scheme()));
    block.add(":authority", std::move(authority));
    block.add(":path", std::move(target));
    if (!add_regular_headers(block, request, fields, trailers ? &*trailers : nullptr, field_refusal)) {
        return std::nullopt;
    }
    if (!request.body().empty()) {
        if (++fields > qb::http::protocol_limits::MAX_HEADERS_COUNT) {
            return std::nullopt;
        }
        block.add("content-length", std::to_string(request.body().size()));
    }
    return block;
}

/// make_request_headers with the request's own trailer section (plan_trailers).
inline std::optional<header_block>
make_request_headers(qb::http::Request const &request) {
    return make_request_headers(request, plan_trailers(request));
}

/**
 * @brief Decide whether a response body must satisfy its declared content-length: whether it is sent.
 * @param response       Response being sent.
 * @param request_method Method of the request being answered.
 * @return @c false for responses with no payload semantics (HEAD requests, 1xx,
 *         204, 304), where a declared content-length need not equal the body
 *         size; @c true otherwise.
 */
inline bool
response_body_length_must_match(qb::http::Response const &response, qb::http::Method request_method) noexcept {
    return request_method != qb::http::method::HEAD && !qb::http::detail::status_carries_no_body(response.status().code());
}

/**
 * @brief Build the response header field block (@c :status + regular headers).
 * @param response Response to serialize.
 * @param trailers Its trailer section (plan_trailers): the fields it takes are left out, its
 *        announcement added.
 * @param length_of_body Whether the body is the one the exchange is about: a @c content-length is then made of a
 *        non-empty one when none was supplied. Not for a streamed response's head, whose body is not read, nor for a
 *        status without content (Huly QB-1284).
 * @return The field block, or @c std::nullopt if regular-header assembly fails,
 *         the field-count limit is hit, or @c trailers() carries a field a trailer
 *         section must not.
 */
inline std::optional<header_block>
make_response_headers(qb::http::Response const &response, std::optional<qb::http::detail::outgoing_trailers> const &trailers,
                      bool length_of_body = true) {
    if (trailers && !trailers->forbidden.empty()) {
        return std::nullopt;
    }
    header_block block;
    std::size_t  fields = 0; // the regular fields alone, as a client reads them: :status counted until Huly QB-1266
    block.add(":status", std::to_string(response.status().code()));
    if (!add_regular_headers(block, response, fields, trailers ? &*trailers : nullptr)) {
        return std::nullopt;
    }
    if (length_of_body && !response.body().empty() && !response.has_header("content-length")) {
        if (++fields > qb::http::protocol_limits::MAX_HEADERS_COUNT) {
            return std::nullopt;
        }
        block.add("content-length", std::to_string(response.body().size()));
    }
    return block;
}

/// make_response_headers with the response's own trailer section (plan_trailers).
inline std::optional<header_block>
make_response_headers(qb::http::Response const &response) {
    return make_response_headers(response, plan_trailers(response));
}

/// The scope of an owner that is not a QUIC endpoint (a test's transport double): nothing to hold.
struct no_owner_call_scope {
    template <typename Owner>
    explicit no_owner_call_scope(Owner &) noexcept {}
    void
    finish() noexcept {}
};

/// The call scope of the owner of a connection: a QUIC endpoint's (`qb::io::async::quic::endpoint::call_scope`), which
/// holds what a handler under its calls throws until the outermost one is done (Huly QB-1283), or none.
template <typename Owner>
struct owner_call_scope {
    using type = no_owner_call_scope;
};

template <typename Owner>
requires requires { typename Owner::call_scope; }
struct owner_call_scope<Owner> {
    using type = typename Owner::call_scope;
};

/**
 * @brief What QUIC holds of a connection's output, stream by stream, and how much more each stream may hand it.
 * @details A QUIC backend keeps every chunk `send_stream_data()` gave it until the peer has acknowledged the chunk whole.
 *          It counts them for the connection -- `settings::max_pending_stream_frames` chunks,
 *          `settings::max_pending_stream_bytes` bytes -- and closes the connection at the send that passes either. It
 *          tells nobody how much it holds, so the adapter counts what it hands over and never reaches a bound: the
 *          request streams keep to three quarters of each, the rest is for the control and QPACK streams, which nothing
 *          else holds back (Huly QB-1284).
 *
 *          How the request streams divide their part: a quarter of it goes in equal shares to the streams a peer may open
 *          (`settings::max_streams_bidi`), a share each stream always has; of the common rest a stream takes, over its
 *          share, no more than it leaves free. One stream alone holds up to half of that rest, two a third each: a stream
 *          that comes finds room, whatever the others hold and however long their peer takes to read.
 *
 *          The count is never below the backend's. A stream groups its chunks under a few marks, each released once the
 *          peer has acknowledged all of it: constant memory, and nothing here allocates.
 */
class output_ledger {
public:
    struct amount {
        std::uint64_t bytes  = 0;
        std::uint64_t chunks = 0;
    };

    /// What QUIC holds of one stream.
    class stream {
        friend class output_ledger;
        /// The chunks handed over since the mark before it, and the offset in the stream their last byte ends at.
        struct mark {
            std::uint64_t end    = 0;
            std::uint64_t chunks = 0;
        };
        std::array<mark, 8> _marks{};
        std::size_t         _first       = 0;     ///< the oldest mark in use; the others follow it, around the array
        std::size_t         _count       = 0;     ///< the marks in use
        bool                _acked_since = false; ///< an acknowledgement came since the newest mark was opened
        std::uint64_t       _sent        = 0;     ///< the bytes handed over, acknowledged, and released with their marks
        std::uint64_t       _acked       = 0;
        std::uint64_t       _released    = 0;
        std::uint64_t       _chunks      = 0; ///< the marks' chunks, and the empty one of a FIN that left alone

        [[nodiscard]] mark &
        at(std::size_t which) noexcept {
            return _marks[(_first + which) % _marks.size()];
        }

    public:
        [[nodiscard]] amount
        held() const noexcept {
            return {_sent - _released, _chunks};
        }
        [[nodiscard]] bool
        empty() const noexcept {
            return _chunks == 0;
        }
        /// The bytes ever handed over, and those of them the peer acknowledged: what the sweep compares (Huly QB-1304).
        [[nodiscard]] std::uint64_t
        handed() const noexcept {
            return _sent;
        }
        [[nodiscard]] std::uint64_t
        acknowledged() const noexcept {
            return _acked;
        }
    };

    explicit output_ledger(qb::io::quic::settings const &settings) noexcept
        : _bytes(settings.max_pending_stream_bytes, qb::io::quic::settings{}.max_pending_stream_bytes, settings.max_streams_bidi, 1200)
        , _chunks(settings.max_pending_stream_frames, qb::io::quic::settings{}.max_pending_stream_frames, settings.max_streams_bidi, 1) {}

    /// What request stream @p s may hand over now.
    [[nodiscard]] amount
    room(stream const &s) const noexcept {
        const auto held = s.held();
        return {_bytes.room(held.bytes), _chunks.room(held.chunks)};
    }

    /// What the control and QPACK streams may hand over now: all the backend's bounds leave.
    [[nodiscard]] amount
    local_room() const noexcept {
        return {less(_bytes.bound, _bytes.held), less(_chunks.bound, _chunks.held)};
    }

    /// The chunks the request streams may still hand over, all together: how many streams waiting for room can go on.
    [[nodiscard]] std::uint64_t
    request_chunks_left() const noexcept {
        return _bytes.held < _bytes.request ? less(_chunks.request, _chunks.held) : 0;
    }

    /// Whether @p room is worth going on for: a stream held back with bytes unacknowledged waits for the next
    /// acknowledgement rather than leave in crumbs.
    [[nodiscard]] bool
    worth_resuming(amount const &room) const noexcept {
        return room.chunks != 0 && room.bytes >= std::min<std::uint64_t>(16 * 1024, _bytes.share);
    }

    /// A chunk of @p bytes is handed over: counted before its send, under which it may be acknowledged already.
    void
    take(stream &s, std::uint64_t bytes) noexcept {
        change(s, [&] {
            ++s._chunks;
            if (bytes == 0)
                return; // a FIN alone: no event tells its acknowledgement, the stream's close releases it
            if (s._count == 0 || (s._count < s._marks.size() && (s._acked_since || newest_is_full(s)))) {
                s.at(s._count++) = {};
                s._acked_since   = false;
            }
            auto &newest = s.at(s._count - 1);
            newest.end   = s._sent += bytes;
            ++newest.chunks;
        });
    }

    /// The transport refused the chunk just counted: nothing of it was taken.
    void
    take_back(stream &s, std::uint64_t bytes) noexcept {
        change(s, [&] {
            --s._chunks;
            if (bytes == 0)
                return;
            auto &newest = s.at(s._count - 1);
            newest.end   = s._sent -= bytes;
            if (--newest.chunks == 0) {
                --s._count;
                s._acked_since = true;
            }
            release(s); // the refusal may have told an acknowledgement of all the rest
        });
    }

    /// The peer acknowledged the next @p bytes of @p s.
    void
    acknowledge(stream &s, std::uint64_t bytes) noexcept {
        change(s, [&] {
            s._acked       = std::min(s._acked + bytes, s._sent);
            s._acked_since = true;
            release(s);
        });
    }

    /// QUIC holds nothing of @p s any more: the stream closed, or was reset.
    void
    drop(stream &s) noexcept {
        change(s, [&] { s = stream{}; });
    }

private:
    [[nodiscard]] static std::uint64_t
    less(std::uint64_t from, std::uint64_t what) noexcept {
        return from > what ? from - what : 0;
    }

    /// One of the two bounds, its parts, and what is held of it.
    struct gauge {
        std::uint64_t bound;    ///< the backend's; the default one where the settings say none: what waits is not copied
                                ///< whole into the QUIC queue
        std::uint64_t request;  ///< the request streams' part
        std::uint64_t share;    ///< what each request stream may always hold
        std::uint64_t common;   ///< what they divide over their shares
        std::uint64_t mark;     ///< what fills a mark: an eighth of the most a stream holds
        std::uint64_t held = 0; ///< by every stream
        std::uint64_t over = 0; ///< by the streams that hold more than a share, over it

        gauge(std::uint64_t set, std::uint64_t by_default, std::uint64_t streams, std::uint64_t least_share) noexcept
            : bound(set != 0 ? set : by_default)
            , request(bound - bound / 4)
            , share(std::max<std::uint64_t>({request / 4 / std::max<std::uint64_t>(streams, 1), std::min(least_share, request / 4), 1}))
            , common(request - request / 4)
            , mark((share + common / 2) / 8 + 1) {}

        [[nodiscard]] std::uint64_t
        room(std::uint64_t of_stream) const noexcept {
            const auto free = less(common, over);
            return std::min(less(share, of_stream) + less(free, less(of_stream, share)) / 2, less(request, held));
        }
        void
        change(std::uint64_t was, std::uint64_t is) noexcept {
            held += is - was; // unsigned: a fall wraps around, and the sum is right
            over += less(is, share) - less(was, share);
        }
    };
    gauge _bytes;
    gauge _chunks;

    static void
    release(stream &s) noexcept {
        while (s._count != 0 && s.at(0).end <= s._acked) {
            s._chunks -= s.at(0).chunks;
            s._released = s.at(0).end;
            s._first    = (s._first + 1) % s._marks.size();
            --s._count;
        }
    }
    [[nodiscard]] bool
    newest_is_full(stream &s) const noexcept {
        auto const &newest = s.at(s._count - 1);
        const auto  begin  = s._count > 1 ? s.at(s._count - 2).end : s._released;
        return newest.end - begin >= _bytes.mark || newest.chunks >= _chunks.mark;
    }
    template <typename Change>
    void
    change(stream &s, Change &&apply) noexcept {
        const auto was = s.held();
        apply();
        const auto is = s.held();
        _bytes.change(was.bytes, is.bytes);
        _chunks.change(was.chunks, is.chunks);
    }
};

/**
 * @brief The body of a streamed response (Huly QB-86): the pieces written, in blocks that stay where they are until the
 *        peer has acknowledged them -- nghttp3 keeps the vectors hand_out() gave it until then.
 * @details A small piece joins the last block, one already handed out in part included: a response written a few bytes at
 *          a time holds about the bytes it wrote, and leaves in as few vectors.
 */
class streamed_body {
    /// Followed in its allocation by `capacity` bytes, the body's from there on.
    struct block {
        block      *next     = nullptr;
        std::size_t capacity = 0;
        std::size_t written  = 0;
        std::size_t handed   = 0;

        [[nodiscard]] char *
        data() noexcept {
            return reinterpret_cast<char *>(this + 1);
        }
    };
    static constexpr std::size_t kSmallest = 512;
    static constexpr std::size_t kLargest  = 16 * 1024; ///< of the blocks small pieces share; a larger piece has its own

    block        *_first       = nullptr;
    block        *_last        = nullptr;
    block        *_next        = nullptr; ///< the block to hand out from
    std::uint64_t _first_begin = 0;       ///< the offset in the body of the first block's first byte
    std::uint64_t _written     = 0;
    std::uint64_t _acked       = 0;
    std::size_t   _capacity    = kSmallest; ///< the next shared block's: they double, up to kLargest

public:
    bool ended = false; ///< end_streamed_response(): nothing follows what was written

    streamed_body()                                 = default;
    streamed_body(streamed_body const &)            = delete;
    streamed_body &operator=(streamed_body const &) = delete;
    ~streamed_body() noexcept {
        while (_first)
            ::operator delete(std::exchange(_first, _first->next));
    }

    /// Take @p bytes at the end of the body: whole, or -- an allocation that fails throws -- not at all.
    void
    write(std::string_view bytes) {
        const std::size_t fits = _last ? std::min(bytes.size(), _last->capacity - _last->written) : 0;
        block            *more = nullptr;
        if (fits < bytes.size()) {
            const std::size_t capacity = std::max(bytes.size() - fits, _capacity);
            more                       = ::new (::operator new(sizeof(block) + capacity)) block{};
            more->capacity             = capacity;
            _capacity                  = std::min(_capacity * 2, kLargest);
        }
        if (fits != 0) {
            std::memcpy(_last->data() + _last->written, bytes.data(), fits);
            _last->written += fits;
        }
        if (more) {
            std::memcpy(more->data(), bytes.data() + fits, bytes.size() - fits);
            more->written                  = bytes.size() - fits;
            (_last ? _last->next : _first) = more;
            _last                          = more;
            if (!_next)
                _next = more;
        }
        _written += bytes.size();
    }

    /// Up to @p count vectors over the bytes written since the last call.
    [[nodiscard]] std::size_t
    hand_out(nghttp3_vec *vec, std::size_t count) noexcept {
        std::size_t handed = 0;
        while (_next && handed < count) {
            if (_next->handed < _next->written) {
                vec[handed].base = reinterpret_cast<std::uint8_t *>(_next->data() + _next->handed);
                vec[handed].len  = _next->written - _next->handed;
                _next->handed    = _next->written;
                ++handed;
            }
            if (!_next->next)
                break;
            _next = _next->next;
        }
        return handed;
    }

    [[nodiscard]] bool
    all_handed_out() const noexcept {
        return !_next || (!_next->next && _next->handed == _next->written);
    }

    /// The peer acknowledged the next @p bytes of the body: the blocks acknowledged whole go. The last one is written
    /// again from its start, unless a large piece made it.
    void
    acknowledge(std::uint64_t bytes) noexcept {
        _acked += bytes;
        while (_first && _first->handed == _first->written && _first_begin + _first->written <= _acked) {
            _first_begin += _first->written;
            if (_first == _last && _first->capacity <= kLargest) {
                _first->written = _first->handed = 0;
                return;
            }
            block *const gone = std::exchange(_first, _first->next);
            if (_next == gone)
                _next = _first;
            if (_last == gone)
                _last = nullptr;
            ::operator delete(gone);
        }
    }

    /// The bytes written the peer has not acknowledged.
    [[nodiscard]] std::uint64_t
    pending() const noexcept {
        return _written - _acked;
    }
};

} // namespace detail

/// A test's access to a connection's own refusals (Huly QB-1284): declared, defined by no source of the module.
template <typename Connection>
struct ConnectionTestPeer;

/**
 * @brief CRTP HTTP/3 connection adapter over a single @c nghttp3_conn.
 *
 * One instance maps a QUIC connection onto the HTTP/3 application layer for one
 * direction of use (client or server). It owns the nghttp3 connection object,
 * keeps per-stream state, feeds inbound QUIC stream bytes into nghttp3, drains
 * outbound frames back to the transport, and materializes received header /
 * trailer / data into typed @c qb::http::Request / @c qb::http::Response objects.
 *
 * The @p Owner is the QUIC transport; the adapter calls back into it for stream
 * I/O (e.g. @c open_http3_unidirectional_stream, @c send_http3_stream_data,
 * @c extend_http3_stream_credit), flow-control and lifecycle events, and request
 * / response delivery. Optional @c Owner hooks are detected with @c requires and
 * skipped when absent, so an owner only implements the callbacks it needs.
 *
 * @tparam Owner Transport type providing the HTTP/3 owner interface.
 *
 * @note Every nghttp3 C callback body runs under ::guard_callback so a thrown
 *       exception becomes @c NGHTTP3_ERR_CALLBACK_FAILURE instead of unwinding
 *       through C frames (undefined behaviour).
 */
template <typename Owner>
class connection {
    template <typename>
    friend struct ConnectionTestPeer;

public:
    /// @brief Direction of the connection: outbound client or inbound server.
    enum class role { client, server };

private:
    /// Whose turn a stream waits for that the sweep bounds (cleanup_idle_streams(), Huly QB-1304).
    enum class turn : std::uint8_t { none, request, response };

    struct stream_state {
        qb::http::Request    request;
        qb::http::Method     method; ///< server: the request's, kept when the owner takes it: a HEAD's answer is its head alone
        qb::http::Response   response;
        detail::header_block incoming_headers;
        nghttp3_data_reader  reader{read_data_cb};
        std::string          tx_body;
        std::size_t          tx_offset              = 0;
        std::size_t          incoming_header_fields = 0;
        /// A field of the section being read passed the server's request limits (Huly QB-94): answered 431 once
        /// the section is known well-formed. Its `:path` passed them: 414.
        bool                         fields_over_limits = false;
        bool                         path_over_limit    = false;
        std::optional<std::uint64_t> expected_content_length;
        bool                         main_headers_seen     = false;
        bool                         response_headers_seen = false;
        bool                         response_begun        = false; ///< client: a response header section arrived; DATA follows one (QB-1284)
        bool                         output_drained        = false;
        bool                         end_handed = false; ///< its FIN left, or is under its send, no close asked before: answer_left()
        /// Set once a body buffer has been handed to nghttp3; @c tx_body must
        /// never be reassigned afterwards (see @c read_data_cb).
        bool body_submitted = false;
        bool given_up       = false; ///< our half was shut before its end (shutdown_stream_write()): nothing more of it leaves
        bool reset_refused  = false; ///< the transport refused its reset: settle() asks again
        /// A streamed response's body (Huly QB-86), made by begin_streamed_response(): any other stream holds none.
        /// `read_data_cb` answers WOULDBLOCK with nothing to hand out; write_streamed_body() and end_streamed_response()
        /// resume the stream.
        std::unique_ptr<detail::streamed_body> streamed;
        /// What QUIC holds of this stream's output, and whether the pump holds the rest back: nghttp3 then writes nothing
        /// of the stream until an acknowledgement brings room (resume_output(), Huly QB-1284).
        detail::output_ledger::stream output;
        bool                          held_back = false;
        /// Set with `held_back`, until QUIC took all this stream had to write: a streamed response's producer waits meanwhile.
        bool short_of_room = false;
        /// Its place among the streams held back that have nothing in QUIC, whose acknowledgement would resume them
        /// (`_waiting_first`): null, and `waiting` false, for any other.
        bool          waiting         = false;
        stream_state *waiting_before  = nullptr;
        stream_state *waiting_after   = nullptr;
        stream_state *drained_after   = nullptr; ///< the next stream whose FIN left and whose owner is to be told
        bool          to_tell_drained = false;
        std::uint64_t id              = 0;
        /// Set once the request came whole, or a refused one's stream ended: the sweep bounds it no more (Huly QB-1304).
        bool request_ended = false;
        /// Set when this side refused the stream (a body over the owner's limit, a malformed
        /// message): it has been reset, what still arrives on it is dropped, and the message is
        /// never handed to the owner.
        bool refused = false;
        /// Set with `refused` when the stream was refused for a body past the owner's limit (discard_response()): the
        /// client fails its request `body_limit`, any other refusal of this side's `protocol` (Huly QB-1284).
        bool refused_body_limit = false;
        /// The `host` fields of the request's header section over the request limits, each judged when it arrives --
        /// against :authority, or as an authority without it -- and dropped, counted: a request carries one `host`
        /// field at most (Huly QB-1195). The first was kept whole, up to nghttp3's 64 KiB a value (Huly QB-1196).
        std::size_t host_fields_over_limits = 0;
        /// The length a `content-length` of the header section over the request limits declares, parsed when it
        /// arrives and the field dropped: the body is judged by it as by a field within them (Huly QB-1197). The
        /// field was kept whole, 64 KiB of zeros included (Huly QB-1196).
        std::optional<std::uint64_t> content_length_over_limits;
        /// The size of the section being read, as RFC 9114 §4.2.2 counts it, against detail::max_field_section_size
        /// (Huly QB-1196).
        std::uint64_t field_section_size = 0;
        /// The limits of the message, read as its header section begins, normalized: a server's request keeps them to its
        /// end, a change applies to the requests that follow (Huly QB-1437). A client's body limit is read live (body_limit()).
        qb::http::request_limits limits;
        /// What the last sweep saw of this stream: read and written by the sweep alone (cleanup_idle_streams(), Huly QB-1304).
        struct {
            std::chrono::steady_clock::time_point since{};          ///< the sweep that last saw it move, or saw its turn begin
            std::uint64_t                         handed       = 0; ///< of `output`
            std::uint64_t                         acknowledged = 0;
            std::uint64_t                         ahead        = 0; ///< what QUIC held of the others at `since`, less what it delivered
            std::uint64_t                         received     = 0; ///< of the request's body
            turn                                  of           = turn::none;
        } swept;
    };

    Owner                                                          &_owner;
    role                                                            _role;
    std::uint64_t                                                   _connection_id = 0;
    nghttp3_conn                                                   *_conn          = nullptr;
    qb::unordered_map<std::uint64_t, std::unique_ptr<stream_state>> _streams;
    bool                                                            _local_streams_bound = false;
    bool                                                            _shutdown_started    = false;
    /// A bind of the local streams failed: final (bind_local_streams(), Huly QB-1287).
    bool _local_streams_refused = false;
    /// What the bind was doing when it stopped, and nghttp3's refusal of it, read by bind_own_streams() right after: no move.
    char const *_bind_step         = nullptr;
    int         _bind_refused_with = 0;
    /// The control stream, which carries SETTINGS and every GOAWAY, and its bytes handed to QUIC and acknowledged
    /// by the peer: a GOAWAY is known to have arrived once they are equal (control_stream_acknowledged(), Huly
    /// QB-91). The stream is opened first, so it never holds this sentinel once bound.
    std::uint64_t _control_stream_id   = std::numeric_limits<std::uint64_t>::max();
    std::uint64_t _control_bytes_sent  = 0;
    std::uint64_t _control_bytes_acked = 0;
    bool          _control_owed        = false; ///< nghttp3 took a GOAWAY that QUIC does not have yet
    /// This side's QPACK encoder and decoder streams, bound with the control stream (Huly QB-1287): the three critical
    /// streams a peer's STOP_SENDING may not name (own_critical_stream_stopped()).
    std::uint64_t _qpack_encoder_stream_id = std::numeric_limits<std::uint64_t>::max();
    std::uint64_t _qpack_decoder_stream_id = std::numeric_limits<std::uint64_t>::max();
    /// The connection error H3_CLOSED_CRITICAL_STREAM was told: once, whichever told it first -- the receipt of the
    /// peer's stop, or the critical stream's close in nghttp3 (Huly QB-1287).
    bool _critical_close_told = false;

public:
    /// What the server counts of its client's cancellations on this connection (Huly QB-1288): the requests dispatched
    /// and those the client cancelled prematurely (the server's count_client_cancellation()). Kept here, with the
    /// connection: nothing allocated to count.
    struct cancellation_count {
        std::uint64_t dispatched = 0;
        std::uint64_t premature  = 0;
    };
    [[nodiscard]] cancellation_count &
    cancellations() noexcept {
        return _cancellations;
    }
    /// The owner asked this connection's close (the server's close_connection(), Huly QB-1288): its close is told at the
    /// end of the batch of transport events, and nothing the batch still holds of it is served.
    void
    mark_close_asked() noexcept {
        _close_asked = true;
    }
    [[nodiscard]] bool
    close_asked() const noexcept {
        return _close_asked;
    }

private:
    cancellation_count _cancellations{};
    bool               _close_asked = false;
    /// The largest field section the peer reads, its SETTINGS_MAX_FIELD_SECTION_SIZE (RFC 9114 §4.2.2): unlimited until
    /// its SETTINGS arrive (§7.2.4.1). A request or a response whose header or trailer section passes it is refused
    /// before anything is submitted -- an implementation "SHOULD NOT send an HTTP message header that exceeds the
    /// indicated size" -- where it was sent, past the bound the peer refuses (Huly QB-1204).
    std::uint64_t _peer_max_field_section_size = std::numeric_limits<std::uint64_t>::max();
    // Liveness flag for reentrancy-safe teardown. drain() forwards bytes to the owner,
    // which can SYNCHRONOUSLY destroy this connection (the owner erases it from its
    // _connections map when the transport reports a close mid-send). drain() captures a
    // copy of this shared_ptr so it can detect that destruction and bail out instead of
    // dereferencing freed members (_conn, _owner, _streams).
    std::shared_ptr<bool> _alive = std::make_shared<bool>(true);
    // nghttp3 must not be told to free a stream while one of its own calls is on the stack:
    // nghttp3_conn_writev_stream hands out vectors that point INTO a stream's buffers, and
    // nghttp3_conn_read_stream2 runs owner callbacks that send. A close_stream() that arrives then
    // (drain() forwards bytes to the transport, which dispatches whatever events it has queued) is
    // parked here and replayed by the outermost engine call, once the stack is nghttp3-free.
    int                                                  _engine_depth = 0;
    std::vector<std::pair<std::uint64_t, std::uint64_t>> _parked_closes;
    // The identity nghttp3 calls back with. nghttp3 keeps the user data it was handed at creation
    // and offers no call to change it, so that user data is this heap anchor, never `this`: it
    // holds the address of the connection that currently owns the engine, and a move re-points it.
    // A moved connection therefore keeps receiving its own callbacks, and the source can go
    // (Huly QB-502). Allocated once per connection, read once per callback.
    struct native_anchor {
        connection *self;
    };
    std::unique_ptr<native_anchor> _anchor = std::make_unique<native_anchor>(native_anchor{this});
    /// What QUIC holds of this connection's output (Huly QB-1284), the three streams bind_local_streams() opens included,
    /// whose part is kept here: nghttp3 writes on them and on the request streams alone.
    detail::output_ledger _ledger;

    static constexpr std::uint64_t kNoStream = std::numeric_limits<std::uint64_t>::max(); ///< no stream's id
    struct local_stream {
        std::uint64_t                 id = kNoStream;
        detail::output_ledger::stream output;
    };
    std::array<local_stream, 3> _local_streams;
    bool                        _local_held_back = false; ///< one of them found no room (hold_back())
    /// The request streams held back that have nothing in QUIC, in the order they came: whatever room comes back is theirs
    /// first (resume_output()).
    stream_state *_waiting_first = nullptr;
    stream_state *_waiting_last  = nullptr;
    /// The streams whose FIN left and whose owner is not told yet (tell_drained()).
    stream_state *_drained_first = nullptr;
    stream_state *_drained_last  = nullptr;
    /// Set while nghttp3's output is being handed out: a drain asked from under one of its sends leaves it to that one.
    bool _pumping = false;
    /// Set by read_data_cb when a stream had nothing to give: nghttp3 then names no stream, though others may wait.
    bool _read_nothing = false;
    /// Set when a stream's close gave another its room back, until a drain: written once the closes under way are settled.
    bool _resumed_by_a_close = false;
    /// What nghttp3 answered when it could not schedule a stream again -- its one documented reason, memory --: the pump
    /// ends the connection, which would wait for ever.
    int _schedule_error = 0;
    /// The state add_ack_offset() found, for acked_stream_data_cb, which nghttp3 calls under it.
    stream_state *_acked_state = nullptr;
    /// The stream a chunk is being handed to QUIC for, and what the transport told acknowledged of it meanwhile.
    std::uint64_t _sending          = kNoStream;
    std::uint64_t _acked_under_send = 0;
    bool          _output_refused   = false; ///< the transport refused a send of the last drain: owes_transport()
    bool          _reset_refused    = false; ///< and a reset of cancel_response()'s, its stream's state says which
    bool          _refused_memory   = false; ///< refused_memory()
    bool          _output_left      = false; ///< the loop's turn is owed a drain: output_left(), take_turn()
    bool          _turn_asked       = false; ///< the loop holds a turn of this connection's

    // RAII over one engine call. Holds its own copy of the alive flag: the owner can destroy this
    // connection from inside the call, and the scope must then touch nothing.
    struct engine_scope {
        connection           &conn;
        std::shared_ptr<bool> alive;
        explicit engine_scope(connection &c)
            : conn(c)
            , alive(c._alive) {
            ++conn._engine_depth;
        }
        engine_scope(engine_scope const &)            = delete;
        engine_scope &operator=(engine_scope const &) = delete;
        ~engine_scope() {
            if (!*alive)
                return;
            if (--conn._engine_depth == 0)
                conn.replay_parked_closes();
        }
    };

    void
    do_close_stream(std::uint64_t stream_id, std::uint64_t app_error_code) {
        const auto alive = _alive;
        // A client hears one event whether the stream closed whole or its server reset its half alone. Bytes of the request
        // QUIC still holds, or that never left, are then nobody's: the request has failed. Its half is reset below, once the
        // state is gone, which a stream already closed takes for nothing (Huly QB-1284).
        const auto unsent = [&] {
            const auto it = _role == role::client ? _streams.find(stream_id) : _streams.end();
            return it != _streams.end() && it->second->body_submitted && (!it->second->output_drained || it->second->output.held().bytes != 0);
        }();
        // Told (stream_close_cb recorded it) or refused (a stream nghttp3 does not know, or one it keeps): one path, once
        // nghttp3 has returned -- each close told to the owner, the states erased, the asked one's too, the owner asked
        // (settle_closes()). Nothing of the owner runs inside the call: nghttp3 reads its connection after the callback.
        const auto rv = nghttp3_conn_close_stream(_conn, static_cast<int64_t>(stream_id), app_error_code);
        if (!*alive)
            return; // held for defense: nothing nghttp3 calls back under a close reaches the owner's teardown
        if (rv == NGHTTP3_ERR_H3_CLOSED_CRITICAL_STREAM && !std::exchange(_critical_close_told, true)) {
            // A control stream or a QPACK stream closed -- the peer reset its own, or stopped this side's: a connection
            // error, H3_CLOSED_CRITICAL_STREAM (RFC 9114 §6.2.1, RFC 9204 §4.2). Closed with the code nghttp3 infers,
            // as ngtcp2's own HTTP/3 examples close for a failed nghttp3_conn_* call on the peer's input, and as
            // read_stream() does: no GOAWAY can reach the peer on a stream it closed (Huly QB-1287). Nothing follows: the
            // close may have destroyed this connection.
            _streams.erase(stream_id);
            _owner.close_http3_connection(_connection_id, nghttp3_err_infer_quic_app_error_code(static_cast<int>(rv)),
                                          "HTTP/3 critical stream closed");
            return;
        }
        settle_closes(&stream_id);
        if (unsent && *alive) {
            try {
                _owner.reset_http3_stream(_connection_id, stream_id, NGHTTP3_H3_REQUEST_CANCELLED);
            } catch (...) {
                LOG_HTTP_WARN("HTTP/3 connection: a closed stream's half could not be reset; it ends with its connection");
            }
        }
    }

    void
    replay_parked_closes() {
        const auto alive = _alive;
        while (*alive && !_parked_closes.empty()) {
            const auto [stream_id, app_error_code] = _parked_closes.front();
            _parked_closes.erase(_parked_closes.begin());
            do_close_stream(stream_id, app_error_code);
        }
        // The streams these gave their room to have their turn with the loop's: written here, one drain led to another, as
        // many as there were streams closed under the sends, before anything else of the loop's.
        if (*alive && std::exchange(_resumed_by_a_close, false)) [[unlikely]]
            output_left();
    }

    /// The streams a close the transport told gave its room to are written, and what a drain left. What the pump fails at --
    /// an allocation -- is not the close's: logged, and written by the next drain.
    void
    pump_after_a_close(std::shared_ptr<bool> const &alive) noexcept {
        if (!*alive || (!_resumed_by_a_close && !_output_left)) [[likely]]
            return;
        try {
            drain_after_an_event(alive);
        } catch (...) {
            LOG_HTTP_WARN("HTTP/3 connection: the output a closed stream made room for could not be handed out yet");
        }
    }

    /// drain() at the end of what the transport told. A send it refused has no caller here to hear it, and nothing may come
    /// to write it: an owner that settles was told, and asks again on its own turn; for another it is asked here (Huly
    /// QB-1284).
    void
    drain_after_an_event(std::shared_ptr<bool> const &alive) {
        try {
            drain();
        } catch (...) {
            if (!*alive || !_output_refused)
                throw;
            LOG_HTTP_WARN("HTTP/3 connection: the transport refused output; it is asked again");
            if (!owner_settles())
                drain(); // here, once: nothing else may come to ask
        }
    }

    /// drain() at the end of a submission taken whole. A send the transport refuses is no failure of what was submitted for an
    /// owner that settles, which was told: it leaves on that owner's own turn. Thrown to it, an answer whose stream had
    /// closed under an earlier send of this drain read as one that never was. Another owner hears it here (Huly QB-1284).
    void
    drain_submitted() {
        const auto alive = _alive;
        try {
            drain();
        } catch (...) {
            if (!owner_settles() || !*alive || !_output_refused)
                throw;
            LOG_HTTP_WARN("HTTP/3 connection: the transport refused output; it is asked again");
        }
    }

    /// There is more to write than this drain may, or closes gave room under it: the loop has its turn, then goes on with it
    /// (take_turn()), a pass at a time. No timer: its resolution would be the pace of a large output. A turn no memory is
    /// left for is a refusal, which the owner's timer asks again. An owner whose loop is not qb's hears no turn: the next
    /// event writes on.
    QB_NOINLINE void
    output_left() noexcept {
        _output_left = true;
        if (std::exchange(_turn_asked, true))
            return;
        try {
            qb::io::async::defer([alive = _alive, anchor = _anchor.get()] {
                if (*alive)
                    anchor->self->take_turn(alive); // where a move left it
            });
        } catch (...) {
            _turn_asked = false;
            transport_refused();
        }
    }
    void
    take_turn(std::shared_ptr<bool> const &alive) {
        _turn_asked = false;
        if (_output_left && !_closing)
            drain_after_an_event(alive);
    }

    /// The transport refused a call -- it threw, nothing of it taken --: an owner that settles later is told.
    void
    transport_refused() noexcept {
        if constexpr (requires(Owner &owner) { owner.on_http3_transport_refused(); })
            _owner.on_http3_transport_refused();
    }
    /// Whether the owner calls settle() on its own turn, for every refusal it is told: the server and the client, by a timer.
    [[nodiscard]] static constexpr bool
    owner_settles() noexcept {
        return requires(Owner &owner) { owner.on_http3_transport_refused(); };
    }

    static nghttp3_tstamp
    now_ts() noexcept {
        return static_cast<nghttp3_tstamp>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now().time_since_epoch()).count());
    }

    [[nodiscard]] stream_state &
    state_for(std::uint64_t stream_id) {
        if (const auto known = _streams.find(stream_id); known != _streams.end()) [[likely]]
            return *known->second;
        auto made   = std::make_unique<stream_state>(); // first: no stream is left in the map without its state
        made->id    = stream_id;
        auto &state = *_streams.emplace(stream_id, std::move(made)).first->second;
        if ((stream_id & 0x3u) == 0) {
            ++_open_request_streams; // has_open_request_stream(); left in erase_state()
            if (!_stream_sweep_armed && _role == role::server) [[unlikely]]
                arm_stream_sweep(); // the first one open, or the first since a sweep found none
        }
        return state;
    }

    /// Whose turn it is on a stream: the peer's while a response waits for it -- QUIC holds some of it, its end included, or
    /// some of it has yet to go there --, or while its request is not complete, one refused and answered included. Not on one
    /// given up: its close comes, or its reset is asked again (settle()). Otherwise the program's -- a handler that has not
    /// answered, a producer that has nothing to say --, or, for a stream that carries no request, nobody's.
    [[nodiscard]] static turn
    turn_of(stream_state const &st) noexcept {
        if (st.given_up || (st.id & 0x3u) != 0)
            return turn::none;
        if (st.body_submitted
            && (!st.output.empty() || (!st.output_drained && (!st.streamed || st.streamed->ended || st.streamed->pending() != 0))))
            return turn::response;
        return st.request_ended ? turn::none : turn::request;
    }

    /// How often the streams are swept: half the smallest of the sweep's bounds, `CLEANUP_INTERVAL` at most. A stream's
    /// time counts from the sweep that saw its last progress, so its reset comes within about a period of that time's end.
    [[nodiscard]] static constexpr qb::duration
    stream_sweep_period() noexcept {
        namespace constants = qb::http3::constants;
        return std::min<qb::duration>(std::min(constants::STREAM_IDLE_TIMEOUT, constants::STREAM_INCOMPLETE_TIMEOUT) / 2,
                                      constants::CLEANUP_INTERVAL);
    }

    /// A request stream opened, or the sweep left some open: the next sweep is due, unless one already is. Without a timer --
    /// the loop could not register it -- the streams are not swept, and the next one that opens asks again: as HTTP/2.
    QB_NOINLINE void
    arm_stream_sweep() noexcept {
        if (_stream_sweep_armed)
            return;
        if (!_stream_sweep) {
            try {
                _stream_sweep = std::make_unique<StreamSweep>(_anchor.get());
            } catch (...) {
                return;
            }
        }
        _stream_sweep_armed = true;
        _stream_sweep->setTimeout(stream_sweep_period());
    }

    /// The sweep's tick: the streams are swept, and the next tick is armed while some are open. A reset runs the program's
    /// code, which may end this connection, and the timer under this call with it.
    void
    on_stream_sweep_tick() noexcept {
        _stream_sweep_armed = false;
        const auto alive    = _alive;
        (void) cleanup_idle_streams(std::chrono::steady_clock::now(), qb::http3::constants::STREAM_IDLE_TIMEOUT,
                                    qb::http3::constants::STREAM_INCOMPLETE_TIMEOUT);
        if (*alive && has_open_request_stream() && !_closing && !_close_asked)
            arm_stream_sweep();
    }

    /**
     * @brief Refuse ONE stream for a malformed message: reset it with `H3_MESSAGE_ERROR`, drop
     *        what the peer still has in flight on it, never hand the message to the owner.
     * @details RFC 9114 section 4.1.2 makes a malformed request or response a STREAM error. Two
     *          validators see every message. nghttp3's own runs first, inside
     *          `nghttp3_conn_read_stream2` -- pseudo-header order, presence and uniqueness,
     *          field-name syntax, the connection-specific fields, content-length arithmetic,
     *          `:status` -- and what it rejects comes back as a negative read: by the library's
     *          contract a CONNECTION error, after which only `nghttp3_conn_del` is legal, so
     *          `read_stream()` closes with the H3 code nghttp3 infers. This adapter's validator runs
     *          in the callbacks nghttp3 fires for what it accepted -- the field count, the
     *          field-value length limit (a name is capped by nghttp3's QPACK decoder first: 256 bytes, a
     *          Huffman code of 160), the request method, the trailer section's own rules -- and
     *          every one of those sites used to fail its callback, which fails the read exactly the
     *          same way: every exchange multiplexed on the connection went down with the malformed
     *          one, and behind a gateway that multiplexes several users onto one upstream
     *          connection, one user's malformed request failed the others' (Huly QB-234; the
     *          body-over-limit site moved first, QB-233). They refuse the stream: the peer sees a
     *          reset (a client's 502) and the connection keeps serving. The body held so far is
     *          released here; the rest of the state goes with the stream when the transport
     *          reports it closed.
     */
    void
    refuse_stream(std::uint64_t stream_id, stream_state &st) {
        st.refused = true;
        st.incoming_headers.release(); // a refused section is never read (Huly QB-1203)
        if (_role == role::server) {
            st.request.body().clear();
        } else {
            st.response.body().clear();
        }
        shutdown_stream_write(stream_id); // what waits here for room in QUIC does not follow the reset
        _owner.reset_http3_stream(_connection_id, stream_id, NGHTTP3_H3_MESSAGE_ERROR);
        shut_refused_read(stream_id);
    }

    /**
     * @brief Tell nghttp3 a refused stream reads nothing more: what still arrives on it -- the rest of a body, its end --
     *        is discarded, never judged. A `content-length` the end of such a stream contradicted was nghttp3's
     *        malformed message, a CONNECTION error after the stream had been refused or answered: every stream of the
     *        connection went with it (Huly QB-1204, the residual of QB-1197). What follows in the very read that refused
     *        the stream is still read -- a DATA frame, empty or not, or a reserved one, then the end, in one read: nghttp3
     *        (1.18.0) judges it, as it judges any stream it finds malformed.
     */
    void
    shut_refused_read(std::uint64_t stream_id) {
        // Its two documented failures -- NGHTTP3_ERR_NOMEM, NGHTTP3_ERR_QPACK_FATAL -- fail the nghttp3 callback that
        // refused the stream (guard_callback) and close the connection; nghttp3_err_is_fatal() misses QPACK_FATAL.
        // Defensive: drain() hands on every byte nghttp3 writes at once, so its decoder buffer does not fill here, and
        // an allocation failure alone gets this far. The Stream Cancellation it queues is the only decoder instruction a
        // refusal adds, one RFC 9204 §4.4.2 lets a decoder with a dynamic table capacity of 0 omit, and no Section
        // Acknowledgment can follow it: with that capacity 0, set in the constructor, no section has a Required Insert
        // Count (§4.4.1).
        if (nghttp3_conn_shutdown_stream_read(_conn, static_cast<int64_t>(stream_id)) != 0) [[unlikely]] {
            throw std::runtime_error("nghttp3_conn_shutdown_stream_read failed");
        }
    }

    /**
     * @brief Discard ONE response the client cannot process -- a field, a section or a body past its limits: reset its
     *        stream with `H3_REQUEST_CANCELLED`, what the response's request no longer needs (RFC 9114 §8.1), drop what
     *        still arrives on it, never hand the response to the owner. The response is not malformed: "A client can
     *        discard responses that it cannot process" (§4.2.2). A field or a section past the limits was refused with
     *        `H3_MESSAGE_ERROR`, the body cap already used `H3_REQUEST_CANCELLED` (Huly QB-1204).
     */
    void
    discard_response(std::uint64_t stream_id, stream_state &st, bool const body_limit = false) {
        st.refused            = true;
        st.refused_body_limit = body_limit;
        st.incoming_headers.release();
        st.response.body().clear();
        shutdown_stream_write(stream_id); // a request still leaving, as refuse_stream()'s
        _owner.reset_http3_stream(_connection_id, stream_id, NGHTTP3_H3_REQUEST_CANCELLED);
        shut_refused_read(stream_id);
    }

    /**
     * @brief Answer ONE request refused for a size limit on its own stream (Huly QB-168): a complete
     *        response -- @p status, no content -- then STOP_SENDING with `H3_NO_ERROR`, which asks the
     *        client to stop sending what is left of the request without an error (RFC 9114 §4.1.1). The
     *        same answer HTTP/1.1 and HTTP/2 give; it used to be a reset (`H3_REQUEST_CANCELLED`), a
     *        client's 502. The request is never handed to the owner and the connection keeps serving;
     *        what the peer still has in flight is dropped (`refused`). The response is drained by
     *        submit_response() before the read side stops. A response that cannot be submitted falls back
     *        to the reset.
     * @param stream_id The refused request stream (server role).
     * @param st        Its state.
     * @param status    The answer.
     */
    void
    answer_refused_request(std::uint64_t stream_id, stream_state &st, qb::http::Status status) {
        st.refused = true;
        st.request.body().clear();
        qb::http::Response response{status};
        response.stream_id = stream_id;
        bool submitted     = false;
        try {
            submitted = submit_response(stream_id, response);
        } catch (...) {
            // Its own memory, and nothing was submitted; or a send the transport refused, of an answer nghttp3 holds: the
            // drain that ends this read writes it. Thrown on, it failed nghttp3's read, and the connection (Huly QB-1284).
            submitted = st.body_submitted;
        }
        if (!submitted) {
            (void) cancel_response(stream_id);
        } else {
            try {
                _owner.stop_http3_stream(_connection_id, stream_id, NGHTTP3_H3_NO_ERROR);
            } catch (...) {
                LOG_HTTP_WARN("HTTP/3 connection: a request answered before its end could not be stopped; the rest of it is read and dropped");
            }
        }
        shut_refused_read(stream_id); // the reset too: an answer past the client's field-section bound falls back to it
    }

    /**
     * @brief Whether a `host` field of a request's header section over the request limits is well-formed beside the
     *        request's authority, judged when it arrives so that it need not be kept (Huly QB-1195): it names
     *        :authority -- as text without regard to case, as materialize_headers() compares one within the limits --
     *        or, without :authority, it is an authority qb::http::origin::is_request_authority() accepts. The
     *        pseudo-headers were read before it: they precede every regular field (RFC 9114 §4.3), as nghttp3
     *        enforces.
     */
    [[nodiscard]] static bool
    over_limit_host_names_the_authority(stream_state const &st, std::string_view host) noexcept {
        for (auto const &[name, value] : st.incoming_headers.storage) {
            if (name == ":authority") {
                return qb::http::utility::iequals(host, value);
            }
        }
        return qb::http::origin::is_request_authority(host);
    }

    /**
     * @brief The request limits a server's owner sets (`http3_request_limits()`, Huly QB-94), normalized -- each 0
     *        ("none") read as the largest size; `protocol_limits`' constants for a client, or an owner without
     *        the hook.
     */
    [[nodiscard]] qb::http::request_limits
    request_limits_in_force() const noexcept {
        if constexpr (requires { _owner.http3_request_limits(); }) { // asked as it is called: the hook need not be const
            if (_role == role::server)
                return _owner.http3_request_limits().normalized();
        }
        return qb::http::request_limits{}.normalized();
    }

    [[nodiscard]] static connection *
    self(void *conn_user_data) noexcept {
        return static_cast<native_anchor *>(conn_user_data)->self;
    }

    // nghttp3 invokes the callbacks below across a C ABI. A C++ exception that
    // escaped into libnghttp3 would be undefined behaviour — there is no
    // unwinding through C frames. Run each callback body under this guard so any
    // exception (allocation failure, a throwing user request/response handler, a
    // bad URI during header materialization, ...) becomes
    // NGHTTP3_ERR_CALLBACK_FAILURE, which nghttp3 turns into a clean
    // stream/connection failure instead of std::terminate. A refusal of
    // memory is kept apart: no fault of the peer's (refused_memory()).
    template <typename Fn>
    static auto
    guard_callback(void *conn_user_data, Fn &&fn) noexcept -> decltype(fn()) {
        try {
            return fn();
        } catch (std::bad_alloc const &) {
            self(conn_user_data)->_refused_memory = true;
            return static_cast<decltype(fn())>(NGHTTP3_ERR_CALLBACK_FAILURE);
        } catch (...) {
            return static_cast<decltype(fn())>(NGHTTP3_ERR_CALLBACK_FAILURE);
        }
    }

    static void
    rand_cb(uint8_t *dest, size_t destlen) {
        if (RAND_bytes(dest, static_cast<int>(destlen)) != 1) {
            // Entropy failure must never hand predictable bytes to the QUIC/HTTP3
            // crypto layer (connection IDs, nonces, ...). Fail closed instead of
            // silently zeroing, which would make those values attacker-predictable.
            LOG_HTTP_ERROR("HTTP/3 RAND_bytes failed; aborting to avoid predictable crypto material");
            std::abort();
        }
    }

    static nghttp3_ssize
    read_data_cb(nghttp3_conn *, int64_t stream_id, nghttp3_vec *vec, size_t veccnt, uint32_t *pflags, void *conn_user_data,
                 void *stream_user_data) {
        return guard_callback(conn_user_data, [&]() -> nghttp3_ssize {
            auto *me = self(conn_user_data);
            auto *state =
                stream_user_data ? static_cast<stream_state *>(stream_user_data) : &me->state_for(static_cast<std::uint64_t>(stream_id));
            if (state->streamed) {
                // A streamed response (Huly QB-86): what was written since the last call, whole -- the pump cuts it to the
                // room QUIC has for the stream --, EOF once the end was written and everything is handed out, WOULDBLOCK
                // when nothing is: the stream is then suspended until write_streamed_body() resumes it.
                auto      &body   = *state->streamed;
                const auto handed = body.hand_out(vec, veccnt);
                if (body.ended && body.all_handed_out()) {
                    *pflags = NGHTTP3_DATA_FLAG_EOF;
                    return static_cast<nghttp3_ssize>(handed);
                }
                me->_read_nothing = handed == 0;
                return handed == 0 ? NGHTTP3_ERR_WOULDBLOCK : static_cast<nghttp3_ssize>(handed);
            }
            if (state->tx_offset >= state->tx_body.size()) {
                *pflags = NGHTTP3_DATA_FLAG_EOF;
                return 0;
            }
            if (veccnt == 0) {
                return NGHTTP3_ERR_WOULDBLOCK;
            }
            vec[0].base      = reinterpret_cast<uint8_t *>(state->tx_body.data() + state->tx_offset);
            vec[0].len       = state->tx_body.size() - state->tx_offset;
            state->tx_offset = state->tx_body.size();
            *pflags          = NGHTTP3_DATA_FLAG_EOF;
            return 1;
        });
    }

    static int
    acked_stream_data_cb(nghttp3_conn *, int64_t stream_id, uint64_t datalen, void *conn_user_data, void *) {
        return guard_callback(conn_user_data, [&]() -> int {
            auto      *me  = self(conn_user_data);
            const auto sid = static_cast<std::uint64_t>(stream_id);
            // A streamed response's blocks the peer acknowledged whole are released (Huly QB-86): nothing nghttp3 handed
            // out points into them any more.
            if (auto *const st = me->_acked_state; st && st->id == sid && st->streamed)
                st->streamed->acknowledge(datalen);
            if constexpr (requires(Owner &owner, std::uint64_t connection_id, std::uint64_t s, std::uint64_t bytes) {
                              owner.on_http3_stream_acked(connection_id, s, bytes);
                          }) {
                me->_owner.on_http3_stream_acked(me->_connection_id, sid, datalen); // the server: a producer may resume
            } else {
                me->_owner.on_http3_stream_acked(sid, datalen);
            }
            return 0;
        });
    }

    static int
    stream_close_cb(nghttp3_conn *, int64_t stream_id, uint64_t app_error_code, void *conn_user_data, void *) {
        return guard_callback(conn_user_data, [&]() -> int {
            // Recorded, and nothing more (Huly QB-1284): nghttp3 deletes the stream after this callback and reads its
            // connection, so the owner -- which may end the connection, or run program code in a session it destroys -- is
            // told once nghttp3 has returned (settle_closes()), and the state goes then. Every close told under one call is
            // recorded, in the order told (nghttp3 1.12 to 1.19 tell one, the stream the call was given: the room is kept).
            self(conn_user_data)->_told_closes.push_back(told_close{static_cast<std::uint64_t>(stream_id), app_error_code});
            return 0;
        });
    }

    /// The limits of a message that begins: those in force. A server's owner may set its body limit apart
    /// (`max_http3_body_size()`), which counts then; one with neither hook sets none, the largest size.
    [[nodiscard]] qb::http::request_limits
    limits_of_a_message_begun() const {
        auto limits = request_limits_in_force();
        if constexpr (requires { _owner.max_http3_body_size(); })
            limits.max_body_size = or_no_limit(_owner.max_http3_body_size());
        else if constexpr (!requires { _owner.http3_request_limits(); })
            limits.max_body_size = or_no_limit(0);
        return limits;
    }
    [[nodiscard]] static constexpr std::size_t
    or_no_limit(std::size_t const limit) noexcept {
        return limit != 0 ? limit : std::numeric_limits<std::size_t>::max();
    }

    /// The body limit of the message on @p st, the largest size for none: a client's response limit, read now under the name
    /// its owner gives it, or the one the request began under.
    [[nodiscard]] std::size_t
    body_limit(stream_state const &st) const {
        if (_role == role::client) {
            if constexpr (requires { _owner.max_body_size(); })
                return or_no_limit(_owner.max_body_size());
            else if constexpr (requires { _owner.max_http3_body_size(); })
                return or_no_limit(_owner.max_http3_body_size());
            else
                return or_no_limit(0);
        }
        return st.limits.max_body_size;
    }

    static int
    recv_data_cb(nghttp3_conn *, int64_t stream_id, const uint8_t *data, size_t datalen, void *conn_user_data, void *) {
        return guard_callback(conn_user_data, [&]() -> int {
            auto *me = self(conn_user_data);
            auto &st = me->state_for(static_cast<std::uint64_t>(stream_id));
            if (st.refused) {
                // nghttp3 consumed these DATA bytes even though this stream is being
                // discarded. They are absent from read_stream2's returned byte count.
                me->_owner.extend_http3_stream_credit(me->_connection_id, static_cast<std::uint64_t>(stream_id), datalen);
                return 0; // reset already: the rest of what the peer had in flight is dropped
            }
            const auto current_size = me->_role == role::server ? st.request.body().size() : st.response.body().size();
            if (current_size + datalen > me->body_limit(st)) {
                // Refuse the STREAM, not the connection. This callback used to fail, which
                // fails nghttp3_conn_read_stream2, and read_stream() answers that by closing the
                // connection: every other exchange multiplexed on it went down with the
                // oversized one. And since nothing holds a CONNECTION_CLOSE back while the pacer
                // can hold the RESET_STREAM, the peer sometimes learned of the close first and
                // reported a lost connection (503) where the contract names a stream reset (502).
                // The rejected payload still consumed connection-level QUIC flow
                // control. Return its credit before answering or resetting the stream.
                me->_owner.extend_http3_stream_credit(me->_connection_id, static_cast<std::uint64_t>(stream_id), datalen);
                if (me->_role == role::server) {
                    // A request is answered, 413, as HTTP/1.1 and HTTP/2 answer it (Huly QB-168).
                    me->answer_refused_request(static_cast<std::uint64_t>(stream_id), st, qb::http::status::PAYLOAD_TOO_LARGE);
                    return 0;
                }
                me->discard_response(static_cast<std::uint64_t>(stream_id), st, true); // a body past the client's limit
                return 0;
            }
            if (me->_role == role::server) {
                st.request.body().raw().put(reinterpret_cast<const char *>(data), datalen);
            } else if (st.request.method() != qb::http::method::HEAD) {
                st.response.body().raw().put(reinterpret_cast<const char *>(data), datalen);
            }
            // nghttp3_conn_read_stream2 reports framing bytes, not DATA payloads.
            // This includes an ignored HEAD body: its bytes still consumed QUIC credit.
            me->_owner.extend_http3_stream_credit(me->_connection_id, static_cast<std::uint64_t>(stream_id), datalen);
            return 0;
        });
    }

    static int
    deferred_consume_cb(nghttp3_conn *, int64_t stream_id, size_t consumed, void *conn_user_data, void *) {
        return guard_callback(conn_user_data, [&]() -> int {
            auto *me = self(conn_user_data);
            me->_owner.extend_http3_stream_credit(me->_connection_id, static_cast<std::uint64_t>(stream_id), consumed);
            return 0;
        });
    }

    static int
    begin_headers_cb(nghttp3_conn *, int64_t stream_id, void *conn_user_data, void *) {
        return guard_callback(conn_user_data, [&]() -> int {
            auto *me          = self(conn_user_data);
            auto &st          = me->state_for(static_cast<std::uint64_t>(stream_id));
            st.limits         = me->limits_of_a_message_begun();
            st.response_begun = true; // a header section, interim or final: a response begun on a client's stream (QB-1284)
            st.incoming_headers.release();
            st.incoming_header_fields     = 0;
            st.fields_over_limits         = false;
            st.path_over_limit            = false;
            st.host_fields_over_limits    = 0;
            st.content_length_over_limits = std::nullopt;
            st.field_section_size         = 0;
            return 0;
        });
    }

    static int
    recv_header_cb(nghttp3_conn *, int64_t stream_id, int32_t, nghttp3_rcbuf *name, nghttp3_rcbuf *value, uint8_t, void *conn_user_data,
                   void *) {
        return guard_callback(conn_user_data, [&]() -> int {
            auto *me = self(conn_user_data);
            auto &st = me->state_for(static_cast<std::uint64_t>(stream_id));
            if (st.refused) {
                return 0; // the rest of a refused message is dropped
            }
            // Read in place: a field is copied once, when it is kept. Each was copied twice before it was judged, one
            // dropped past the limits included (Huly QB-1203).
            const auto             name_buf  = nghttp3_rcbuf_get_buf(name);
            const auto             value_buf = nghttp3_rcbuf_get_buf(value);
            const std::string_view header_name{reinterpret_cast<const char *>(name_buf.base), name_buf.len};
            const std::string_view header_value{reinterpret_cast<const char *>(value_buf.base), value_buf.len};
            if (!detail::is_valid_incoming_header_field(header_name, header_value)) {
                me->refuse_stream(static_cast<std::uint64_t>(stream_id), st); // a malformed field: this stream
                return 0;
            }
            // The field limits are of regular fields, as HTTP/1.1 and HTTP/2 apply them: pseudo-headers are the request
            // line, whose `:path` has the target's limit below.
            const auto &limits = st.limits;
            const bool  pseudo = header_name.front() == ':';
            // The section is bounded too: its size as RFC 9114 §4.2.2 counts it -- every field's name and value, and 32
            // bytes -- against the SETTINGS_MAX_FIELD_SECTION_SIZE the connection advertises, which nghttp3 does not
            // enforce (Huly QB-1196: 1.18.0 delivered sections of 72 KiB to 800 KiB past the 64 KiB then advertised). A
            // field past it is over the limits.
            st.field_section_size += header_name.size() + header_value.size() + detail::field_line_overhead;
            const bool section_over_limit = st.field_section_size > detail::max_field_section_size;
            if (!pseudo
                && (++st.incoming_header_fields > limits.max_headers_count || header_name.size() > limits.max_header_name_length
                    || header_value.size() > limits.max_header_value_length || section_over_limit)) [[unlikely]] {
                if (me->_role != role::server) {
                    me->discard_response(static_cast<std::uint64_t>(stream_id), st); // a response over the limits: this stream
                    return 0;
                }
                // A field over the limits is judged before it is dropped, by the rules that need no other field: a
                // connection-specific field of the header section (nghttp3 refuses them first), a field of the trailer
                // section a trailer section must not carry, refuse the stream as they do within the limits. They were
                // dropped unread and the request answered 431 (Huly QB-1197).
                if (st.main_headers_seen ? detail::is_forbidden_h3_trailer(header_name) : detail::is_forbidden_h3_header(header_name)) {
                    me->refuse_stream(static_cast<std::uint64_t>(stream_id), st);
                    return 0;
                }
                st.fields_over_limits = true; // a request: answered 431 at the end of its section (Huly QB-94)
                // A `host` of the header section names the authority, its `content-length` the body the request is
                // judged by: each is judged now, by what it needs -- :authority, read before any regular field, or the
                // authority rules; the number it declares -- and dropped, what materialize_headers() needs kept as a
                // count and a number. They were kept whole, up to nghttp3's 64 KiB a value (Huly QB-1195, QB-1197).
                if (!st.main_headers_seen) {
                    if (header_name == "host" && !me->over_limit_host_names_the_authority(st, header_value)) {
                        me->refuse_stream(static_cast<std::uint64_t>(stream_id), st); // malformed beside the limits
                        return 0;
                    }
                    if (header_name == "host") {
                        ++st.host_fields_over_limits;
                    } else if (header_name == "content-length") {
                        const auto declared = detail::parse_content_length(header_value);
                        if (!declared || (st.content_length_over_limits && *st.content_length_over_limits != *declared)) {
                            me->refuse_stream(static_cast<std::uint64_t>(stream_id), st);
                            return 0;
                        }
                        st.content_length_over_limits = declared;
                    }
                }
                return 0;
            }
            if (section_over_limit) [[unlikely]] {
                // A pseudo-header past it is read all the same and the section answered 431. Defensive: nghttp3 (1.18.0)
                // takes five at most, before any regular field, each value at 64 KiB, so none reaches 1 MiB (QB-1203).
                if (me->_role != role::server) {
                    me->discard_response(static_cast<std::uint64_t>(stream_id), st); // a response over the limits: this stream
                    return 0;
                }
                st.fields_over_limits = true;
            }
            if (header_name == ":path" && header_value.size() > limits.max_url_length) [[unlikely]] {
                st.path_over_limit = true; // answered 414 at the end of the section, once it is known well-formed
            }
            st.incoming_headers.add_received(std::string(header_name), std::string(header_value));
            return 0;
        });
    }

    static int
    end_headers_cb(nghttp3_conn *, int64_t stream_id, int fin, void *conn_user_data, void *) {
        return guard_callback(conn_user_data, [&]() -> int {
            auto *me = self(conn_user_data);
            auto &st = me->state_for(static_cast<std::uint64_t>(stream_id));
            if (st.refused) {
                return 0;
            }
            const bool well_formed = me->materialize_headers(static_cast<std::uint64_t>(stream_id), st);
            st.incoming_headers.release(); // read: its fields are the message's now (Huly QB-1203)
            if (!well_formed) {
                me->refuse_stream(static_cast<std::uint64_t>(stream_id), st); // malformed headers: this stream, not the connection
                return 0;
            }
            st.main_headers_seen = true;
            // A stream that ends with its header section carries no body: a `content-length` that declares one makes
            // the message malformed (RFC 9114 §4.1.2), whatever the limits -- it was judged at the end of the stream,
            // after the 414 or 431 below had answered it (Huly QB-1197). nghttp3 then closes the connection for it.
            if (fin && !me->content_length_matches(st)) {
                me->refuse_stream(static_cast<std::uint64_t>(stream_id), st);
                return 0;
            }
            if (me->_role == role::server && (st.path_over_limit || st.fields_over_limits)) [[unlikely]] {
                // A request over the server's limits is answered, as HTTP/1.1 and HTTP/2 answer it (Huly QB-94).
                me->answer_refused_request(static_cast<std::uint64_t>(stream_id), st,
                                           st.path_over_limit ? qb::http::status::URI_TOO_LONG
                                                              : qb::http::status::REQUEST_HEADER_FIELDS_TOO_LARGE);
                return 0;
            }
            // A request declaring a body over the server's cap is answered before a byte of it is read, as
            // HTTP/1.1 and HTTP/2 answer it (Huly QB-168).
            if (me->_role == role::server && st.expected_content_length && *st.expected_content_length > st.limits.max_body_size) {
                me->answer_refused_request(static_cast<std::uint64_t>(stream_id), st, qb::http::status::PAYLOAD_TOO_LARGE);
                return 0;
            }
            return 0;
        });
    }

    static int
    begin_trailers_cb(nghttp3_conn *, int64_t stream_id, void *conn_user_data, void *) {
        return guard_callback(conn_user_data, [&]() -> int {
            auto &st = self(conn_user_data)->state_for(static_cast<std::uint64_t>(stream_id));
            st.incoming_headers.release();
            st.incoming_header_fields = 0;
            st.fields_over_limits     = false;
            st.field_section_size     = 0;
            return 0;
        });
    }

    static int
    end_trailers_cb(nghttp3_conn *, int64_t stream_id, int, void *conn_user_data, void *) {
        return guard_callback(conn_user_data, [&]() -> int {
            auto *me = self(conn_user_data);
            auto &st = me->state_for(static_cast<std::uint64_t>(stream_id));
            if (st.refused) {
                return 0;
            }
            const bool well_formed = me->materialize_trailers(st);
            st.incoming_headers.release(); // read (Huly QB-1203)
            if (!well_formed) {
                me->refuse_stream(static_cast<std::uint64_t>(stream_id), st); // malformed trailers: this stream, not the connection
                return 0;
            }
            // A trailer section ends the message: its body is whole, and a `content-length` it contradicts makes it
            // malformed (RFC 9114 §4.1.2) before the limits answer it -- it was judged at the end of the stream, after
            // the 431 below (Huly QB-1197). nghttp3 then closes the connection for it.
            if (!me->content_length_matches(st)) {
                me->refuse_stream(static_cast<std::uint64_t>(stream_id), st);
                return 0;
            }
            if (me->_role == role::server && st.fields_over_limits) [[unlikely]] {
                me->answer_refused_request(static_cast<std::uint64_t>(stream_id), st, qb::http::status::REQUEST_HEADER_FIELDS_TOO_LARGE);
                return 0;
            }
            return 0;
        });
    }

    static int
    end_stream_cb(nghttp3_conn *, int64_t stream_id, void *conn_user_data, void *) {
        return guard_callback(conn_user_data, [&]() -> int {
            auto      *me    = self(conn_user_data);
            auto      &st    = me->state_for(static_cast<std::uint64_t>(stream_id));
            const auto id    = static_cast<std::uint64_t>(stream_id);
            st.request_ended = true;
            if (st.refused) {
                return 0; // a refused message is never handed to the owner
            }
            if (!me->content_length_matches(st)) {
                me->refuse_stream(id, st); // the body does not match content-length: this stream, not the connection
                return 0;
            }
            if (me->_role == role::client && !st.response_headers_seen) {
                // Only an informational response came: no response to hand over (nghttp3 1.18.0 closes the connection
                // for this shape first; this module's own guard since its 1xx sections are dropped, Huly QB-1196).
                me->refuse_stream(id, st);
                return 0;
            }
            if (me->_role == role::server) {
                st.request.stream_id = id;
                if constexpr (requires(Owner &owner, std::uint64_t cid, std::uint64_t sid, qb::http::Request req) {
                                  owner.on_http3_request(cid, sid, std::move(req));
                              }) {
                    me->_owner.on_http3_request(me->_connection_id, id, std::move(st.request));
                }
            } else {
                st.response.stream_id = id;
                if constexpr (requires(Owner &owner, std::uint64_t sid, qb::http::Response res) {
                                  owner.on_http3_response(sid, std::move(res));
                              }) {
                    me->_owner.on_http3_response(id, std::move(st.response));
                }
            }
            return 0;
        });
    }

    // nghttp3's own decision: "the library asks application to send STOP_SENDING" / "to reset stream" (nghttp3.h, the
    // two callbacks' documentation) -- a stream it found malformed, H3_MESSAGE_ERROR. On a client's stream that is this
    // side's refusal of the response, as refuse_stream()'s: marked refused, the request fails `protocol`; read as the
    // server's reset, it failed `stream_reset` (Huly QB-1284). Which reads of nghttp3 make these calls is read from its
    // header alone: its source is not on the host this was written on. A server's stream is left as it was.
    void
    refused_by_the_library(std::uint64_t const stream_id) {
        const auto it = _streams.find(stream_id);
        if (_role == role::client && it != _streams.end() && it->second && !it->second->refused) {
            it->second->refused            = true;
            it->second->refused_body_limit = false;
        }
    }

    static int
    stop_sending_cb(nghttp3_conn *, int64_t stream_id, uint64_t app_error_code, void *conn_user_data, void *) {
        return guard_callback(conn_user_data, [&]() -> int {
            auto *me = self(conn_user_data);
            me->refused_by_the_library(static_cast<std::uint64_t>(stream_id));
            me->_owner.stop_http3_stream(me->_connection_id, static_cast<std::uint64_t>(stream_id), app_error_code);
            return 0;
        });
    }

    static int
    reset_stream_cb(nghttp3_conn *, int64_t stream_id, uint64_t app_error_code, void *conn_user_data, void *) {
        return guard_callback(conn_user_data, [&]() -> int {
            auto *me = self(conn_user_data);
            me->refused_by_the_library(static_cast<std::uint64_t>(stream_id));
            me->_owner.reset_http3_stream(me->_connection_id, static_cast<std::uint64_t>(stream_id), app_error_code);
            return 0;
        });
    }

    // The peer's SETTINGS (RFC 9114 §7.2.4): its SETTINGS_MAX_FIELD_SECTION_SIZE bounds the sections sent to it (Huly
    // QB-1204). Read by `recv_settings2` from nghttp3 1.14, by `recv_settings` -- deprecated since -- below (QB-1242).
    static int
    recv_settings_cb(nghttp3_conn *, const auto *settings, void *conn_user_data) {
        return guard_callback(conn_user_data, [&]() -> int {
            self(conn_user_data)->_peer_max_field_section_size = settings->max_field_section_size;
            return 0;
        });
    }

    static int
    shutdown_cb(nghttp3_conn *, int64_t id, void *conn_user_data) {
        return guard_callback(conn_user_data, [&]() -> int {
            auto *me = self(conn_user_data);
            if constexpr (requires(Owner &owner, std::uint64_t connection_id, std::uint64_t last_id) {
                              owner.on_http3_shutdown(connection_id, last_id);
                          }) {
                me->_owner.on_http3_shutdown(me->_connection_id, static_cast<std::uint64_t>(id));
            }
            return 0;
        });
    }

    bool
    materialize_headers(std::uint64_t stream_id, stream_state &st) {
        if (!detail::pseudo_headers_before_regular_headers(st.incoming_headers)) {
            return false;
        }

        std::optional<std::string>   method;
        std::optional<std::string>   scheme;
        std::optional<std::string>   authority;
        std::optional<std::string>   path;
        std::optional<int>           status;
        std::optional<std::uint64_t> content_length = st.content_length_over_limits; // one over the limits, parsed

        // The section's fields move into the message, and the section is released once read (end_headers_cb): the
        // values were copied, and the section kept beside them until the stream closed -- two copies a stream, in the
        // section bound (Huly QB-1203). Its nva views are never read for a received section.
        for (auto &[name, value] : st.incoming_headers.storage) {
            if (name == ":method") {
                if (method || _role != role::server) {
                    return false;
                }
                method = std::move(value);
            } else if (name == ":scheme") {
                if (scheme || _role != role::server) {
                    return false;
                }
                scheme = std::move(value);
            } else if (name == ":authority") {
                if (authority || _role != role::server) {
                    return false;
                }
                authority = std::move(value);
            } else if (name == ":path") {
                if (path || _role != role::server) {
                    return false;
                }
                path = std::move(value);
            } else if (name == ":status") {
                if (status || _role != role::client) {
                    return false;
                }
                int         parsed_status = 0;
                auto const *begin         = value.data();
                auto const *end           = value.data() + value.size();
                auto [ptr, ec]            = std::from_chars(begin, end, parsed_status);
                if (ec != std::errc{} || ptr != end || parsed_status < 100 || parsed_status > 999) {
                    return false;
                }
                status = parsed_status;
            } else if (!name.empty() && name.front() == ':') {
                return false;
            } else if (name == "content-length") {
                auto parsed = detail::parse_content_length(value);
                if (!parsed || (content_length && *content_length != *parsed)) {
                    return false;
                }
                content_length = *parsed;
                if (_role == role::server) {
                    st.request.add_header(std::move(name), std::move(value));
                } else {
                    st.response.add_header(std::move(name), std::move(value));
                }
            } else {
                // `te` is a request's field, as `trailers` alone (RFC 9114 §4.2): a response carrying one is malformed,
                // and "Clients MUST NOT accept a malformed response" (§4.1.2). nghttp3 (1.18.0) delivered it, and so did
                // this client; the HTTP/2 client refuses it (Huly QB-1204).
                if (detail::is_forbidden_h3_header(name) || (_role == role::client && name == "te")) {
                    return false;
                }
                if (_role == role::server) {
                    st.request.add_header(std::move(name), std::move(value));
                } else {
                    st.response.add_header(std::move(name), std::move(value));
                }
            }
        }
        st.expected_content_length = content_length;

        if (_role == role::server) {
            if (!detail::has_required_request_pseudo_headers(method, scheme, authority, path)) {
                return false;
            }
            auto parsed_method = qb::http::Method(method.value_or("GET"));
            if (parsed_method == qb::http::method::UNINITIALIZED) {
                return false;
            }
            // CONNECT names a tunnel by :authority alone (RFC 9114 §4.4), and this server opens none: one without
            // :scheme and :path is refused above, nghttp3 refuses `CONNECT` with them -- but not `connect`, which the
            // method table reads as CONNECT in any case and which reached the router as a CONNECT on an ordinary path
            // (Huly QB-1177). HTTP/2 refuses both shapes alike; HTTP/1.1 routes an authority-form CONNECT.
            if (parsed_method == qb::http::method::CONNECT) [[unlikely]] {
                return false;
            }
            // A `host` field names the authority too: one, and :authority's (RFC 9114 §4.3.1). Read otherwise,
            // `header("Host")` was a second authority the client chose. Without :authority, it is the request's
            // authority: one of the two, or no URI is composed, whatever the scheme (Huly QB-1195). The fields over
            // the limits count; each was judged when it arrived (over_limit_host_names_the_authority) and dropped.
            auto const host = st.request.headers().find("host");
            if (!detail::has_one_request_authority(authority.has_value(), host != st.request.headers().end() ? host->second.size() : 0,
                                                   st.host_fields_over_limits)) {
                return false;
            }
            if (authority && host != st.request.headers().end() && !qb::http::utility::iequals(host->second.front(), *authority)) {
                return false;
            }
            // The URI the three fields name, its authority the request's: a :path that is no absolute path, a
            // userinfo or a text the URI parser refuses is a malformed request (Huly QB-1177), a `host` that names
            // the authority read as :authority is (QB-1195). A `host` over the limits that stands for :authority was
            // judged an authority when it arrived: the URI composed to judge :scheme and :path takes a stand-in, and
            // the request is answered 431, never routed.
            std::string_view const request_authority = authority                            ? std::string_view{*authority}
                                                       : host != st.request.headers().end() ? std::string_view{host->second.front()}
                                                                                            : detail::judged_authority_stand_in;
            auto uri = qb::http::origin::request_uri(*scheme, request_authority, *path, parsed_method == qb::http::method::OPTIONS);
            if (!uri) {
                return false;
            }
            st.method                = parsed_method;
            st.request.method()      = parsed_method;
            st.request.uri()         = std::move(*uri);
            st.request.major_version = 3;
            st.request.minor_version = 0;
            st.request.stream_id     = stream_id;
        } else {
            if (!status) {
                return false;
            }
            if (*status < 200) {
                // An informational response (1xx) is not the response: its fields go with it. They were added to the
                // final response's, so that interim sections, each within the section bound, grew it without one
                // (Huly QB-1196), and a 103's `link` read as the 200's.
                st.response                = qb::http::Response{};
                st.expected_content_length = std::nullopt;
                return true;
            }
            st.response.status()      = *status;
            st.response.major_version = 3;
            st.response.minor_version = 0;
            st.response.stream_id     = stream_id;
            st.response_headers_seen  = true;
        }
        return true;
    }

    bool
    materialize_trailers(stream_state &st) {
        if (!st.main_headers_seen || (_role == role::client && !st.response_headers_seen)) {
            return false; // a trailer section after a 1xx alone ends no response (Huly QB-1196)
        }
        for (auto const &[name, value] : st.incoming_headers.storage) {
            if (detail::is_forbidden_h3_trailer(name)) {
                return false;
            }
        }
        // To the message's trailers(), and its header fields for 3.x (Huly QB-1073).
        for (auto const &[name, value] : st.incoming_headers.storage) {
            if (_role == role::server) {
                qb::http::detail::store_received_trailer(st.request, name, value);
            } else {
                qb::http::detail::store_received_trailer(st.response, name, value);
            }
        }
        return true;
    }

    [[nodiscard]] bool
    content_length_matches(stream_state const &st) const noexcept {
        if (!st.expected_content_length) {
            return true;
        }
        if (_role == role::client && st.request.method() == qb::http::method::HEAD) {
            return true;
        }
        if (_role == role::client) {
            const auto status_code = st.response.status().code();
            if ((status_code >= 100 && status_code < 200) || status_code == 204 || status_code == 304) {
                return true;
            }
        }
        const auto actual = _role == role::server ? st.request.body().size() : st.response.body().size();
        return actual == *st.expected_content_length;
    }

    [[nodiscard]] static nghttp3_callbacks
    callbacks() noexcept {
        nghttp3_callbacks cb{};
        cb.acked_stream_data = acked_stream_data_cb;
        cb.stream_close      = stream_close_cb;
        cb.recv_data         = recv_data_cb;
        cb.deferred_consume  = deferred_consume_cb;
        cb.begin_headers     = begin_headers_cb;
        cb.recv_header       = recv_header_cb;
        cb.end_headers       = end_headers_cb;
        cb.begin_trailers    = begin_trailers_cb;
        cb.recv_trailer      = recv_header_cb;
        cb.end_trailers      = end_trailers_cb;
        cb.stop_sending      = stop_sending_cb;
        cb.end_stream        = end_stream_cb;
        cb.reset_stream      = reset_stream_cb;
        cb.shutdown          = shutdown_cb;
#if NGHTTP3_VERSION_NUM >= 0x010e00 // `recv_settings2` (1.14): "New settings will not be notified" to `recv_settings`
        cb.recv_settings2 = recv_settings_cb;
        [[maybe_unused]] int (*const settings_floor_cb)(nghttp3_conn *, const nghttp3_settings *, void *){recv_settings_cb};
#else // the module's floor, 1.12, whose instantiation the line above type-checks on every build (Huly QB-1242)
        cb.recv_settings = recv_settings_cb;
#endif
        cb.rand = rand_cb;
        return cb;
    }

public:
    /**
     * @brief Create the HTTP/3 connection and its underlying @c nghttp3_conn.
     * @param owner         Transport that owns this connection (stored by reference).
     * @param connection_id Identifier passed back on every owner callback.
     * @param r             Client or server role.
     * @throws std::runtime_error if the nghttp3 connection cannot be created.
     */
    connection(Owner &owner, std::uint64_t connection_id, role r)
        : _owner(owner)
        , _role(r)
        , _connection_id(connection_id)
        , _ledger(transport_settings(owner)) {
        // The decoder's dynamic table capacity stays nghttp3's default, 0 (pinned below), and a stream's close relies on it
        // too: no stream ever waits for its header section to become decodable, so nghttp3 holds no byte of a stream it
        // deletes, and deferred_consume_cb never runs under a close (Huly QB-1284).
        nghttp3_settings settings;
        nghttp3_settings_default(&settings);
        settings.qpack_blocked_streams     = 32;
        settings.qpack_max_dtable_capacity = 0;                              // nghttp3's default, pinned: shut_refused_read() relies on it
        settings.max_field_section_size    = detail::max_field_section_size; // enforced by recv_header_cb, not nghttp3

        const auto cb = callbacks();
        const auto rv = _role == role::server ? nghttp3_conn_server_new(&_conn, &cb, &settings, nghttp3_mem_default(), _anchor.get())
                                              : nghttp3_conn_client_new(&_conn, &cb, &settings, nghttp3_mem_default(), _anchor.get());
        if (rv != 0) {
            throw std::runtime_error("nghttp3_conn_new failed");
        }
    }

    /// @brief Destroy the connection, releasing the underlying @c nghttp3_conn.
    ~connection() {
        if (_alive)
            *_alive = false; // wake any drain() still on the stack so it bails out
        nghttp3_conn_del(_conn);
    }

    connection(connection const &)            = delete;
    connection &operator=(connection const &) = delete;

    /**
     * @brief Move-construct, transferring the nghttp3 connection and all of its state: nghttp3's callbacks reach the
     *        destination (its native identity re-pointed), which keeps the stream state, the bound local streams -- the
     *        control stream, its bytes sent and acknowledged among them (Huly QB-1242: lost) --, what QUIC holds of its
     *        output, the streams held back, a started shutdown, any close still parked, the count of the client's
     *        cancellations and a close asked (Huly QB-1288). The source is left empty -- @c ok() is false -- and may be
     *        destroyed at once.
     * @pre No nghttp3 call of @p rhs is on the stack: it is moved between events, never from one of its own callbacks.
     * @param rhs Source connection.
     */
    connection(connection &&rhs) noexcept
        : _owner(rhs._owner)
        , _role(rhs._role)
        , _connection_id(rhs._connection_id)
        , _conn(std::exchange(rhs._conn, nullptr))
        , _streams(std::move(rhs._streams))
        , _local_streams_bound(std::exchange(rhs._local_streams_bound, false))
        , _shutdown_started(std::exchange(rhs._shutdown_started, false))
        , _local_streams_refused(std::exchange(rhs._local_streams_refused, false))
        , _control_stream_id(rhs._control_stream_id)
        , _control_bytes_sent(rhs._control_bytes_sent)
        , _control_bytes_acked(rhs._control_bytes_acked)
        , _control_owed(rhs._control_owed)
        , _qpack_encoder_stream_id(rhs._qpack_encoder_stream_id)
        , _qpack_decoder_stream_id(rhs._qpack_decoder_stream_id)
        , _critical_close_told(rhs._critical_close_told)
        , _cancellations(rhs._cancellations)
        , _close_asked(rhs._close_asked)
        , _peer_max_field_section_size(rhs._peer_max_field_section_size)
        , _alive(std::move(rhs._alive))
        , _engine_depth(std::exchange(rhs._engine_depth, 0))
        , _parked_closes(std::move(rhs._parked_closes))
        , _anchor(std::move(rhs._anchor))
        , _ledger(rhs._ledger)
        , _local_streams(rhs._local_streams)
        , _local_held_back(std::exchange(rhs._local_held_back, false))
        , _waiting_first(std::exchange(rhs._waiting_first, nullptr))
        , _waiting_last(std::exchange(rhs._waiting_last, nullptr))
        , _drained_first(std::exchange(rhs._drained_first, nullptr))
        , _drained_last(std::exchange(rhs._drained_last, nullptr))
        , _resumed_by_a_close(std::exchange(rhs._resumed_by_a_close, false))
        , _schedule_error(std::exchange(rhs._schedule_error, 0))
        , _output_refused(rhs._output_refused)
        , _reset_refused(rhs._reset_refused)
        , _refused_memory(rhs._refused_memory)
        , _output_left(std::exchange(rhs._output_left, false))
        , _turn_asked(std::exchange(rhs._turn_asked, false))
        , _open_request_streams(std::exchange(rhs._open_request_streams, 0))
        , _closing(std::exchange(rhs._closing, false))
        , _stream_sweep(std::move(rhs._stream_sweep))
        , _stream_sweep_armed(std::exchange(rhs._stream_sweep_armed, false))
        , _swept_held(std::exchange(rhs._swept_held, 0)) {
        if (_anchor) {
            _anchor->self = this;
        }
    }

    /**
     * @brief Whether the underlying nghttp3 connection is live.
     * @return @c true unless the connection has been moved-from.
     */
    [[nodiscard]] bool
    ok() const noexcept {
        return _conn != nullptr;
    }

    /**
     * @brief Open and bind the HTTP/3 control and QPACK encoder/decoder streams, and write them first. Idempotent: a no-op
     *        once the local streams are bound.
     * @details This endpoint's own streams, three unidirectional ones, which the peer's transport parameters MUST allow
     *          (RFC 9114 §6.2). One fact: the engine is bound (bound()) only when everything here succeeded -- the three
     *          opens, nghttp3's two binds, and the first drain of what they carry. A bind that fails anywhere -- the
     *          transport refuses an open, nghttp3 refuses a bind, the first drain throws, an allocation -- is final: the
     *          engine is not bound, a later call opens nothing and answers @c false, and the streams already opened are
     *          not built on. bind_own_streams() is how a connection's start asks it (Huly QB-1287).
     * @return @c true once bound (or if already bound); @c false when nghttp3 refused a bind, or a bind failed before.
     * @throws What the transport's open throws -- its refusal of a stream, an allocation --, and what the first drain
     *         throws: the engine is then not bound, and refused.
     */
    bool
    bind_local_streams() {
        if (_local_streams_bound) {
            return true;
        }
        if (std::exchange(_local_streams_refused, true)) {
            _bind_step = nullptr;
            return false; // a bind failed before: the streams it opened are not built on (cleared below on success)
        }
        _bind_step               = "opening the control stream";
        const auto control       = _owner.open_http3_unidirectional_stream(_connection_id);
        _bind_step               = "opening the QPACK encoder stream";
        const auto qpack_encoder = _owner.open_http3_unidirectional_stream(_connection_id);
        _bind_step               = "opening the QPACK decoder stream";
        const auto qpack_decoder = _owner.open_http3_unidirectional_stream(_connection_id);
        _local_streams           = {local_stream{control, {}}, local_stream{qpack_encoder, {}}, local_stream{qpack_decoder, {}}};
        _bind_step               = "nghttp3's bind of the control stream";
        if ((_bind_refused_with = nghttp3_conn_bind_control_stream(_conn, static_cast<int64_t>(control))) != 0)
            return false;
        _bind_step = "nghttp3's bind of the QPACK streams";
        if ((_bind_refused_with =
                 nghttp3_conn_bind_qpack_streams(_conn, static_cast<int64_t>(qpack_encoder), static_cast<int64_t>(qpack_decoder)))
            != 0)
            return false;
        _control_stream_id       = control; // first: the drain counts the control stream's bytes (went())
        _qpack_encoder_stream_id = qpack_encoder;
        _qpack_decoder_stream_id = qpack_decoder;
        _bind_step               = "the first write of the three streams";
        drain();
        _bind_step             = nullptr;
        _local_streams_refused = false;
        _local_streams_bound   = true;
        return true;
    }

    /// What a connection's start made of this side's own streams (bind_own_streams(), Huly QB-1287).
    struct own_streams_outcome {
        /// 0: bound. H3_GENERAL_PROTOCOL_ERROR: the peer allows fewer than three unidirectional streams, established
        /// before anything was opened. H3_INTERNAL_ERROR: any other failure -- nothing establishes it as the peer's.
        std::uint64_t      close_code = 0;
        std::string        cause;  ///< what failed, for a log line and the client's failure: empty when bound, or without the memory to say it
        std::exception_ptr thrown; ///< what the bind threw, when it threw

        [[nodiscard]] bool
        bound() const noexcept {
            return close_code == 0;
        }
    };

    /**
     * @brief This side's own streams at a connection's start, by the one table both roles ask (Huly QB-1287).
     * @details @p credit is the peer's credit of unidirectional streams as the transport tells it at the start, before
     *          anything is opened (`unidirectional_streams_left()`; no value: the transport does not tell it).
     *          - A credit of 1 or 2 is the peer's violation of RFC 9114 §6.2, established: H3_GENERAL_PROTOCOL_ERROR
     *            (§8.1: the requirement names no code of its own), and nothing is opened. qb-io's native backend reads
     *            0, never 1 or 2, for a connection that is not up (its `local_streams_left()`, and the endpoint's
     *            `streams_left()`): a 1 or a 2 is the peer's transport parameter.
     *          - A credit of 0, of three or more, or none told: the streams are opened and bound (bind_local_streams()).
     *            A 0 establishes nothing: it is also what qb-io reads for a connection whose close was read before its
     *            start was dispatched -- a connection with no child left -- and such a connection may or may not refuse
     *            an open. So any failure of the bind there is H3_INTERNAL_ERROR -- for a backend that tells no credit,
     *            or tells 0, a peer that allows fewer than three is closed so too -- and the cause says what failed.
     * @param credit The peer's credit of unidirectional streams; none: the transport does not tell it.
     * @return The outcome: bound, or the code the caller closes the connection with and what failed.
     */
    [[nodiscard]] own_streams_outcome
    bind_own_streams(std::optional<std::uint64_t> const credit) noexcept {
        using qb::http::detail::reason_text; // what there is no memory for is left out of the cause: the outcome is told all the same
        if (credit && (*credit == 1 || *credit == 2)) {
            return {
                NGHTTP3_H3_GENERAL_PROTOCOL_ERROR,
                reason_text("the peer allows ", qb::http::detail::digits(*credit),
                            " unidirectional stream(s); RFC 9114 section 6.2 requires three"),
                nullptr
            };
        }
        try {
            if (bind_local_streams()) {
                return {};
            }
            return {
                NGHTTP3_H3_INTERNAL_ERROR,
                _bind_step ? reason_text(_bind_step, ": ", nghttp3_strerror(_bind_refused_with)) : reason_text("a bind that failed before"),
                nullptr
            };
        } catch (std::exception const &failure) {
            return {
                NGHTTP3_H3_INTERNAL_ERROR, reason_text(_bind_step ? _bind_step : "the bind", ": ", failure.what()), std::current_exception()
            };
        } catch (...) {
            return {
                NGHTTP3_H3_INTERNAL_ERROR, reason_text(_bind_step ? _bind_step : "the bind", ": an unknown exception"), std::current_exception()
            };
        }
    }

    /// Whether this endpoint's own streams -- the control stream and the QPACK encoder and decoder streams -- are bound:
    /// asked first by every submission into nghttp3 -- a request, a response, a streamed response's head, a GOAWAY --,
    /// which an engine without them refuses (@c false): nghttp3 requires the QPACK encoder stream for a request and for a
    /// response (Huly QB-1287). Once bound, bound for the connection's life.
    [[nodiscard]] bool
    bound() const noexcept {
        return _local_streams_bound;
    }

    /**
     * @brief Feed inbound QUIC stream bytes into the HTTP/3 engine.
     * @param stream_id QUIC stream the bytes arrived on.
     * @param data      Received bytes.
     * @param fin       Whether this completes the stream (QUIC FIN).
     * @return @c true on success; @c false after a protocol read error (which
     *         also closes the connection via the owner). On success the consumed
     *         byte count is returned to the owner as flow-control credit and any
     *         resulting output is drained.
     */
    bool
    read_stream(std::uint64_t stream_id, std::string_view data, bool fin) {
        try {
            (void) state_for(stream_id);
        } catch (std::bad_alloc const &) {
            return read_failed(NGHTTP3_ERR_NOMEM); // these bytes come once: unread, the stream would stop there for ever
        }
        // Hold the alive flag across the read. nghttp3_conn_read_stream2 runs owner callbacks (on_http3_response /
        // on_http3_request) that can synchronously trigger a send large enough to overflow the QUIC TX cap, which makes
        // the backend queue a connection close and reentrantly tear this connection down (nghttp3_conn_del + `*_alive =
        // false` in ~connection). The owner defers that teardown while a read is on the stack (the read-depth guards in
        // Client::dispatch(stream_data) and server::after_dispatch_events): these checks are the backstop, so we never
        // touch freed _conn/this. A close nghttp3 told under the read is settled once it has returned.
        const auto         alive = _alive;
        const engine_scope scope(*this);
        auto rv = nghttp3_conn_read_stream2(_conn, static_cast<int64_t>(stream_id), reinterpret_cast<const uint8_t *>(data.data()), data.size(),
                                            fin ? 1 : 0, now_ts());
        if (*alive && !_told_closes.empty())
            settle_closes(nullptr);
        if (!*alive)
            return false; // connection destroyed mid-read; _conn and *this are gone
        if (rv < 0)
            return read_failed(static_cast<int>(rv));
        _owner.extend_http3_stream_credit(_connection_id, stream_id, static_cast<std::uint64_t>(rv));
        if (!*alive)
            return false;
        drain_after_an_event(alive);
        return true;
    }

    /**
     * @brief Acknowledge that the peer received @p bytes of stream output: QUIC holds that much less, and what the pump
     *        held back for want of room is written again (Huly QB-1284).
     * @param stream_id Stream whose output was acknowledged.
     * @param bytes     Number of newly acknowledged bytes (a zero count is a no-op).
     */
    void
    add_ack_offset(std::uint64_t stream_id, std::uint64_t bytes) {
        if (bytes == 0)
            return;
        if (stream_id == _sending) [[unlikely]] {
            _acked_under_send += bytes; // told under the very send: nghttp3 hears it once it knows these bytes went
            return;
        }
        if ((stream_id & 0x3u) != 0) [[unlikely]] {
            local_stream_acked(stream_id, bytes);
            return;
        }
        const auto  it = _streams.find(stream_id);
        auto *const st = it == _streams.end() ? nullptr : it->second.get();
        if (st)
            _ledger.acknowledge(st->output, bytes);
        _acked_state = st;
        (void) nghttp3_conn_add_ack_offset(_conn, static_cast<int64_t>(stream_id), bytes);
        _acked_state = nullptr;
        if (resume_output(st) || _output_left)
            drain_after_an_event(std::shared_ptr<bool>{_alive});
    }

    /**
     * @brief Whether the peer has acknowledged every byte of the control stream -- among them the GOAWAYs (Huly QB-91),
     *        one the transport refused, or that a drain under way has yet to write, included (Huly QB-1284).
     *
     * A connection that closes with a GOAWAY just sent waits for this: CONNECTION_CLOSE overtakes the stream
     * data QUIC still holds and is never retransmitted, so closing earlier can leave the client without the
     * GOAWAY that tells it which requests were never processed. The stream's credit never holds a GOAWAY back:
     * it carries a few dozen bytes for the connection's whole life.
     */
    [[nodiscard]] bool
    control_stream_acknowledged() const noexcept {
        return !_control_owed && _control_bytes_acked >= _control_bytes_sent;
    }

    /// The peer acknowledged bytes of the control stream or of a QPACK stream: out of line, the ACK of a request stream does
    /// not pay for it. An id of none of the three -- a stream the owner writes on itself -- changes nothing here.
    QB_NOINLINE void
    local_stream_acked(std::uint64_t stream_id, std::uint64_t bytes) {
        for (auto &local : _local_streams) {
            if (local.id == stream_id)
                _ledger.acknowledge(local.output, bytes);
        }
        const auto alive = _alive;
        (void) nghttp3_conn_add_ack_offset(_conn, static_cast<int64_t>(stream_id), bytes);
        if (resume_output(nullptr) || _output_left)
            drain_after_an_event(alive);
        if (*alive && stream_id == _control_stream_id)
            control_stream_acked(bytes);
    }

    /**
     * @brief The peer acknowledged control-stream bytes -- a GOAWAY among them, maybe (Huly QB-91).
     *
     * Counts them, once the connection is shutting down tells the owner through its optional
     * @c on_http3_control_stream_acked hook: the close may have been waiting for exactly this. The hook may destroy this
     * connection, so nothing follows it.
     * @param bytes The newly acknowledged bytes (not zero).
     */
    void
    control_stream_acked(std::uint64_t bytes) {
        _control_bytes_acked += bytes;
        if constexpr (requires(Owner &owner, std::uint64_t connection_id) { owner.on_http3_control_stream_acked(connection_id); }) {
            if (_shutdown_started)
                _owner.on_http3_control_stream_acked(_connection_id);
        }
    }

    /**
     * @brief How this side ended @p stream_id, while its state lives -- before close_stream(): nothing for a stream this
     *        side did not refuse; true for a body past the owner's limit, false for any other refusal (refuse_stream(),
     *        discard_response()). The client tells its own reset from the peer's by it (Huly QB-1284).
     */
    [[nodiscard]] std::optional<bool>
    refused_by_this_side(std::uint64_t stream_id) const noexcept {
        const auto it = _streams.find(stream_id);
        if (it == _streams.end() || !it->second || !it->second->refused)
            return std::nullopt;
        return it->second->refused_body_limit;
    }

    /// @brief Whether a response had begun on the client's stream @p stream_id -- a header section, interim or final,
    ///        arrived on it (DATA cannot come before one: nghttp3 refuses it): a GOAWAY that places it above its
    ///        identifier then comes from a server that contradicts itself (Huly QB-1284).
    [[nodiscard]] bool
    response_begun(std::uint64_t stream_id) const noexcept {
        const auto it = _streams.find(stream_id);
        return it != _streams.end() && it->second && it->second->response_begun;
    }

    /**
     * @brief Tell the HTTP/3 engine that the QUIC stream has closed.
     *
     * nghttp3 has no view of the transport: it frees a stream, and fires its @c stream_close
     * callback, only when it is told. Without this call the state kept beside each stream — the
     * request, the response and the body copy nghttp3 reads from — lives as long as the
     * connection, and ::is_drained can never report a served connection drained.
     *
     * Safe to call from a transport event delivered while an engine call is on the stack: the
     * close is then parked and replayed when that call unwinds.
     *
     * @param stream_id      QUIC stream that closed.
     * @param app_error_code Application error code the stream closed with (0 when it finished).
     */
    void
    close_stream(std::uint64_t stream_id, std::uint64_t app_error_code) {
        if (!_conn) {
            return;
        }
        if (_engine_depth > 0) {
            _parked_closes.emplace_back(stream_id, app_error_code);
            return;
        }
        const auto alive = _alive;
        do_close_stream(stream_id, app_error_code);
        pump_after_a_close(alive);
    }

    /// Whether our half of `stream_id` has all it will carry: a response submitted whole, or a streamed one whose end was
    /// written, neither given up. Its bytes may still wait here for room in QUIC (Huly QB-1284): they leave all the same,
    /// and the stream closes once the peer has acknowledged them. None for a stream it keeps no state for (gone, or never
    /// read).
    [[nodiscard]] bool
    response_complete(std::uint64_t stream_id) const noexcept {
        const auto it = _streams.find(stream_id);
        if (it == _streams.end() || !it->second->body_submitted || it->second->given_up)
            return false;
        return !it->second->streamed || it->second->streamed->ended;
    }

    /**
     * @brief Number of streams this connection still keeps state for.
     *
     * The control and QPACK streams stay for the life of the connection; a request stream's entry
     * goes when the stream closes.
     */
    [[nodiscard]] std::size_t
    stream_state_count() const noexcept {
        return _streams.size();
    }

    /**
     * @brief Send a GOAWAY shutdown notice without closing the connection.
     * @return @c true on success (output is drained); @c false if nghttp3 rejects
     *         the notice, or the control stream is not bound.
     * @throws std::bad_alloc when there is no memory for it.
     */
    bool
    submit_shutdown_notice() {
        if (!bound()) {
            return false; // no control stream to carry it (nghttp3 asserts one)
        }
        if (const auto rv = nghttp3_conn_submit_shutdown_notice(_conn); rv != 0) {
            if (rv == NGHTTP3_ERR_NOMEM)
                throw std::bad_alloc();
            return false;
        }
        _control_owed = true;
        drain_submitted();
        return true;
    }

    /**
     * @brief Begin graceful shutdown of the connection (GOAWAY).
     *
     * Marks the connection as shutting down so ::is_drained can later report
     * completion, then drains any resulting output.
     *
     * @return @c true on success; @c false if nghttp3 rejects the shutdown, or the
     *         control stream is not bound.
     * @throws std::bad_alloc when there is no memory for it.
     */
    bool
    shutdown() {
        if (!bound()) {
            return false; // no control stream to carry it (nghttp3 asserts one)
        }
        _shutdown_started = true;
        if (const auto rv = nghttp3_conn_shutdown(_conn); rv != 0) {
            if (rv == NGHTTP3_ERR_NOMEM)
                throw std::bad_alloc();
            return false;
        }
        _control_owed = true;
        drain_submitted();
        return true;
    }

    /// @brief Whether a started shutdown has drained: ::shutdown was called and nghttp3 says so (safe to close the transport).
    [[nodiscard]] bool
    is_drained() const noexcept {
#if NGHTTP3_VERSION_NUM >= 0x011000 // `nghttp3_conn_is_drained` is deprecated since 1.16 (Huly QB-1242)
        return _shutdown_started && nghttp3_conn_is_drained2(_conn) != 0;
#else
        return _shutdown_started && nghttp3_conn_is_drained(_conn) != 0;
#endif
    }

    /**
     * @brief Submit a response (server role) on a request stream.
     * @details The answer to a HEAD is the head its GET's would have, the body's length told; a 204's or a 304's is its
     *          head alone, a 204's with no @c content-length. Neither is sent the body the response holds, nor a trailer
     *          section: a client takes either for a malformed message, for which some, nghttp3's among them, close the
     *          connection and every exchange on it (Huly QB-1284).
     * @param stream_id Stream the request arrived on.
     * @param response  Response to send.
     * @return @c true on success; @c false if the request's stream has closed -- nothing of the answer is kept then (Huly
     *         QB-1305) --, this endpoint's own streams are not bound (bound()), the status is informational -- no response
     *         ends with one --, the declared @c content-length is malformed or (where it must match) disagrees with the
     *         body, header assembly fails, nghttp3 rejects the submission, or a @c trailer header is present but no valid
     *         trailer block can be built. On
     *         success the body is captured, trailers are submitted when present,
     *         per-stream user data is registered, and output is drained.
     */
    bool
    submit_response(std::uint64_t stream_id, qb::http::Response const &response) {
        if (!bound()) {
            return false; // no QPACK encoder stream (Huly QB-1287)
        }
        auto *const asked = asked_on(stream_id);
        if (!asked) {
            return false;
        }
        auto &st = *asked;
        // A second response on one stream is a protocol error (RFC 9114 section 4.1).
        // Refuse it *before* `tx_body` is touched: nghttp3 keeps the `nghttp3_vec`
        // handed out by `read_data_cb` — a raw pointer into that buffer — until the
        // data is acknowledged, so reassigning it here would free memory the library
        // is still scheduled to put on the wire.
        if (st.body_submitted || st.given_up) {
            return false;
        }
        if (response.status().code() < 200) {
            LOG_HTTP_WARN("HTTP/3 connection: a response of status " << response.status().code() << " answers no request; its stream is reset");
            return false;
        }
        const bool no_content      = qb::http::detail::status_carries_no_body(response.status().code());
        const bool content         = detail::response_body_length_must_match(response, st.method);
        const auto declared_length = detail::declared_content_length(response);
        if (!declared_length.ok || (declared_length.value && content && *declared_length.value != response.body().size())) {
            return false;
        }
        if (no_content && !response.body().empty()) {
            LOG_HTTP_WARN("HTTP/3 connection: a response of status " << response.status().code() << " carries no content; its body of "
                                                                     << response.body().size() << " bytes is not sent");
        }
        // The trailer section, built and validated before anything is submitted: a refusal used
        // to come after the headers and body were queued, and an announced field left unset, or an
        // empty body, refused a response HTTP/1.1 and HTTP/2 send (Huly QB-1073).
        const auto plan    = no_content ? std::nullopt : detail::plan_trailers(response);
        auto       headers = detail::make_response_headers(response, plan, !no_content);
        if (!headers) {
            return false;
        }
        std::optional<detail::header_block> trailers;
        if (content && plan && !plan->fields.empty()) {
            trailers = detail::make_trailer_block(*plan);
            if (!trailers) {
                return false;
            }
        }
        if (headers->section_size > _peer_max_field_section_size || (trailers && trailers->section_size > _peer_max_field_section_size)) {
            return false; // past the client's SETTINGS_MAX_FIELD_SECTION_SIZE (Huly QB-1204)
        }
        if (content) {
            st.tx_body.assign(response.body().template as<std::string_view>()); // may throw: as<std::string>() ends the process instead
        }
        st.tx_offset = 0;
        // The trailers follow the body, an empty one included: without a reader nghttp3 ends the
        // stream on the HEADERS, and the trailer submission then fails.
        const auto rv = nghttp3_conn_submit_response(_conn, static_cast<int64_t>(stream_id), headers->nva.data(), headers->nva.size(),
                                                     st.tx_body.empty() && !trailers ? nullptr : &st.reader);
        if (rv != 0) {
            return false;
        }
        st.body_submitted = true;
        (void) nghttp3_conn_set_stream_user_data(_conn, static_cast<int64_t>(stream_id), &st);
        if (trailers && nghttp3_conn_submit_trailers(_conn, static_cast<int64_t>(stream_id), trailers->nva.data(), trailers->nva.size()) != 0) {
            // Submitted without them, it would leave with the next drain; with its half only shut, its client heard no end.
            (void) cancel_response(stream_id);
            return false;
        }
        drain_submitted();
        return true;
    }

    /**
     * @brief Begin a streamed response (server role, Huly QB-86): the header section of `response` is submitted now with
     *        a data reader over the pieces write_streamed_body() will append -- `response`'s own body is not read -- and
     *        the stream ends at end_streamed_response(), after the trailer section the response carries by then. The
     *        head is judged as submit_response() judges one: a malformed `content-length`, a section that cannot be
     *        built or that passes the peer's SETTINGS_MAX_FIELD_SECTION_SIZE, a second response on the stream refuse it,
     *        nothing submitted; a declared `content-length` is compared to no body (the stream counts the pieces), and
     *        none is made: what a PRE_RESPONSE_SEND hook left in `response`'s body is not what the stream carries (Huly
     *        QB-1284). A status without content has nothing to stream, and is refused; the answer to a HEAD is whole at
     *        its head, and ends there.
     * @return @c true once the head is submitted and the output drained; @c false when it was refused, bound() is not, or
     *         the request's stream has closed: nothing of the answer is kept then (Huly QB-1305).
     */
    bool
    begin_streamed_response(std::uint64_t stream_id, qb::http::Response const &response) {
        if (!bound()) {
            return false; // no QPACK encoder stream (Huly QB-1287): its trailers, at the end, need a head accepted here
        }
        auto *const asked = asked_on(stream_id);
        if (!asked) {
            return false;
        }
        auto &st = *asked;
        if (st.body_submitted || st.given_up) {
            return false; // a second response on one stream (RFC 9114 section 4.1)
        }
        if (qb::http::detail::status_carries_no_body(response.status().code()) || !detail::declared_content_length(response).ok) {
            return false;
        }
        // The fields a trailer section the head already carries takes leave the head and are announced; the section
        // itself is submitted at the end, with what the producer set by then.
        const auto plan    = detail::plan_trailers(response);
        auto       headers = detail::make_response_headers(response, plan, false);
        if (!headers || headers->section_size > _peer_max_field_section_size) {
            return false;
        }
        if (st.method != qb::http::method::HEAD) {
            st.streamed = std::make_unique<detail::streamed_body>();
        }
        const auto rv = nghttp3_conn_submit_response(_conn, static_cast<int64_t>(stream_id), headers->nva.data(), headers->nva.size(),
                                                     st.streamed ? &st.reader : nullptr);
        if (rv != 0) {
            st.streamed.reset();
            return false;
        }
        st.body_submitted = true;
        (void) nghttp3_conn_set_stream_user_data(_conn, static_cast<int64_t>(stream_id), &st);
        drain_submitted();
        return true;
    }

    /**
     * @brief Append a piece to a streamed response (Huly QB-86) and resume the stream: it leaves as QUIC has room for it
     *        (drain()). An empty piece changes nothing.
     * @param taken When given, the bytes taken are added to it before any of them is sent: a call that throws -- an
     *        allocation, a send the transport refused, a handler under the sends -- took the piece whole, or, @p taken
     *        unmoved, nothing of it (Huly QB-1284).
     * @return @c false when the stream carries no streamed response, or its end was written.
     */
    bool
    write_streamed_body(std::uint64_t stream_id, std::string_view bytes, std::uint64_t *taken = nullptr) {
        auto *const st = streaming(stream_id);
        if (!st) {
            return false;
        }
        if (!bytes.empty()) {
            st->streamed->write(bytes);
            if (taken) {
                *taken += bytes.size();
            }
            resume_reading(stream_id);
        }
        drain_submitted();
        return true;
    }

    /**
     * @brief The last piece of a streamed response was written (Huly QB-86): its trailer section -- the fields
     *        `final_response` carries at the end (`trailers()`, and what its `trailer` header announces), when any --
     *        is submitted, then the data reader reports EOF after the pieces still waiting and the stream ends (FIN).
     * @param final_response The response as it stands at the end, for its trailers; `nullptr` sends none.
     * @return @c false when the stream carries no streamed response, its end was written already, or the trailer section
     *         is refused (a field a trailer section must not carry, a block that cannot be built or that passes the
     *         peer's section bound): the caller then resets the stream, since the message cannot be completed as asked.
     */
    bool
    end_streamed_response(std::uint64_t stream_id, qb::http::Response const *final_response) {
        auto *const st = streaming(stream_id);
        if (!st) {
            return false;
        }
        if (final_response) {
            // A trailer section the stream cannot carry ends the response as abandon_streamed_response() does: the
            // stream is over for the producer (nothing more is handed out), and the caller resets it.
            const auto plan = detail::plan_trailers(*final_response);
            if (plan && !plan->forbidden.empty()) {
                (void) abandon_streamed_response(stream_id);
                return false;
            }
            if (plan && !plan->fields.empty()) {
                auto trailers = detail::make_trailer_block(*plan);
                if (!trailers || trailers->section_size > _peer_max_field_section_size) {
                    (void) abandon_streamed_response(stream_id);
                    return false;
                }
                if (nghttp3_conn_submit_trailers(_conn, static_cast<int64_t>(stream_id), trailers->nva.data(), trailers->nva.size()) != 0) {
                    (void) abandon_streamed_response(stream_id);
                    return false;
                }
            }
        }
        st->streamed->ended = true;
        resume_reading(stream_id);
        drain_submitted();
        return true;
    }

    /**
     * @brief Give up a streamed response (Huly QB-86): no further write is handed to nghttp3; the pieces it may still
     *        point into stay until the stream's state goes with the stream. The caller resets the QUIC stream.
     * @return Whether the stream carried a streamed response whose end had not been written.
     */
    bool
    abandon_streamed_response(std::uint64_t stream_id) noexcept {
        if (!streaming(stream_id))
            return false;
        shutdown_stream_write(stream_id);
        return true;
    }

    /**
     * @brief The peer's STOP_SENDING for one of this side's critical streams -- its control stream, its QPACK encoder
     *        or decoder stream --, at its receipt (Huly QB-1287): RFC 9114 §6.2.1 forbids the peer to request their
     *        close and makes their close at any point a connection error, H3_CLOSED_CRITICAL_STREAM (RFC 9204 §4.2 for
     *        the QPACK streams): the request is the violation, whatever was or was not acknowledged before it. The
     *        connection is closed now, once -- the stream's later close in nghttp3 finds the error told. Where the
     *        transport cannot tell the receipt, the error is told at the stream's close (do_close_stream()).
     * @return Whether @p stream_id is one of them.
     */
    bool
    own_critical_stream_stopped(std::uint64_t stream_id) {
        if (!_local_streams_bound
            || (stream_id != _control_stream_id && stream_id != _qpack_encoder_stream_id && stream_id != _qpack_decoder_stream_id))
            return false;
        if (!std::exchange(_critical_close_told, true))
            _owner.close_http3_connection(_connection_id, NGHTTP3_H3_CLOSED_CRITICAL_STREAM, "HTTP/3 critical stream stopped by the peer");
        return true;
    }

    /// Our half of `stream_id` given up whatever it reached -- a response whose head was refused, the half of a stream
    /// the peer cancelled (Huly QB-1283): nghttp3's write of the stream is shut, nothing more of it handed
    /// out, and a streamed response is ended, as abandon_streamed_response() ends one. The caller resets the QUIC
    /// stream.
    void
    shutdown_stream_write(std::uint64_t stream_id) noexcept {
        if (const auto it = _streams.find(stream_id); it != _streams.end()) {
            it->second->given_up = true;
            stop_waiting(*it->second); // it takes no room any more
        }
        if (_conn)
            nghttp3_conn_shutdown_stream_write(_conn, static_cast<int64_t>(stream_id));
    }

    /// The bytes of a streamed response written and not yet acknowledged by the peer (Huly QB-86); 0 for any other stream.
    [[nodiscard]] std::uint64_t
    streamed_body_pending(std::uint64_t stream_id) const noexcept {
        const auto it = _streams.find(stream_id);
        return it != _streams.end() && it->second->streamed && !it->second->given_up ? it->second->streamed->pending() : 0;
    }

    /// Whether `stream_id` carries a streamed response whose end has not been written (Huly QB-86).
    [[nodiscard]] bool
    is_streaming_response(std::uint64_t stream_id) const noexcept {
        return streaming(stream_id) != nullptr;
    }

    /// A request's field sections, built and judged before a stream is opened for it (prepare_request()).
    struct prepared_request {
        std::optional<detail::header_block> headers;       ///< The header section; empty when the request is refused.
        std::optional<detail::header_block> trailers;      ///< The trailer section, when it has fields.
        std::string                         field_refusal; ///< Why, when refused for a field HTTP/1.1 cannot write (Huly QB-1191).
    };

    /**
     * @brief Build and judge a request's field sections (client role), before a stream is opened for it: the client
     *        opens none for a request refused for a field, so nothing of it is written, and nghttp3 never sees it (Huly
     *        QB-1191). Reads the peer's SETTINGS_MAX_FIELD_SECTION_SIZE; changes nothing.
     * @return The sections: @c headers empty when the request is refused, @c field_refusal naming the field when that
     *         is why -- a field the HTTP/1.1 serializer refuses, in its header section or its @c trailers().
     */
    [[nodiscard]] prepared_request
    prepare_request(qb::http::Request const &request) const {
        prepared_request prepared;
        // The trailer section, built and validated before anything is submitted (Huly QB-1073): see submit_response.
        const auto plan  = detail::plan_trailers(request);
        prepared.headers = detail::make_request_headers(request, plan, &prepared.field_refusal);
        if (!prepared.headers) {
            return prepared;
        }
        if (plan && !plan->fields.empty()) {
            prepared.trailers =
                detail::make_trailer_block(*plan, qb::protocol::http2::connection_nominated_fields(request), true, &prepared.field_refusal);
            if (!prepared.trailers) {
                prepared.headers.reset();
                return prepared;
            }
            if (prepared.trailers->nva.empty()) {
                prepared.trailers.reset(); // every field nominated by `connection`: no trailer section (Huly QB-1202)
            }
        }
        if (prepared.headers->section_size > _peer_max_field_section_size
            || (prepared.trailers && prepared.trailers->section_size > _peer_max_field_section_size)) {
            prepared.headers.reset(); // past the server's SETTINGS_MAX_FIELD_SECTION_SIZE (Huly QB-1204)
        }
        return prepared;
    }

    /**
     * @brief Submit a request (client role) on a freshly opened stream, its sections built by prepare_request().
     * @param stream_id Stream to send the request on.
     * @param request   Request to send (copied into per-stream state).
     * @param prepared  Its sections.
     * @return @c true on success; @c false if this endpoint's own streams are not bound (bound()), the sections were
     *         refused (prepare_request()) or nghttp3 rejects the submission. On success the body is captured, trailers are
     *         submitted when present, and output is drained: a send the transport refuses is no failure of the submission,
     *         for an owner that asks again (owes_transport()).
     */
    bool
    submit_prepared(std::uint64_t stream_id, qb::http::Request const &request, prepared_request prepared) {
        if (!bound()) {
            return false; // no QPACK encoder stream (Huly QB-1287)
        }
        auto &st = state_for(stream_id);
        // Same invariant as `submit_response`: nghttp3 holds a raw pointer into
        // `tx_body` until the body is acknowledged, so a second submission on one
        // stream must be refused before that buffer is reassigned.
        if (st.body_submitted || !prepared.headers) {
            return false;
        }
        auto &headers  = prepared.headers;
        auto &trailers = prepared.trailers;
        st.request     = request;
        st.tx_body.assign(request.body().template as<std::string_view>()); // may throw: as<std::string>() ends the process instead
        st.tx_offset  = 0;
        const auto rv = nghttp3_conn_submit_request(_conn, static_cast<int64_t>(stream_id), headers->nva.data(), headers->nva.size(),
                                                    st.tx_body.empty() && !trailers ? nullptr : &st.reader, &st);
        if (rv != 0) {
            return false;
        }
        st.body_submitted = true;
        if (trailers && nghttp3_conn_submit_trailers(_conn, static_cast<int64_t>(stream_id), trailers->nva.data(), trailers->nva.size()) != 0) {
            shutdown_stream_write(stream_id); // submitted without them, it would leave with the next drain
            return false;
        }
        drain_submitted();
        return true;
    }

    /**
     * @brief Submit a request (client role) on a freshly opened stream: prepare_request(), then submit_prepared().
     * @param stream_id Stream to send the request on.
     * @param request   Request to send (copied into per-stream state).
     * @return @c true on success; @c false if header assembly fails, nghttp3
     *         rejects the submission, or a @c trailer header is present but no
     *         valid trailer block can be built. On success the body is captured,
     *         trailers are submitted when present, and output is drained.
     */
    bool
    submit_request(std::uint64_t stream_id, qb::http::Request const &request) {
        return submit_prepared(stream_id, request, prepare_request(request));
    }

    /**
     * @brief Pump pending HTTP/3 output to the transport.
     *
     * Repeatedly asks nghttp3 for stream frames, forwards them to the owner via
     * @c send_http3_stream_data in as few chunks as they fit, advances the write
     * offset, and, when a stream's output reaches FIN, notifies the owner once via
     * the optional @c on_http3_stream_output_drained hook. A write error closes the
     * connection through the owner.
     *
     * Nothing it hands over takes QUIC past the bounds of what it holds for a connection
     * (@c detail::output_ledger, Huly QB-1284): a stream that finds no room is held back, its
     * bytes where they are, and the acknowledgement or the close that brings room writes on.
     *
     * One drain writes @c kBatchesOfADrain batches at most, then leaves the loop, and the other connections, their turn:
     * the rest goes on by itself, a pass of the loop after the other, or at the next event.
     *
     * One call of the owner's QUIC endpoint (its @c call_scope, Huly QB-1283): what a handler under a send throws is
     * held until the loop below has told nghttp3 how many bytes went (@c nghttp3_conn_add_write_offset), and goes on
     * from here, when this is the outermost call. Thrown from the send, it left between the two, and nghttp3 wrote the
     * same bytes again -- on the QPACK encoder stream, an instruction the peer reads twice. A send the transport
     * refuses throws, nothing of it taken: each chunk is counted as it goes. The program's
     * POST_RESPONSE_SEND hook runs under it (a response's FIN left: the owner's on_http3_stream_output_drained()), and
     * the engine is read after: a server destroyed from that hook is undefined, as in 3.3.0 (the contract of the HTTP/3
     * `Server`); `std::exit()` from it is legal.
     */
    void
    drain() {
        typename detail::owner_call_scope<Owner>::type call{_owner}; // never touches *this: it may be destroyed below
        drain_output();
        call.finish();
    }

    /// Whether something still waits here that no event may ever come to ask for, and the peer waits: output the owner's
    /// transport refused, which nghttp3 offers again to any drain, the reset of a response given up, which it refused too,
    /// or what a drain that wrote its share left. settle() asks (Huly QB-1284).
    [[nodiscard]] bool
    owes_transport() const noexcept {
        return _output_refused || _reset_refused || _output_left;
    }

    /// Ask the transport once more for all it refused. What it refuses again is owed still.
    void
    settle() {
        const auto alive = _alive;
        while (std::exchange(_reset_refused, false)) {
            const auto it = std::find_if(_streams.begin(), _streams.end(), [](auto const &each) { return each.second->reset_refused; });
            if (it == _streams.end())
                break;
            if (!cancel_response(it->first))
                return; // the memory is still refused: the others wait too
            if (!*alive)
                return;
            _reset_refused = true; // there may be another
        }
        drain();
    }

    /**
     * @brief Give up our half of a request stream, whatever the response -- the request, for a client -- reached: nghttp3
     *        writes nothing more of it, and the transport resets it, H3_REQUEST_CANCELLED.
     * @return Whether the reset left. One the transport refuses is owed (owes_transport()): the peer has no other word of
     *         its request's end.
     */
    bool
    cancel_response(std::uint64_t stream_id) noexcept {
        shutdown_stream_write(stream_id);
        const auto alive = _alive;
        bool       left  = false;
        try {
            typename detail::owner_call_scope<Owner>::type call{_owner}; // what a handler throws under the reset is not its refusal
            _owner.reset_http3_stream(_connection_id, stream_id, NGHTTP3_H3_REQUEST_CANCELLED);
            left = true;
            call.finish();
        } catch (...) {
            LOG_HTTP_WARN("HTTP/3 connection: the reset of a response given up "
                          << (left ? "left; a handler under it threw, contained" : "was refused; it is asked again"));
        }
        if (*alive) {
            if (const auto it = _streams.find(stream_id); it != _streams.end()) {
                it->second->reset_refused = !left;
                if (!left) {
                    _reset_refused = true;
                    transport_refused();
                }
            }
        }
        return left;
    }

    /**
     * @brief Reset the streams whose peer stopped doing its part (server role, Huly QB-1304): one sweep of the streams,
     *        HTTP/2's (ServerHttp2Protocol::cleanup_idle_streams()).
     * @details A response with output that waits -- in QUIC, unacknowledged, or here for room in QUIC -- is reset once nothing
     *          of it was handed to QUIC, and nothing of it acknowledged, for @p max_idle; a request not complete, once no
     *          octet of its body came for @p max_incomplete (and @p max_idle): a body that moves is served, however slowly.
     *          The client's part of an exchange alone is bounded: neither a request its handler has not answered, nor a
     *          streamed response whose producer has nothing to say, however long.
     *
     *          What moved is read from what the connection counts anyway: each stream's bytes handed, acknowledged and
     *          received, beside those the last sweep saw. So nothing costs more as it moves, and the time is the sweep's.
     *
     *          QUIC sends what it is handed in that order. A response handed behind a long one, or that waits for the room
     *          others hold, moves with them until QUIC has delivered as much as it held of them when this one last moved: a
     *          small answer behind a slow download is not one its peer does not take. Past that it is on its own.
     *
     *          One allocation, when a stream is to be reset: refused, the next sweep does it.
     * @param now      The time of this sweep, on the steady clock, never earlier than a previous one's.
     * @param max_idle Longest time without progress of a response its peer has not taken.
     * @param max_incomplete Longest time without progress of a request not yet complete.
     * @return Number of streams reset. One whose reset the transport refused is asked again as any other (settle()), and the
     *         streams after it are left to the next sweep.
     */
    std::uint32_t
    cleanup_idle_streams(std::chrono::steady_clock::time_point now, qb::duration max_idle, qb::duration max_incomplete) noexcept {
        if (_role != role::server || _closing || _close_asked)
            return 0;
        // Nothing of the owner runs in these two passes: what the last sweep saw in QUIC and is there still, what is there now;
        // then each stream.
        std::uint64_t still = 0, held = 0;
        for (auto const &[id, state] : _streams) {
            auto const &output = state->output;
            still += state->swept.handed > output.acknowledged() ? state->swept.handed - output.acknowledged() : 0;
            held += state->given_up ? 0 : output.handed() - output.acknowledged();
        }
        const auto                 delivered = _swept_held - still;
        std::vector<std::uint64_t> overdue;
        for (auto &[id, state] : _streams) {
            auto const &output = state->output;
            auto       &swept  = state->swept;
            const auto  before = std::exchange(swept.of, turn_of(*state));
            const bool  moved  = moved_since_the_sweep(*state);
            swept.handed       = state->given_up ? 0 : output.handed();
            swept.acknowledged = state->given_up ? 0 : output.acknowledged();
            swept.received     = state->request.body().size();
            if (swept.of == turn::none)
                continue;
            if (swept.of != before || moved) {
                swept.since = now;
                swept.ahead = held - (swept.handed - swept.acknowledged);
            } else if (swept.of == turn::response && delivered != 0 && swept.ahead != 0) {
                swept.since = now;
                swept.ahead -= std::min(swept.ahead, delivered);
            } else if (now - swept.since > (swept.of == turn::request ? std::min(max_incomplete, max_idle) : max_idle)) {
                try { // those that wait for the room of others last: a reset before theirs gives them some
                    overdue.insert(state->waiting ? overdue.end() : overdue.begin(), id);
                } catch (...) {
                    // the next sweep's
                }
            }
        }
        _swept_held = held;

        std::uint32_t reset = 0;
        const auto    alive = _alive;
        for (const auto id : overdue) { // each found again: a reset runs the program's code
            const auto it = _streams.find(id);
            if (it == _streams.end() || it->second->given_up || moved_since_the_sweep(*it->second))
                continue;
            auto &swept = it->second->swept;
            if (reset != 0 && it->second->waiting) { // it waited for the room of those: it has its time from here
                swept.since = now;
                continue;
            }
            LOG_HTTP_WARN("HTTP/3 stream " << id << " is reset: its peer "
                                           << (swept.of == turn::request ? "sent nothing of its request's body for "
                                                                         : "took nothing of its response for ")
                                           << std::chrono::duration_cast<std::chrono::seconds>(now - swept.since).count() << " s");
            _swept_held -= swept.handed - swept.acknowledged; // no delivery, for those behind it
            swept.handed = swept.acknowledged = 0;
            if (!cancel_response(id))
                break; // no memory for it: nor for the others'
            ++reset;
            if (!*alive || _closing || _close_asked)
                break;
        }
        return reset;
    }

    /// Whether part of what `stream_id` has to write waits for room in QUIC, whatever little it is (Huly QB-1284): the
    /// owner is told once all of it went, on_http3_stream_has_room().
    [[nodiscard]] bool
    held_back(std::uint64_t stream_id) const noexcept {
        const auto it = _streams.find(stream_id);
        return it != _streams.end() && it->second->short_of_room && !it->second->given_up;
    }

    /// Whether a response was submitted on `stream_id`: nghttp3 has it, or had, and writes it.
    [[nodiscard]] bool
    response_submitted(std::uint64_t stream_id) const noexcept {
        const auto it = _streams.find(stream_id);
        return it != _streams.end() && it->second->body_submitted;
    }

    /// Whether QUIC has the whole answer of `stream_id`, its FIN included, and had it before this side asked the
    /// connection's close, past which nothing leaves (Huly QB-1288). That FIN's own send, still on the stack, is included:
    /// what the transport tells under it, the stream's close say, comes after the answer (Huly QB-1284).
    [[nodiscard]] bool
    answer_left(std::uint64_t stream_id) const noexcept {
        const auto it = _streams.find(stream_id);
        return it != _streams.end() && it->second->end_handed;
    }

    /// Whether end_streamed_response() ended the body of `stream_id`: its FIN follows what was written.
    [[nodiscard]] bool
    streamed_response_ended(std::uint64_t stream_id) const noexcept {
        const auto it = _streams.find(stream_id);
        return it != _streams.end() && it->second->streamed && it->second->streamed->ended && !it->second->given_up;
    }

    /// Whether a request stream of the peer's is still open here (server role): its state is kept from its first byte to
    /// its close (close_stream()), its request read whole or not, answered or not. A graceful shutdown waits for every
    /// one it accepted -- an upload under way has no session yet (Huly QB-1284). A count, kept where such a state enters
    /// the map (state_for()) and leaves it (erase_state()), carried by a move: the shutdown's ask reads one number.
    [[nodiscard]] bool
    has_open_request_stream() const noexcept {
        return _open_request_streams != 0;
    }

    /// Whether this connection ends for want of memory here -- one of nghttp3's callbacks, or nghttp3 itself, was refused
    /// it --, and not for an error of the peer's: the owner reads it as close_http3_connection() is called.
    [[nodiscard]] bool
    refused_memory() const noexcept {
        return _refused_memory;
    }

    /// Whether the owner marked this connection closing (mark_closing()): the HTTP/3 server marks a connection at the first
    /// close the transport tells of it, lists it once for the reap that destroys it, and asks whether it is closing by
    /// this mark, one read (Huly QB-1284). A turn of the loop the connection asked for does nothing past it; a move
    /// carries it.
    [[nodiscard]] bool
    closing() const noexcept {
        return _closing;
    }

    /// Marks this connection closing (closing()).
    void
    mark_closing() noexcept {
        _closing = true;
    }

private:
    /// Whether bytes of @p st were handed to QUIC, acknowledged, or received of its body, since the last sweep.
    [[nodiscard]] static bool
    moved_since_the_sweep(stream_state const &st) noexcept {
        return st.output.handed() != st.swept.handed || st.output.acknowledged() != st.swept.acknowledged
               || st.request.body().size() != st.swept.received;
    }

    /// The settings the owner's QUIC endpoint runs with; the default ones for an owner that is none (a test's double).
    [[nodiscard]] static qb::io::quic::settings
    transport_settings(Owner const &owner) noexcept {
        if constexpr (requires { owner.http3_transport_settings(); })
            return owner.http3_transport_settings();
        else if constexpr (requires { owner.settings(); })
            return owner.settings();
        else
            return {};
    }

    /// The state of the stream a request came on, or null: the stream closed, and an answer made for it now leaves nothing
    /// here (Huly QB-1305). A state made for one would stay until the connection ends: no other close tells it gone.
    [[nodiscard]] stream_state *
    asked_on(std::uint64_t stream_id) const noexcept {
        const auto it = _streams.find(stream_id);
        return it == _streams.end() ? nullptr : it->second.get();
    }

    /// The state of a stream that carries a streamed response whose end has not been written, or null.
    [[nodiscard]] stream_state *
    streaming(std::uint64_t stream_id) const noexcept {
        const auto it = _streams.find(stream_id);
        if (it == _streams.end() || !it->second->streamed || it->second->streamed->ended || it->second->given_up)
            return nullptr;
        return it->second.get();
    }

    /// nghttp3 asks the stream's body for more at the next drain.
    void
    resume_reading(std::uint64_t stream_id) noexcept {
        if (const auto rv = nghttp3_conn_resume_stream(_conn, static_cast<int64_t>(stream_id)); rv != 0) [[unlikely]]
            _schedule_error = rv;
    }

    /// The body of drain(): what nghttp3 writes, handed to the owner.
    void
    drain_output() {
        if (_pumping)
            return; // asked from under one of the pump's own sends: that pump goes on with what was queued since
        _output_refused = _output_left = _resumed_by_a_close = false;
        // An engine call: a stream close the transport delivers while the loop below is forwarding
        // bytes is parked, and replayed by this scope's destructor — after the body has returned,
        // when nothing here reads a vector nghttp3 handed out any more.
        const engine_scope scope(*this);
        // Reentrancy guard: every owner callback below may synchronously destroy this
        // connection (the owner erases it on a transport close). Hold a copy of the alive flag
        // on the stack so we can detect that and stop touching freed members.
        const auto alive = _alive;
        struct pumping_mark {
            connection                  &conn;
            std::shared_ptr<bool> const &alive;
            pumping_mark(connection &c, std::shared_ptr<bool> const &a) noexcept
                : conn(c)
                , alive(a) {
                conn._pumping = true;
            }
            pumping_mark(pumping_mark const &)            = delete;
            pumping_mark &operator=(pumping_mark const &) = delete;
            ~pumping_mark() noexcept {
                if (*alive)
                    conn._pumping = false;
            }
        };
        try {
            const pumping_mark pumping(*this, alive);
            for (std::size_t batches = 1;; ++batches) {
                const auto wrote = write_batch(alive);
                if (wrote == batch::over)
                    break;
                // Nothing more to write: but what QUIC let go of under these very sends has nobody else to give it to the
                // streams that wait for it, the one that sent it included. After the others, which had their turn.
                if (wrote == batch::none && !resume_output(nullptr))
                    break;
                if (batches == kBatchesOfADrain) {
                    output_left();
                    break;
                }
            }
        } catch (...) {
            // A send the transport refused (it throws, nothing of it taken: Huly QB-1283): what went before it is counted,
            // what it refused, and the FIN with it, nghttp3 offers again. A stream whose FIN left earlier in this drain is
            // told drained before the refusal goes on: nghttp3 offers no FIN twice. What a told owner throws goes on in
            // its place, as from the drain's end.
            tell_drained(alive);
            throw;
        }
        tell_drained(alive);
    }

    /// How a batch went: written, and there may be more; nothing is ready; or *this is gone, or its connection ended.
    enum class batch { written, none, over };
    /**
     * @brief The next batch nghttp3 writes, for one stream, handed to QUIC within the room the stream has there.
     * @details Its small vectors -- a frame's header, a header section, short pieces -- are gathered with the start of what
     *          follows them into one chunk, for a chunk costs QUIC a packet of its own; a large one goes as it is, cut in
     *          chunks the peer acknowledges one by one. The FIN rides on the batch's last bytes: nghttp3 offers a FIN again
     *          only with bytes it still holds, and one refused on its own, once its bytes were counted, would never leave
     *          (Huly QB-1283).
     */
    batch
    write_batch(std::shared_ptr<bool> const &alive) {
        if (_schedule_error != 0) [[unlikely]] {
            output_failed(std::exchange(_schedule_error, 0));
            return batch::over;
        }
        nghttp3_vec vec[16];
        int64_t     named = -1;
        int         ends  = 0;
        _read_nothing     = false;
        const auto nvec   = nghttp3_conn_writev_stream(_conn, &named, &ends, vec, std::size(vec));
        if (nvec < 0) [[unlikely]] {
            output_failed(static_cast<int>(nvec));
            return batch::over;
        }
        if (named == -1 || (nvec == 0 && ends == 0))
            return _read_nothing ? batch::written : batch::none; // that stream is suspended now: the next one, if any, is asked
        const auto    stream_id = static_cast<std::uint64_t>(named);
        auto *const   st        = (stream_id & 0x3u) == 0 ? &state_for(stream_id) : nullptr;
        auto         &output    = st ? st->output : local_output(stream_id);
        auto          room      = st ? _ledger.room(output) : _ledger.local_room();
        std::uint64_t offered   = 0;
        for (nghttp3_ssize i = 0; i < nvec; ++i)
            offered += vec[i].len;
        const auto allowed = std::min(offered, room.bytes);
        if (stream_id == _control_stream_id) [[unlikely]]
            _control_owed = false; // at the offer: an ACK told under the send finds it so, a GOAWAY asked there sets it again
        std::uint64_t sent = 0;
        bool          gone = false;
        // One chunk: false when there is no room for it, or nothing more to do here -- a handler under a send may have given
        // the stream up, and reset it.
        const auto send = [&](char const *data, std::size_t size) {
            if (room.chunks == 0 || (st && st->given_up))
                return false;
            --room.chunks;
            const bool fin = ends != 0 && sent + size == offered;
            _ledger.take(output, size);
            if (fin && st)
                st->end_handed = !_close_asked; // a closing connection drops what it is handed
            _sending = stream_id;
            try {
                _owner.send_http3_stream_data(_connection_id, stream_id, std::string_view(data, size), fin);
            } catch (...) {
                if (*alive) {
                    _sending = kNoStream;
                    _ledger.take_back(output, size);
                    if (fin && st)
                        st->end_handed = false;
                    _output_refused = true;
                    if (stream_id == _control_stream_id)
                        _control_owed = true;
                    transport_refused();
                    add_ack_offset(stream_id, std::exchange(_acked_under_send, 0)); // told of what went before it
                }
                throw;
            }
            gone = !*alive;
            if (gone)
                return false;
            _sending = kNoStream;
            sent += size;
            if (stream_id == _control_stream_id)
                _control_bytes_sent += size; // control_stream_acknowledged()
            if (fin && st)
                to_be_told_drained(*st);
            if (const auto rv = nghttp3_conn_add_write_offset(_conn, named, size); rv != 0) [[unlikely]] {
                output_failed(rv);
                gone = true;
            }
            if (!gone && _acked_under_send != 0) [[unlikely]] {
                add_ack_offset(stream_id, std::exchange(_acked_under_send, 0));
                gone = !*alive;
            }
            return !gone;
        };
        if (offered == 0 && ends != 0)
            (void) send(nullptr, 0); // a FIN alone
        char        gathered[kGathered];
        std::size_t in_gathered = 0;
        bool        going       = true;
        for (std::uint64_t i = 0, read = 0; going && read < allowed; ++i) {
            auto const *data = reinterpret_cast<char const *>(vec[i].base);
            auto        size = static_cast<std::size_t>(std::min<std::uint64_t>(vec[i].len, allowed - read));
            read += size;
            while (going && size != 0) {
                if (in_gathered == 0 && size >= kGathered) {
                    const auto piece = std::min(size, kLargestChunk);
                    going            = send(data, piece);
                    data += piece;
                    size -= piece;
                    continue;
                }
                const auto piece = std::min(size, kGathered - in_gathered);
                std::memcpy(gathered + in_gathered, data, piece);
                in_gathered += piece;
                data += piece;
                size -= piece;
                if (in_gathered == kGathered) {
                    going       = send(gathered, in_gathered);
                    in_gathered = 0;
                }
            }
        }
        if (going && in_gathered != 0)
            (void) send(gathered, in_gathered);
        if (gone)
            return batch::over;
        if (st && st->given_up) [[unlikely]] // under one of these sends: told what of them went, nghttp3 would offer the rest
            nghttp3_conn_shutdown_stream_write(_conn, named);
        else if (sent != offered || (ends != 0 && st && !st->output_drained)) {
            if (stream_id == _control_stream_id) [[unlikely]]
                _control_owed = true;
            hold_back(stream_id, st);
        } else if (st && std::exchange(st->short_of_room, false)) {
            // Its producer waits for this, not for an acknowledgement alone: a head tells none.
            if constexpr (requires(Owner &owner, std::uint64_t id) { owner.on_http3_stream_has_room(id, id); })
                _owner.on_http3_stream_has_room(_connection_id, stream_id);
        }
        return batch::written;
    }
    static constexpr std::size_t kGathered     = 4096;
    static constexpr std::size_t kLargestChunk = 64 * 1024;
    /// What one drain() writes before the loop has its turn, in batches: 3.3.0's bound.
    static constexpr std::size_t kBatchesOfADrain = 256;

    /// What QUIC holds of the control stream or of a QPACK stream: nghttp3 writes on no other but the request streams.
    [[nodiscard]] detail::output_ledger::stream &
    local_output(std::uint64_t stream_id) noexcept {
        for (auto &local : _local_streams) {
            if (local.id == stream_id)
                return local.output;
        }
        return _local_streams.front().output;
    }

    /// nghttp3 failed to read, or there was no memory to: always false. The library's contract: a negative read is a
    /// CONNECTION error and nothing but nghttp3_conn_del may follow. What goes on the wire is the H3 error code nghttp3
    /// infers from it -- H3_MESSAGE_ERROR for a malformation its own validator found, H3_FRAME_ERROR, the QPACK codes... --
    /// where the raw library code (105, 107) used to be sent as the application error code (Huly QB-234).
    bool
    read_failed(int rv) {
        _refused_memory |= rv == NGHTTP3_ERR_NOMEM;
        _owner.close_http3_connection(_connection_id, nghttp3_err_infer_quic_app_error_code(rv), "HTTP/3 protocol read error");
        return false; // *this may be gone
    }

    /// nghttp3 failed to write: the connection ends, with the H3 code nghttp3 infers, as read_stream()'s does. *this may be
    /// gone after it.
    QB_NOINLINE void
    output_failed(int rv) {
        _refused_memory |= rv == NGHTTP3_ERR_NOMEM;
        _owner.close_http3_connection(_connection_id, nghttp3_err_infer_quic_app_error_code(rv), "HTTP/3 protocol write error");
    }

    /// A stream with more to write than QUIC has room for: nghttp3 writes nothing of it, and goes on with the others, until
    /// resume_output(). One that holds nothing in QUIC has no acknowledgement of its own to wait for: it waits for anyone's.
    void
    hold_back(std::uint64_t stream_id, stream_state *st) noexcept {
        nghttp3_conn_block_stream(_conn, static_cast<int64_t>(stream_id));
        if (!st) {
            _local_held_back = true;
            return;
        }
        st->held_back = st->short_of_room = true;
        if (st->output.empty())
            wait_for_room(*st);
    }

    /**
     * @brief QUIC let go of some of what it held: the streams held back that can go on are given back to nghttp3.
     * @details Those that hold nothing in QUIC first, in their order, one for each chunk there is room for; then the stream
     *          acknowledged, if none of them is left. The others wait for their own acknowledgements, which must come: they
     *          hold something. So nothing here reads more streams than it resumes.
     * @param acked The request stream acknowledged, or null.
     * @return Whether one goes on: the caller drains.
     */
    [[nodiscard]] bool
    resume_output(stream_state *acked) noexcept {
        bool resumed = false;
        if (_local_held_back && _ledger.local_room().chunks != 0 && _ledger.local_room().bytes != 0) [[unlikely]] {
            _local_held_back = false;
            for (auto const &local : _local_streams)
                unblock(local.id);
            resumed = true;
        }
        if (_waiting_first) [[unlikely]] {
            for (auto chunks = _ledger.request_chunks_left(); chunks != 0 && _waiting_first; --chunks) {
                go_on(*_waiting_first);
                resumed = true;
            }
        }
        if (acked && acked->held_back && !acked->waiting && !acked->given_up) {
            if (acked->output.empty() && _waiting_first)
                wait_for_room(*acked);
            else if (acked->output.empty() || (!_waiting_first && _ledger.worth_resuming(_ledger.room(acked->output)))) {
                go_on(*acked);
                resumed = true;
            }
        }
        return resumed;
    }
    void
    go_on(stream_state &st) noexcept {
        stop_waiting(st);
        st.held_back = false;
        unblock(st.id);
    }
    void
    unblock(std::uint64_t stream_id) noexcept {
        if (const auto rv = nghttp3_conn_unblock_stream(_conn, static_cast<int64_t>(stream_id)); rv != 0) [[unlikely]]
            _schedule_error = rv;
    }

    /// `st` last in the queue of the streams that wait for room, and out of it. Neither allocates.
    void
    wait_for_room(stream_state &st) noexcept {
        if (st.waiting)
            return;
        st.waiting                                                              = true;
        st.waiting_before                                                       = std::exchange(_waiting_last, &st);
        (st.waiting_before ? st.waiting_before->waiting_after : _waiting_first) = &st;
    }
    void
    stop_waiting(stream_state &st) noexcept {
        if (!std::exchange(st.waiting, false))
            return;
        (st.waiting_before ? st.waiting_before->waiting_after : _waiting_first) = st.waiting_after;
        (st.waiting_after ? st.waiting_after->waiting_before : _waiting_last)   = st.waiting_before;
        st.waiting_before = st.waiting_after = nullptr;
    }

    /// The FIN of `st` left: its owner is told once, at the end of the drain (tell_drained()). Nothing here can fail.
    void
    to_be_told_drained(stream_state &st) noexcept {
        if (std::exchange(st.output_drained, true))
            return;
        st.to_tell_drained                                              = true;
        (_drained_last ? _drained_last->drained_after : _drained_first) = &st;
        _drained_last                                                   = &st;
    }
    void
    forget_drained(stream_state &st) noexcept {
        stream_state *before = nullptr;
        for (auto *at = _drained_first; at && at != &st; at = at->drained_after)
            before = at;
        (before ? before->drained_after : _drained_first) = st.drained_after;
        if (_drained_last == &st)
            _drained_last = before;
        st.to_tell_drained = false;
    }

    /// Each stream whose FIN left, told to the owner in its order. `on_http3_stream_output_drained` is NOT inert: the
    /// default server marks the session's response sent, which runs the program's POST_RESPONSE_SEND hook -- code that may
    /// close the connection and destroy *this, or answer another request: the flag and the list are read again at every
    /// turn.
    void
    tell_drained(std::shared_ptr<bool> const &alive) {
        while (*alive && _drained_first) {
            auto &st           = *_drained_first;
            st.to_tell_drained = false;
            _drained_first     = std::exchange(st.drained_after, nullptr);
            if (!_drained_first)
                _drained_last = nullptr;
            if constexpr (requires(Owner &owner, std::uint64_t connection_id, std::uint64_t sid) {
                              owner.on_http3_stream_output_drained(connection_id, sid);
                          })
                _owner.on_http3_stream_output_drained(_connection_id, st.id);
        }
    }

    /// A close stream_close_cb recorded under the nghttp3 call on the stack: settled once that call has returned.
    struct told_close {
        std::uint64_t stream_id = 0;
        std::uint64_t code      = 0;
    };
    /// The closes told under the call on the stack, in the order told; empty between calls, its room kept (one record
    /// reserved at construction: nghttp3 1.12 to 1.19 tell one a call).
    std::vector<told_close> _told_closes = [] {
        std::vector<told_close> records;
        records.reserve(1);
        return records;
    }();
    /// The request streams (client-initiated bidirectional) whose state is in `_streams`: has_open_request_stream().
    std::size_t _open_request_streams = 0;
    /// The owner's mark: closing().
    bool _closing = false;
    /// The sweep's timer (Huly QB-1304), as the HTTP/2 session's: one a connection, made at its first request stream, armed
    /// while some are open and left to lapse when none is. It names the connection by its anchor, which a move re-points.
    struct StreamSweep final : qb::io::async::with_timeout<StreamSweep> {
        native_anchor *anchor;
        explicit StreamSweep(native_anchor *of) // may throw: the loop registers the timer (arm_stream_sweep() catches)
            : qb::io::async::with_timeout<StreamSweep>(qb::duration::zero())
            , anchor(of) {}
        void
        on(qb::io::async::event::timer const &) {
            anchor->self->on_stream_sweep_tick(); // may end this timer with its connection: nothing after it
        }
    };
    std::unique_ptr<StreamSweep> _stream_sweep;
    bool                         _stream_sweep_armed = false; ///< a tick is due
    std::uint64_t                _swept_held         = 0;     ///< the bytes QUIC held of all the responses at the last sweep

    /// A stream's state out of the map, and out of the request streams' count when it is one.
    void
    erase_state(std::uint64_t stream_id) noexcept {
        const auto it = _streams.find(stream_id);
        if (it == _streams.end())
            return;
        auto &st = *it->second;
        _ledger.drop(st.output); // a stream's whole close, or its reset: QUIC let go of its chunks before it told it
        stop_waiting(st);
        if (st.to_tell_drained) [[unlikely]]
            forget_drained(st);
        if ((stream_id & 0x3u) == 0)
            --_open_request_streams;
        _streams.erase(it);
    }

    /// The end of the closes nghttp3 told under a call, once it has returned (Huly QB-1284): each, in the order told, told
    /// to the owner -- on_http3_stream_closed(), the stream's state still there -- then its state erased; the state of the
    /// stream @p asked (do_close_stream()'s; none after a read) erased too, told or refused; then the owner asked what may
    /// have waited for them (on_http3_stream_released(): the server's graceful shutdown), once. The records are taken
    /// first: a close the owner's calls make is recorded and settled by its own call. The owner may end the connection,
    /// and *this with it: nothing is touched once *this is gone, and the ask is the last statement.
    void
    settle_closes(std::uint64_t const *asked) {
        const auto              alive = _alive;
        std::vector<told_close> told;
        told.swap(_told_closes);
        for (auto const &close : told) {
            if constexpr (requires(Owner &owner, std::uint64_t connection_id, std::uint64_t sid, std::uint64_t code) {
                              owner.on_http3_stream_closed(connection_id, sid, code);
                          }) {
                _owner.on_http3_stream_closed(_connection_id, close.stream_id, close.code);
            } else {
                _owner.on_http3_stream_closed(close.stream_id, close.code);
            }
            if (!*alive)
                return;
            erase_state(close.stream_id);
        }
        if (asked)
            erase_state(*asked);
        if (_told_closes.empty()) { // the room back for the next call
            told.clear();
            _told_closes.swap(told);
        }
        if (resume_output(nullptr))
            _resumed_by_a_close = true; // pump_after_a_close(), or the drain that ends a read
        if constexpr (requires(Owner &owner, std::uint64_t connection_id) { owner.on_http3_stream_released(connection_id); })
            _owner.on_http3_stream_released(_connection_id); // may destroy *this: nothing after it
    }
};

} // namespace qb::protocol::http3
