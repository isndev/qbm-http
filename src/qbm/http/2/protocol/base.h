/**
 * @file qbm/http/2/protocol/base.h
 * @brief HTTP/2 protocol base implementation for qb-io framework
 *
 * This file provides the foundational HTTP/2 protocol parsing and framing
 * infrastructure built on top of the qb-io asynchronous framework. It includes:
 *
 * - Complete HTTP/2 frame parsing according to RFC 9113
 * - Connection preface validation and handling
 * - State machine-based frame processing
 * - Frame header parsing and payload extraction
 * - Protocol error detection and handling
 * - Support for all HTTP/2 frame types
 * - Flow control and settings management
 * - Template-based design for client/server specialization
 *
 * The parser implements a robust state machine with three main states:
 * preface validation, frame header parsing, and frame payload processing.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#pragma once

#include <algorithm> // For std::min
#include <array>
#include <bit>      // std::has_single_bit: a GOAWAY repeated, logged at each power of two of their count (Huly QB-1270)
#include <chrono>   // std::chrono::steady_clock: the bucket of the frames that make no progress (Huly QB-1270)
#include <concepts> // std::same_as: counts_bytes_written (Huly QB-1270)
#include <cstddef>  // std::size_t
#include <cstdint>  // For uintN_t types
#include <cstring>  // For memcpy
#include <limits>
#include <memory> // No direct shared pointer use in the frame layer.
#include <new>    // std::bad_alloc: end_for_exception() (Huly QB-1284)
#include <optional>
#include <string>
#include <string_view>
#include <variant> // The frame handlers take typed payloads directly.
#include <vector>  // For std::vector

#include <qb/io/async/protocol.h>              // For qb::io::async::AProtocol
#include <qb/io/uri.h>                         // For qb::io::uri
#include <qb/system/container/unordered_map.h> // For qb::unordered_map
#include <qb/system/endian.h>                  // Added for endian conversion
#include <qb/utility/type_traits.h>

#include "../../1.1/protocol/base.h" // For shared HTTP body/header security limits
#include "../../request.h"           // For qb::http::Request
#include "../../response.h"          // For qb::http::Response
#include "./stream.h"

/**
 * @brief HTTP/2 connection preface bytes as specified in RFC 9113
 */
constexpr char HTTP2_CONNECTION_PREFACE_BYTES[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/**
 * @brief HTTP/2 connection preface as string_view
 */
constexpr std::string_view HTTP2_CONNECTION_PREFACE(HTTP2_CONNECTION_PREFACE_BYTES, sizeof(HTTP2_CONNECTION_PREFACE_BYTES) - 1);

/**
 * @brief Security limits for HTTP/2 protocol handling
 *
 * These limits help prevent various DoS attacks and ensure stable operation.
 * Values are chosen based on RFC 9113 recommendations and common server configurations.
 *
 * @note HTTP/2 specific considerations:
 * - **Frame Size**: RFC 9113 mandates 16,384 octets default, max 16,777,215 (2^24-1)
 * - **Concurrent Streams**: Limited by SETTINGS_MAX_CONCURRENT_STREAMS
 * - **HPack Table Size**: Controlled by SETTINGS_HEADER_TABLE_SIZE
 * - **Window Size**: Controlled by SETTINGS_INITIAL_WINDOW_SIZE (max 2^31-1)
 *
 * @see https://tools.ietf.org/html/rfc9113
 */
namespace qb::http2::protocol_limits {
/** @brief Maximum frame payload size per RFC 9113 (2^24-1 = 16,777,215 octets) */
constexpr std::size_t MAX_FRAME_SIZE = 16777215;

/** @brief Default frame size (16,384 octets) per RFC 9113 */
constexpr std::size_t DEFAULT_FRAME_SIZE = 16384;

/** @brief The smallest value SETTINGS_MAX_FRAME_SIZE may take (16,384 octets, RFC 9113 section 6.5.2) */
constexpr std::size_t MIN_FRAME_SIZE = 16384;

/** @brief Maximum header list size: announced to the peer, and enforced on what it sends */
constexpr std::size_t MAX_HEADER_LIST_SIZE = 1024 * 1024; // 1MB

/** @brief Maximum encoded header block bytes across HEADERS + CONTINUATION */
constexpr std::size_t MAX_HEADER_BLOCK_SIZE = MAX_HEADER_LIST_SIZE;

/** @brief Maximum HPack dynamic table size */
constexpr std::size_t MAX_HEADER_TABLE_SIZE = 4 * 1024 * 1024; // 4MB

/** @brief Maximum concurrent streams per connection (safe default) */
constexpr std::size_t MAX_CONCURRENT_STREAMS = 1000;

/** @brief The pushed streams a server holds on one connection and has not ended -- reserved, answered and waiting for
 *  the client's room, open, half-closed --, whatever the client advertises: a promise past it is refused, as one past the
 *  client's SETTINGS_MAX_CONCURRENT_STREAMS is (ServerHttp2Protocol::send_push_promise(); Huly QB-1288). With the
 *  server's own SETTINGS_MAX_CONCURRENT_STREAMS on the client's streams, it bounds every walk of a connection's streams.
 *  The value lets a page's assets through at once. */
constexpr std::uint32_t MAX_PUSHED_STREAMS = 128;

/** @brief Maximum connection idle time before GOAWAY (seconds) */
constexpr std::size_t MAX_IDLE_TIMEOUT_SECONDS = 300; // 5 minutes

/** @brief Absolute floor of stream resets tolerated before the Rapid Reset guard can trip: the client's RST_STREAMs
 *  (CVE-2023-44487) and the resets it provokes (CVE-2025-8671). A legitimate client resets very few streams, so the
 *  guard only fires once resets ALSO outnumber half the streams opened — see ServerHttp2Protocol::on(RstStreamFrame)
 *  and ServerHttp2Protocol::send_provoked_rst_stream(). A reset of a stream the server still has open counts only when
 *  premature (RAPID_RESET_WINDOW_SECONDS). The HTTP/3 server counts its client's premature cancellations by the same
 *  rule and these two constants, and closes H3_EXCESSIVE_LOAD (count_client_cancellation(), Huly QB-1288). */
constexpr std::uint32_t MAX_RAPID_RESETS = 100;

/** @brief A reset of a stream the server still has open counts toward MAX_RAPID_RESETS only when PREMATURE, as Envoy
 *  counts one -- but stricter on a streamed response, which Envoy counts as begun: no work done -- no response begun,
 *  or a streamed one its producer still writes -- and young: at most this many WHOLE seconds old, its age truncated as
 *  Envoy truncates a stream's lifetime -- less than two seconds -- on the steady clock (an io that keeps a clock of its
 *  own, keeps_no_progress_clock: the difference of its whole-second readings, so less than one second for sure and less
 *  than two by the readings' phase). Envoy ages a stream from its creation; qb ages a request from its dispatch (the
 *  stream's creation while it is not dispatched): the same instant for a request its HEADERS completes, and for an
 *  upload the moment its last DATA hands it to the application -- abandoning it then is the attack, however long it was
 *  held. The attack abandons a request the moment it is dispatched, freeing its concurrency slot while the work goes
 *  on; a client that cancels the requests it gave up on two seconds or more after their dispatch -- Go's and Node's
 *  clients reset a stream at a deadline -- is not cut, and neither is one whose cancellation lands on a stream the
 *  server ended -- answered it, reset it, or refused it after creating it (413, 414, 431, malformed) -- once the
 *  request is past the window, the server giving up too (RFC 9113 §5.1): such a reset is spared once
 *  (ServerHttp2Protocol::crossed_late()), the stream remembered as the last of its class until the next reset of its
 *  id, young or late. A reset of a stream no longer open counts otherwise -- arriving young, on a stream the client
 *  reset, one refused at its HEADERS (REFUSED_STREAM, never created), an id it never used, or forgotten: it frees
 *  nothing and makes no progress. Envoy, which never sees a reset after a stream ends, counts none of these: a young
 *  reset crossing the end of a stream is qb's second strictness. The price is Envoy's: the ratio has no decay, so every
 *  request a client let complete, cancelled late or saw answered licenses one premature reset, then or later, all at
 *  once if it likes -- as a completed request did when every reset counted -- and one that waits out the window before
 *  each reset gains a licence every two seconds per concurrency slot. What a handler goes on with after a reset cancels
 *  its context is bounded by those licences, not by the concurrency limit. A buffered response begun -- in the dispatch
 *  or later -- or a stream its producer ended is work done, while the server holds the stream. */
constexpr std::int64_t RAPID_RESET_WINDOW_SECONDS = 1;

/** @brief Cap on peer-triggered replies still QUEUED in the output: the PING PONGs, the SETTINGS ACKs and the RST_STREAMs
 *  a peer draws for nothing -- on the server those on closed or refused streams or before a request's dispatch, on the
 *  client those of anything but a request in flight (ClientHttp2Protocol::send_rst_stream()) -- in one count, each from
 *  the moment it is written until the socket has taken its last byte (the PING/SETTINGS floods, CVE-2019-9512 /
 *  CVE-2019-9515, and the reset flood, CVE-2019-9514; modelled on nghttp2's max_outbound_ack --
 *  Http2Protocol::queue_control_reply()). The server's are bounded by the same number on a count of their own as well,
 *  between two streams the client opens (ServerHttp2Protocol::admit_solicited_reset(); Huly QB-1270). */
constexpr std::uint32_t MAX_QUEUED_CONTROL_REPLIES = 1000;

/** @brief How many of the streams it reset the HTTP/2 client remembers, the most recent resets: a frame the server sent
 *  on one before it read the reset is discarded -- a DATA counted against the connection window and given back, a header
 *  block decoded for the HPACK table -- not answered (RFC 9113 §5.1, ClientHttp2Protocol::send_rst_stream(); Huly
 *  QB-1270). Only the client's resets of streams it holds and the server has not ended add to it -- a request in flight,
 *  at most one per request it opens; a frame on a stream it does not hold adds nothing. Past the bound the oldest reset
 *  is forgotten, and a frame on it is one on a closed stream again. */
constexpr std::uint32_t MAX_RESET_STREAMS_REMEMBERED = 1000;

/** @brief Cap on CONTINUATION frames per header block. The 1 MB header-block BYTE cap does not
 *  bound a flood of ZERO-length CONTINUATION frames (each adds 0 bytes yet keeps the block open),
 *  so a peer could stream them forever (CONTINUATION-flood variant of CVE-2024-27316). A full
 *  1 MB block in 16 KB frames needs ~64; 512 is generous headroom while still bounding the flood. */
constexpr std::uint32_t MAX_CONTINUATION_FRAMES = 512;

/** @brief The frames that make no progress and draw no reply, each a dispatch for its receiver, so that a peer could
 *  send them for ever (the empty-frame flood, CVE-2019-9518, and its kin; Huly QB-1270: they were counted nowhere). These
 *  take a token from a bucket of NO_PROGRESS_FRAME_BURST that regains NO_PROGRESS_FRAME_RATE a second, on the client and
 *  on the server, and with none left the connection ends with GOAWAY(ENHANCE_YOUR_CALM)
 *  (Http2Protocol::refuse_no_progress_frame()): a DATA without END_STREAM whose data is empty (its padding aside); a
 *  HEADERS without END_STREAM whose header block fragment is empty (its padding and priority fields aside); a
 *  CONTINUATION without END_HEADERS and with an empty fragment; a PRIORITY, a signal this endpoint ignores (RFC 9113
 *  §5.3.2); a frame of a type it does not know (§4.1); a SETTINGS ACK or a PING ACK that answers no SETTINGS or PING this
 *  endpoint sent; a GOAWAY after the peer's first (Http2Protocol::admit_goaway()); on the client, every HEADERS on a
 *  stream it reset -- discarded --, an empty DATA that carries END_STREAM there, which ends nothing, and a stream error
 *  the frame layer finds there, which it ignores. The bucket is nghttp2's "glitch" rate limiter
 *  (nghttp2_option_set_glitch_rate_limit(): added in nghttp2 1.67.0 at 1000 tokens and 33 a second, these values since
 *  1.69.0). Of these frames, nghttp2 at v1.69.0 takes a token for an empty DATA without END_STREAM on a stream it holds
 *  (a padded one only when nothing follows its Pad Length), a HEADERS of an empty block (a malformed message, its stream
 *  reset), a PRIORITY, a frame of a type it does not know and a HEADERS whose header block it ignores, once, on the
 *  HEADERS (lib/nghttp2_session.c: nghttp2_session_mem_recv2(), session_after_header_block_received()); none for a
 *  PUSH_PROMISE or for the CONTINUATION frames of an ignored block. The rest is qb's own: an empty DATA on a stream
 *  nghttp2 does not hold, which it ignores before it counts; a DATA of padding alone; an empty CONTINUATION, which it
 *  bounds otherwise (8 a block); an ACK that answers nothing, which it makes a connection error at once (a SETTINGS ACK)
 *  or takes for free (a PING ACK); a GOAWAY after the first, which it refuses only when it raises the last-stream-id or
 *  names the wrong parity; and on a stream the client reset, the empty DATA with END_STREAM and the stream errors -- a
 *  WINDOW_UPDATE of 0, which nghttp2 ignores for free on a stream it no longer holds, a PRIORITY that is not 5 octets,
 *  which it makes a connection error on any stream. A WINDOW_UPDATE or a RST_STREAM on a stream that has closed, which
 *  RFC 9113 §5.1 lets cross the end of a stream, takes none, as in nghttp2. */
constexpr std::uint32_t NO_PROGRESS_FRAME_BURST = 10000;
/** @brief The tokens the bucket of the frames that make no progress regains each second (NO_PROGRESS_FRAME_BURST). */
constexpr std::uint32_t NO_PROGRESS_FRAME_RATE = 330;
} // namespace qb::http2::protocol_limits

namespace qb::protocol::http2 {

/// An IO handler that counts the bytes its socket ever took of the output (`bytes_written()`, as every qb-io session
/// does): with what the output still holds (`out().size()`), where a frame ends in the output and whether it has left
/// -- what the PING/SETTINGS guard counts its queued replies on (Http2Protocol::queue_control_reply(), Huly QB-1270).
/// The count is a `std::size_t`, no narrower type: positions are compared modulo its width, which must be the width
/// the count itself wraps at. A handler without such a count shows only what it queues, and is forgiven its replies
/// when its output is empty. (The stock session also keeps `appended_total()`, the bytes the protocol's frames
/// appended, for its stall watch -- Huly QB-1212; `bytes_written()` is what the socket took, whoever wrote it.)
template <typename IO>
concept counts_bytes_written = requires(IO const &io) {
    { io.bytes_written() } -> std::same_as<std::size_t>;
};

/// An IO handler that keeps the clock the bucket of the frames that make no progress reads (`no_progress_clock_seconds()`,
/// a count of seconds; Http2Protocol::refuse_no_progress_frame(), Huly QB-1270): the qbm-http test suite's fake handlers
/// keep one, to step the time the bucket sees instead of sleeping through it -- back too, which the bucket counts as one
/// second, as nghttp2 does. Every other handler, every qb-io session among them, has the bucket read
/// std::chrono::steady_clock. The server's Rapid Reset guard ages its streams by the same clock (RAPID_RESET_WINDOW_SECONDS,
/// Huly QB-1282): a reading earlier than a stream's window start keeps it in the window, and a clock that jumps ahead
/// ages every stream past it, so a clock of one's own counts monotonic seconds.
template <typename IO>
concept keeps_no_progress_clock = requires(IO const &io) {
    { io.no_progress_clock_seconds() } -> std::same_as<std::int64_t>;
};

namespace detail {
/// Where each reply the peer solicited ends in the output, for those the output still holds, oldest first
/// (Http2Protocol::queue_control_reply(), Huly QB-1270): a ring, so that the reply a slow reader takes and the one it
/// solicits next each cost O(1) however long that goes on. It holds no more than MAX_QUEUED_CONTROL_REPLIES ends -- the
/// guard closes the connection there, so 1024 positions at most -- and its first allocation, eight positions, comes
/// with the connection's first reply: the ACK of the peer's first SETTINGS, so one a connection.
class control_reply_queue {
public:
    [[nodiscard]] std::uint32_t
    size() const noexcept {
        return _count;
    }
    /// The end of the oldest reply queued; size() is not 0.
    [[nodiscard]] std::size_t
    front() const noexcept {
        return _ends[_first & (_ends.size() - 1)];
    }
    void
    pop_front() noexcept {
        ++_first;
        --_count;
    }
    void
    push_back(std::size_t end) {
        if (_count == _ends.size()) {
            grow();
        }
        _ends[(_first + _count) & (_ends.size() - 1)] = end;
        ++_count;
    }
    void
    clear() noexcept {
        _first = _count = 0;
    }

private:
    void
    grow() {
        std::vector<std::size_t> wider(_ends.empty() ? 8u : _ends.size() * 2u);
        for (std::uint32_t i = 0; i < _count; ++i) {
            wider[i] = _ends[(_first + i) & (_ends.size() - 1)];
        }
        _ends.swap(wider);
        _first = 0;
    }

    std::vector<std::size_t> _ends; ///< Empty, or a power of two long: an index is taken modulo its size
    std::uint32_t            _first = 0, _count = 0;
};
} // namespace detail

// --- Binary Utilities ---

/**
 * @brief Extract a 16-bit integer from big-endian byte array
 * @param data Pointer to byte data
 * @return Extracted 16-bit value
 */
[[nodiscard]] inline uint16_t
extract_uint16_be(const uint8_t *data) noexcept {
    return (static_cast<uint16_t>(data[0]) << 8) | static_cast<uint16_t>(data[1]);
}

/**
 * @brief Extract a 32-bit integer from big-endian byte array
 * @param data Pointer to byte data
 * @return Extracted 32-bit value
 */
[[nodiscard]] inline uint32_t
extract_uint32_be(const uint8_t *data) noexcept {
    return (static_cast<uint32_t>(data[0]) << 24) | (static_cast<uint32_t>(data[1]) << 16) | (static_cast<uint32_t>(data[2]) << 8)
           | static_cast<uint32_t>(data[3]);
}

/**
 * @brief Extract a 32-bit integer from big-endian byte array with reserved bit masking
 * @param data Pointer to byte data
 * @return Extracted 31-bit value (R bit masked)
 */
[[nodiscard]] inline uint32_t
extract_uint31_be(const uint8_t *data) noexcept {
    return (static_cast<uint32_t>(data[0] & 0x7F) << 24) | // Mask R bit
           (static_cast<uint32_t>(data[1]) << 16) | (static_cast<uint32_t>(data[2]) << 8) | static_cast<uint32_t>(data[3]);
}

/**
 * @brief Encode a 16-bit integer to big-endian byte array
 * @param value Value to encode
 * @param data Output byte array (must be at least 2 bytes)
 */
inline void
encode_uint16_be(uint16_t value, uint8_t *data) noexcept {
    data[0] = static_cast<uint8_t>((value >> 8) & 0xFF);
    data[1] = static_cast<uint8_t>(value & 0xFF);
}

/**
 * @brief Encode a 32-bit integer to big-endian byte array
 * @param value Value to encode
 * @param data Output byte array (must be at least 4 bytes)
 */
inline void
encode_uint32_be(uint32_t value, uint8_t *data) noexcept {
    data[0] = static_cast<uint8_t>((value >> 24) & 0xFF);
    data[1] = static_cast<uint8_t>((value >> 16) & 0xFF);
    data[2] = static_cast<uint8_t>((value >> 8) & 0xFF);
    data[3] = static_cast<uint8_t>(value & 0xFF);
}

/**
 * @brief Helper class for HTTP/2 SETTINGS processing
 *
 * Provides common validation and processing logic for SETTINGS frames
 * to avoid duplication between client and server implementations.
 */
class SettingsHelper {
public:
    /**
     * @brief Validation result for a setting
     */
    struct ValidationResult {
        bool        is_valid   = true;
        ErrorCode   error_code = ErrorCode::NO_ERROR;
        std::string error_message;

        ValidationResult() = default;
        ValidationResult(ErrorCode code, std::string msg)
            : is_valid(false)
            , error_code(code)
            , error_message(std::move(msg)) {}

        static ValidationResult
        valid() {
            return ValidationResult{};
        }
        static ValidationResult
        invalid(ErrorCode code, std::string msg) {
            return ValidationResult{code, std::move(msg)};
        }
    };

    /**
     * @brief Validate a single setting entry
     * @param id Setting identifier
     * @param value Setting value
     * @param is_from_client Whether setting came from client (affects validation: a server may
     *                       send SETTINGS_ENABLE_PUSH only as 0, RFC 9113 §6.5.2)
     * @return Validation result
     */
    static ValidationResult validate_setting(Http2SettingIdentifier id, uint32_t value, bool is_from_client);

    /**
     * @brief Get default settings map for a given role
     * @param is_server Whether this is for server (affects ENABLE_PUSH default)
     * @return Default settings map
     */
    static qb::unordered_map<Http2SettingIdentifier, uint32_t> get_default_settings(bool is_server);

    /**
     * @brief Calculate safe max frame size from settings
     * @param settings Settings map
     * @return Safe max frame size value
     */
    static uint32_t calculate_safe_max_frame_size(const qb::unordered_map<Http2SettingIdentifier, uint32_t> &settings);
};

/**
 * @brief Helper class for HTTP/2 header validation
 *
 * Provides validation logic for HTTP/2 headers according to RFC 9113
 */
class HeaderValidator {
public:
    /**
     * @brief Check if header name is forbidden in HTTP/2: a connection-specific field RFC 9113 §8.2.2 names
     *        (`connection`, `proxy-connection`, `keep-alive`, `transfer-encoding`, `upgrade`) or the h2c
     *        upgrade's `http2-settings`. `te` is left to the callers: a request may carry `te: trailers`, a
     *        response none. `host` is none of them: the server checks a request's against `:authority`
     *        (RFC 9113 §8.3.1, Huly QB-1189).
     * @param name Header name (lowercase)
     * @return true if header is forbidden
     */
    static bool is_forbidden_header(std::string_view name);

    /**
     * @brief Check if a header name is forbidden in an HTTP/2 response header section.
     * @param name Header name (lowercase)
     * @return true if forbidden in responses
     */
    static bool
    is_forbidden_response_header(std::string_view name) {
        // "te" exception only applies to request headers.
        return is_forbidden_header(name) || name == "te";
    }

    /**
     * @brief Check if a header name is forbidden in an HTTP/2 trailer section: the one list HTTP/1.1,
     *        HTTP/2 and HTTP/3 share, `qb::http::detail::is_forbidden_trailer_field` (Huly QB-1073).
     * @param name Header name (any case)
     * @return true if forbidden in trailers
     */
    static bool
    is_forbidden_trailer_header(std::string_view name) noexcept {
        return qb::http::detail::is_forbidden_trailer_field(name);
    }

    /**
     * @brief Validate request `te` header value for HTTP/2.
     * @details RFC 9113 allows only the token `trailers` for `te`.
     *          A comma-separated list is accepted only if every token is `trailers`.
     * @param value Raw header field value
     * @return true when valid for HTTP/2 requests
     */
    [[nodiscard]] static bool is_valid_request_te_value(std::string_view value) noexcept;

    /**
     * @brief Whether a regular field of a request this module sends -- a client's request, the promised request of
     *        a PUSH_PROMISE -- goes on the wire, the rules the server applies on receipt (Huly QB-1191): not a
     *        connection-specific field (is_forbidden_header, `http2-settings` included), `te` only as the one value
     *        `trailers`, in any case (RFC 9113 §8.2.2: a sender writes no list, which the server tolerates on receipt
     *        and nghttp2 does not), a name and a value HTTP/2 can carry (is_valid_header_field). `host` is left out
     *        too: `:authority` names the authority (RFC 9113 §8.3.1). So is `content-length`, which the sender writes
     *        from the body it sends -- a promised request has none (§8.4).
     * @param name  Field name, lowercase as RFC 9113 §8.2.1 asks (a qb::http::Headers name is stored folded): an
     *              uppercase name fails is_valid_header_field.
     * @param value Field value.
     * @return true when the field is sent.
     */
    [[nodiscard]] static bool is_sent_request_field(std::string_view name, std::string_view value) noexcept;

    /**
     * @brief Whether a request field of this name is left out whatever its value, as a translating intermediary removes
     *        it (RFC 9113 §8.2.2, Huly QB-1191): a connection-specific field (is_forbidden_header, `http2-settings`
     *        included), `host` (folded into `:authority`), `content-length` (the sender writes the body's). `te` is
     *        judged by its value: it stays only as `trailers`.
     * @param name Field name, lowercase.
     */
    [[nodiscard]] static bool is_dropped_request_field_name(std::string_view name) noexcept;

    /**
     * @brief Check if header name is a pseudo-header
     * @param name Header name
     * @return true if it's a pseudo-header (starts with ':')
     */
    static bool
    is_pseudo_header(std::string_view name) {
        return !name.empty() && name[0] == ':';
    }

    /**
     * @brief Validate HTTP/2 header name/value format according to RFC 9113.
     *
     * Rules enforced:
     * - header name must be non-empty and lowercase
     * - name and value must not contain NUL/CR/LF
     * - value may contain TAB but no other CTL bytes, and neither starts nor ends with SP or TAB
     * - name must be a valid token character sequence
     */
    [[nodiscard]] static bool is_valid_header_field(std::string_view name, std::string_view value) noexcept;

    /**
     * @brief Validate an HTTP/2 header value according to RFC 9113.
     * @details Rejects NUL/CR/LF and any other control byte except TAB (0x09),
     *          as well as DEL (0x7F), and a value that starts or ends with SP or TAB (RFC 9113 §8.2.1;
     *          Huly QB-1191: accepted on receipt and sent).
     * @param value Raw header field value
     * @return true when the value contains no forbidden bytes and no whitespace at either end
     */
    [[nodiscard]] static bool is_valid_header_value(std::string_view value) noexcept;

    /**
     * @brief Validate pseudo-header order (must come before regular headers)
     * @param headers List of header fields
     * @return true if order is valid
     */
    [[nodiscard]] static bool validate_pseudo_header_order(const std::vector<qb::protocol::hpack::HeaderField> &headers) noexcept;

    /**
     * @brief Parse a strict HTTP content-length value.
     */
    [[nodiscard]] static std::optional<std::uint64_t> parse_content_length(std::string_view value) noexcept;

    /**
     * @brief Validate response pseudo-headers
     * @param headers List of header fields
     * @return Validation result with details
     */
    static SettingsHelper::ValidationResult validate_response_pseudo_headers(const std::vector<qb::protocol::hpack::HeaderField> &headers);
};

/**
 * @brief The fields a message's `connection` header names, connection-specific with it (RFC 9110 §7.6.1), lowercase,
 *        `te` excepted -- HTTP/1.1 names it there, HTTP/2 judges it by its value; empty without the header, which a
 *        message without one pays a lookup for (Huly QB-1191). They leave the header section and the trailer section
 *        alike (Huly QB-1202).
 * @tparam Message `qb::http::Request`.
 */
template <typename Message>
std::vector<std::string>
connection_nominated_fields(const Message &message) {
    std::vector<std::string> nominated;
    if (const auto connection = message.headers().find("connection"); connection != message.headers().end()) [[unlikely]] {
        for (const auto &value : connection->second) {
            std::string_view rest{value};
            while (!rest.empty()) {
                const auto comma = rest.find(',');
                const auto token = qb::http::utility::trim_http_whitespace(rest.substr(0, comma));
                rest.remove_prefix(comma == std::string_view::npos ? rest.size() : comma + 1);
                std::string name(token.size(), '\0');
                std::transform(token.begin(), token.end(), name.begin(), [](char c) { return qb::http::utility::ascii_to_lower(c); });
                if (!name.empty() && name != "te") {
                    nominated.push_back(std::move(name));
                }
            }
        }
    }
    return nominated;
}

/**
 * @brief Appends the regular fields of a request this module sends -- a client's request, the promised request of a
 *        PUSH_PROMISE -- to @p out: those HeaderValidator::is_sent_request_field() keeps, less the fields its
 *        `connection` header names (connection_nominated_fields). A field left out is dropped, as an intermediary
 *        translating an HTTP/1.1 message to HTTP/2 removes it (RFC 9113 §8.2.2); the client and the push used two lists
 *        of their own until Huly QB-1191.
 * @tparam Message `qb::http::Request`.
 */
template <typename Message>
void
append_sent_request_fields(const Message &request, std::vector<qb::protocol::hpack::HeaderField> &out) {
    const auto nominated = connection_nominated_fields(request);
    for (const auto &[name, values] : request.headers()) {
        if (!nominated.empty() && std::find(nominated.begin(), nominated.end(), name) != nominated.end()) [[unlikely]] {
            continue;
        }
        for (const auto &value : values) {
            if (HeaderValidator::is_sent_request_field(name, value)) {
                out.emplace_back(name, value);
            }
        }
    }
}

/**
 * @brief Appends the regular fields of a request the client sends to @p out, under the clients' rule (Huly QB-1191):
 *        - a field HTTP/1.1 cannot write -- a name or a value qb::http::detail::sendable_field_name() or
 *          sendable_field_value() refuses: CR, LF, NUL, another control byte or DEL in a value, a name that is not a
 *          token, either past its length bound -- refuses the request: false, nothing appended past it matters, and
 *          @p refusal (when given) names the field and says why. It was dropped, and the request sent without it: a
 *          dropped `authorization` sent the request unauthenticated, without a word;
 *        - a connection-specific field, one its `connection` header names, a `te` other than `trailers`, `host` and
 *          `content-length` are left out, as before (HeaderValidator::is_dropped_request_field_name);
 *        - a value is sent without the SP and HTAB at its edges, which are not part of it (RFC 9110 §5.5, RFC 9113
 *          §8.2.1): a value that is nothing else is sent empty. Such a value was dropped.
 *        One pass: each name and each value is read once, by the rule that refuses it; the trim reads its edges. The
 *        promised request of a PUSH_PROMISE keeps append_sent_request_fields().
 * @tparam Message `qb::http::Request`.
 */
template <typename Message>
[[nodiscard]] bool
append_sendable_request_fields(const Message &request, std::vector<qb::protocol::hpack::HeaderField> &out, std::string *refusal) {
    const auto nominated = connection_nominated_fields(request);
    for (const auto &[name, values] : request.headers()) {
        if (!qb::http::detail::sendable_field_name(name)) [[unlikely]] {
            if (refusal) {
                *refusal = qb::http::detail::unsendable_field("request header", name, nullptr);
            }
            return false;
        }
        const bool dropped = HeaderValidator::is_dropped_request_field_name(name)
                             || (!nominated.empty() && std::find(nominated.begin(), nominated.end(), name) != nominated.end());
        for (const auto &value : values) {
            if (!qb::http::detail::sendable_field_value(value)) [[unlikely]] {
                if (refusal) {
                    const std::string_view view{value};
                    *refusal = qb::http::detail::unsendable_field("request header", name, &view);
                }
                return false;
            }
            const auto sent = qb::http::utility::trim_http_whitespace(value);
            if (dropped || (name == "te" && !qb::http::utility::iequals(sent, "trailers"))) [[unlikely]] {
                continue;
            }
            out.emplace_back(name, std::string(sent));
        }
    }
    return true;
}

/**
 * @brief A message's trailer section as HTTP/2 sends it: the fields of
 *        qb::http::detail::plan_outgoing_trailers -- those its `trailer` header announces that a
 *        trailer section may carry, then its `trailers()` -- names lowercase, a field HTTP/2 cannot
 *        encode left out, and a field its `connection` header names (connection_nominated_fields, Huly
 *        QB-1202). The same section HTTP/1.1 and HTTP/3 send, for a response
 *        (ServerHttp2Protocol, Huly QB-1058) as for a request (ClientHttp2Protocol, Huly QB-1061);
 *        `trailers()` since Huly QB-1073. Cold: called only for a message with a trailer section.
 * @tparam Message `qb::http::Request` or `qb::http::Response`.
 * @param planned Set, when given, to whether the plan holds a field -- what says the message sets its trailer
 *        fields, whatever is left out here: a section whose every field is left out is still a section the message
 *        sets, sent empty, never one announced and left to the caller (Huly QB-1202).
 * @param trims A client's request: a value is sent without the SP and HTAB at its edges (Huly QB-1191).
 */
template <typename Message>
std::vector<qb::protocol::hpack::HeaderField>
outgoing_trailer_fields(const Message &message, bool *planned = nullptr, bool trims = false) {
    const auto plan = qb::http::detail::plan_outgoing_trailers(message, message.has_trailers() ? &message.trailers() : nullptr);
    if (planned) {
        *planned = !plan.fields.empty();
    }
    const auto                                    nominated = connection_nominated_fields(message);
    std::vector<qb::protocol::hpack::HeaderField> fields;
    fields.reserve(plan.fields.size());
    for (const auto &[name, value] : plan.fields) {
        if (!nominated.empty() && std::find(nominated.begin(), nominated.end(), name) != nominated.end()) {
            continue;
        }
        // A request's value without the SP and HTAB at its edges (@p trims, the client's: its fields were refused or
        // kept where its header block was prepared, prepare_trailed_header_block(), Huly QB-1191).
        const auto sent = trims ? qb::http::utility::trim_http_whitespace(value) : value;
        if (HeaderValidator::is_valid_header_field(name, sent)) {
            fields.emplace_back(std::string(name), std::string(sent));
        }
    }
    return fields;
}

/**
 * @brief The names of a `trailer` announcement plan_outgoing_trailers composed -- "a, b", one each, lowercase -- less
 *        those @p nominated holds (connection_nominated_fields): a field that never leaves is not announced either
 *        (Huly QB-1202). Shared with HTTP/3.
 */
[[nodiscard]] std::string announcement_without(std::string_view announcement, const std::vector<std::string> &nominated);

/**
 * @brief Prepares the leading header block of a message that has a trailer section (a `trailer`
 *        header, or `trailers()`): the fields the trailer section takes leave the block, and a
 *        `trailer` field announcing `trailers()` joins it when the message announces nothing itself
 *        (qb::http::detail::plan_outgoing_trailers, Huly QB-1073). Called only for such a message,
 *        so a message without trailers pays nothing.
 * @param clients_rule A client's request: a field of `trailers()` HTTP/1.1 cannot write refuses it, and a value with SP
 *        or HTAB at its edges is kept, to be sent trimmed (Huly QB-1191). False for a response: HTTP/2's own rule.
 * @param field_refusal Set, when given, to which field refused the request and why (clients_rule).
 * @return nullptr when the block is ready; otherwise why the message is refused: its `trailers()`
 *         carries a field a trailer section must not, or one HTTP/2 cannot encode. Nothing has been
 *         sent at that point.
 */
template <typename Message>
const char *
prepare_trailed_header_block(std::vector<qb::protocol::hpack::HeaderField> &leading, const Message &message, bool clients_rule = false,
                             std::string *field_refusal = nullptr) {
    const auto plan = qb::http::detail::plan_outgoing_trailers(message, message.has_trailers() ? &message.trailers() : nullptr);
    if (!plan.forbidden.empty()) {
        if (clients_rule && field_refusal) {
            // A client's request: 400, naming the field, as HTTP/1.1 refuses it. It was 503 (Huly QB-1246).
            *field_refusal = qb::http::detail::forbidden_trailer_field_reason("request trailer", plan.forbidden);
        }
        return "trailers() carries a field a trailer section must not (framing, connection, routing, proxy authentication)";
    }
    if (message.has_trailers()) {
        for (const auto &[name, values] : message.trailers().headers()) {
            if (clients_rule && !qb::http::detail::sendable_field_name(name)) [[unlikely]] {
                if (field_refusal) {
                    *field_refusal = qb::http::detail::unsendable_field("request trailer", name, nullptr);
                }
                return "a trailer field cannot be sent";
            }
            for (const auto &value : values) {
                // A client's request: the clients' rule, its edges trimmed when it is sent (append_sendable_request_fields,
                // Huly QB-1191); a response: HTTP/2's own.
                if (clients_rule ? !qb::http::detail::sendable_field_value(value) : !HeaderValidator::is_valid_header_field(name, value)) {
                    if (!clients_rule) {
                        return "trailers() carries an invalid field";
                    }
                    if (field_refusal) {
                        const std::string_view view{value};
                        *field_refusal = qb::http::detail::unsendable_field("request trailer", name, &view);
                    }
                    return "a trailer field cannot be sent";
                }
            }
        }
    }
    if (!plan.moved.empty()) {
        std::erase_if(leading, [&](const qb::protocol::hpack::HeaderField &f) {
            return std::find(plan.moved.begin(), plan.moved.end(), f.name) != plan.moved.end();
        });
    }
    if (!plan.announcement.empty()) {
        if (const auto nominated = connection_nominated_fields(message); !nominated.empty()) [[unlikely]] {
            if (auto announced = announcement_without(plan.announcement, nominated); !announced.empty()) {
                leading.emplace_back("trailer", std::move(announced));
            }
            return nullptr;
        }
        leading.emplace_back("trailer", plan.announcement);
    }
    return nullptr;
}

/**
 * @brief Helper class for HTTP/2 error handling and reporting
 *
 * Centralizes error handling logic and provides consistent error reporting
 */
class Http2ErrorHandler {
public:
    /**
     * @brief Check if error should escalate from stream to connection level
     * @param error_code The error code
     * @param stream_id Stream ID (0 for connection-level errors)
     * @return true if error should close the connection
     */
    static bool should_escalate_to_connection(ErrorCode error_code, uint32_t stream_id);

    /**
     * @brief Format error message for logging
     * @param error_code Error code
     * @param context Context information
     * @param stream_id Stream ID (0 for connection errors)
     * @return Formatted error message
     */
    static std::string format_error_message(ErrorCode error_code, const std::string &context, uint32_t stream_id = 0);

    /**
     * @brief Get human-readable error code name
     * @param error_code Error code
     * @return Error code name
     */
    static std::string_view get_error_name(ErrorCode error_code);
};

/**
 * @brief Helper class for HTTP/2 stream ID validation and management
 *
 * Centralizes stream ID validation logic to reduce duplication
 * between client and server implementations.
 */
class StreamIdValidator {
public:
    /**
     * @brief Check if stream ID is valid for client-initiated streams
     * @param stream_id Stream ID to validate
     * @return true if valid for client use
     */
    static bool
    is_valid_client_stream_id(uint32_t stream_id) {
        return stream_id != 0 && (stream_id % 2 == 1); // Odd numbers only
    }

    /**
     * @brief Check if stream ID is valid for server-initiated streams
     * @param stream_id Stream ID to validate
     * @return true if valid for server use
     */
    static bool
    is_valid_server_stream_id(uint32_t stream_id) {
        return stream_id != 0 && (stream_id % 2 == 0); // Even numbers only
    }

    /**
     * @brief Check if stream ID is valid for frames that must use stream 0
     * @param stream_id Stream ID to validate
     * @return true if stream ID is 0
     */
    static bool
    is_connection_stream_id(uint32_t stream_id) {
        return stream_id == 0;
    }

    /**
     * @brief Validate stream ID for a specific frame type
     * @param frame_type Frame type
     * @param stream_id Stream ID
     * @param is_server Whether this is server-side validation
     * @return Validation result with error details if invalid
     */
    static SettingsHelper::ValidationResult validate_stream_id_for_frame(FrameType frame_type, uint32_t stream_id, bool is_server);

private:
    /**
     * @brief Get human-readable frame type name
     * @param frame_type Frame type
     * @return Frame type name
     */
    static std::string_view get_frame_type_name(FrameType frame_type);
};

// Frame layout and payloads live in frames.h.
// FrameType selects the handler for a received frame.

// Flags depend on the frame type.
// DATA and HEADERS use the low bit for END_STREAM.
// SETTINGS and PING use the same bit for ACK.

// The parser reads FRAME_HEADER_SIZE bytes before the payload.
// FrameHeader stores the payload length, type, flags and stream ID.
// The length excludes the header itself.
// A zero length still requires dispatch by frame type.
// Some frame types require payload bytes even on stream zero.

// Http2FrameData pairs the header with a typed payload.
// DataFrame separates application bytes from the padding count.
// HeadersFrame holds a fragment and optional priority information.
// PriorityFrame carries Http2PriorityData.
// RstStreamFrame carries the stream error.
// SettingsFrameEntry pairs a setting identifier with a value.
// SettingsFrame holds the entries for one frame.
// PushPromiseFrame names the promised stream and starts its header block.
// PingFrame carries the opaque bytes echoed by the peer.
// GoAwayFrame identifies the last stream and carries an error code.
// WindowUpdateFrame supplies the window increment.
// ContinuationFrame holds the next fragment of a header block.

// --- HTTP/2 Protocol parser and framer base class
template <typename IO_Handler, typename SideProtocol>
class Http2Protocol : public qb::io::async::AProtocol<IO_Handler> {
public:
    using Base = qb::io::async::AProtocol<IO_Handler>;

    /**
     * @brief Parser state machine states
     */
    enum class ParserState {
        EXPECTING_PREFACE,      ///< Waiting for HTTP/2 connection preface
        EXPECTING_FRAME_HEADER, ///< Waiting for 9-byte frame header
        EXPECTING_FRAME_PAYLOAD ///< Waiting for frame payload
    };

protected:
    ParserState              _current_state = ParserState::EXPECTING_PREFACE;
    std::vector<uint8_t>     _preface_buffer;
    FrameHeader              _current_frame_header;
    std::size_t              _expected_payload_bytes = 0;
    uint32_t                 _our_max_frame_size     = qb::protocol::http2::DEFAULT_MAX_FRAME_SIZE;
    std::optional<ErrorCode> _last_error_code;
    bool                     _memory_refused                                    = false; ///< refused_memory()
    uint32_t                 _last_peer_initiated_stream_id_processed_in_goaway = 0;
    uint32_t                 _peer_max_frame_size                               = qb::protocol::http2::DEFAULT_MAX_FRAME_SIZE;
    bool                     _continuation_required                             = false;
    uint32_t                 _continuation_stream_id                            = 0;
    /// The replies the peer solicited that the output still holds: PONGs, SETTINGS ACKs, on the server the resets of
    /// streams the client never opened, on the client those of anything but a request in flight (Huly QB-1270).
    detail::control_reply_queue _queued_control_replies;
    /// The bucket of the frames that make no progress (protocol_limits::NO_PROGRESS_FRAME_BURST,
    /// refuse_no_progress_frame(); Huly QB-1270): the tokens left, the second of the steady clock it was last filled at
    /// (0: never), and the SETTINGS and the PINGs this endpoint sent that the peer has not acknowledged yet
    /// (settings_sent(), ping_sent()): an ACK past them answers nothing.
    std::uint32_t _no_progress_tokens      = ::qb::http2::protocol_limits::NO_PROGRESS_FRAME_BURST;
    std::int64_t  _no_progress_second      = 0;
    std::uint32_t _settings_unacknowledged = 0;
    std::uint32_t _pings_unacknowledged    = 0;
    /// The GOAWAY frames the peer sent (admit_goaway(); Huly QB-1270): how many, and the last-stream-id of the last one
    /// dispatched, which a later one may lower and never raise (RFC 9113 §6.8).
    std::uint64_t _goaways_received               = 0;
    std::uint32_t _goaway_received_last_stream_id = 0;

public:
    /**
     * @brief Construct HTTP/2 protocol parser
     * @param io_handler_ref Reference to the I/O handler
     */
    explicit Http2Protocol(IO_Handler &io_handler_ref)
        : Base(io_handler_ref) {
        _preface_buffer.reserve(HTTP2_CONNECTION_PREFACE.size());
    }

    /**
     * @brief Construct HTTP/2 protocol parser with custom max frame size
     * @param io_handler_ref Reference to the I/O handler
     * @param our_max_frame_size_setting Maximum frame size to advertise
     */
    explicit Http2Protocol(IO_Handler &io_handler_ref, uint32_t our_max_frame_size_setting)
        : Base(io_handler_ref)
        , _our_max_frame_size(our_max_frame_size_setting) {
        if (_our_max_frame_size < qb::protocol::http2::DEFAULT_MAX_FRAME_SIZE
            || _our_max_frame_size > qb::protocol::http2::MAX_FRAME_SIZE_LIMIT) {
            _our_max_frame_size = qb::protocol::http2::DEFAULT_MAX_FRAME_SIZE;
        }
        _preface_buffer.reserve(HTTP2_CONNECTION_PREFACE.size());
    }

    ~Http2Protocol() override = default;

    // Delete copy and move operations
    Http2Protocol(const Http2Protocol &)            = delete;
    Http2Protocol &operator=(const Http2Protocol &) = delete;
    Http2Protocol(Http2Protocol &&)                 = delete;
    Http2Protocol &operator=(Http2Protocol &&)      = delete;

    /**
     * @brief Get the last error code if protocol is in error state
     * @return Optional error code
     */
    [[nodiscard]] std::optional<ErrorCode>
    get_last_error_code() const {
        return _last_error_code;
    }

    /// Whether the connection ended because it was refused memory: for a frame it was reading, or for a header block it
    /// was writing. What a client tells the requests that end with it (Huly QB-1284).
    [[nodiscard]] bool
    refused_memory() const noexcept {
        return _memory_refused;
    }

    /**
     * @brief Get current frame header for error reporting
     * @return Reference to current frame header
     */
    [[nodiscard]] const FrameHeader &
    get_current_frame_header_for_error() const {
        return _current_frame_header;
    }

    /**
     * @brief Get the expected message size for current parser state
     * @return Number of bytes needed, or 0 if insufficient data
     */
    [[nodiscard]] std::size_t
    getMessageSize() noexcept override {
        const auto &in_buffer = this->_io.in();

        switch (_current_state) {
            case ParserState::EXPECTING_PREFACE: {
                const auto remaining_preface_needed = HTTP2_CONNECTION_PREFACE.size() - _preface_buffer.size();
                if (remaining_preface_needed == 0) {
                    return 0;
                }
                if (in_buffer.size() < remaining_preface_needed) {
                    return 0;
                }
                return remaining_preface_needed;
            }
            case ParserState::EXPECTING_FRAME_HEADER: {
                if (in_buffer.size() < FRAME_HEADER_SIZE) {
                    return 0;
                }
                return FRAME_HEADER_SIZE;
            }
            case ParserState::EXPECTING_FRAME_PAYLOAD: {
                if (_expected_payload_bytes == 0) {
                    return 0;
                }
                if (in_buffer.size() < _expected_payload_bytes) {
                    return 0;
                }
                return _expected_payload_bytes;
            }
            default:
                return 0;
        }
    }

    /**
     * @brief Process received message data
     * @param received_size Number of bytes received
     */
    void
    onMessage(std::size_t received_size) noexcept override {
        // Once the frame step is applied whole, whatever way it ends, the side protocol hears it (frame_applied(): the
        // client tells the streams that left, Huly QB-1284) -- never from inside a loop over its streams.
        struct applied_scope {
            Http2Protocol &self;
            ~applied_scope() {
                if constexpr (requires(SideProtocol &side) { side.frame_applied(); }) {
                    static_cast<SideProtocol &>(self).frame_applied();
                }
            }
        } const applied{*this};
        auto &in_buffer = this->_io.in();

        // onMessage is noexcept (AProtocol contract). Frame dispatch below
        // reaches HPACK decode, header validation and the side protocol's frame
        // handlers, any of which can throw (std::bad_alloc, validation errors).
        // Contain it so a throw fails the connection instead of escaping the
        // noexcept boundary and calling std::terminate.
        try {
            switch (_current_state) {
                case ParserState::EXPECTING_PREFACE: {
                    const auto bytes_to_copy = received_size;

                    if (bytes_to_copy > 0) {
                        if (in_buffer.size() < bytes_to_copy) {
                            this->not_ok(ErrorCode::INTERNAL_ERROR);
                            return;
                        }
                        _preface_buffer.insert(_preface_buffer.end(), in_buffer.cbegin(), in_buffer.cbegin() + bytes_to_copy);
                    }

                    if (_preface_buffer.size() == HTTP2_CONNECTION_PREFACE.size()) {
                        if (std::memcmp(_preface_buffer.data(), HTTP2_CONNECTION_PREFACE.data(), HTTP2_CONNECTION_PREFACE.size()) == 0) {
                            LOG_HTTP_DEBUG("HTTP/2 connection preface validated successfully");
                            _current_state = ParserState::EXPECTING_FRAME_HEADER;
                            if constexpr (qb::has_on<SideProtocol, qb::protocol::http2::PrefaceCompleteEvent>) {
                                static_cast<SideProtocol *>(this)->on(qb::protocol::http2::PrefaceCompleteEvent{});
                            }
                        } else {
                            LOG_HTTP_ERROR("Invalid HTTP/2 connection preface received");
                            this->not_ok(ErrorCode::PROTOCOL_ERROR);
                        }
                    } else if (_preface_buffer.size() > HTTP2_CONNECTION_PREFACE.size()) {
                        this->not_ok(ErrorCode::INTERNAL_ERROR);
                    }
                    break;
                }

                case ParserState::EXPECTING_FRAME_HEADER: {
                    if (received_size != FRAME_HEADER_SIZE) {
                        this->not_ok(ErrorCode::INTERNAL_ERROR);
                        return;
                    }
                    if (in_buffer.size() < FRAME_HEADER_SIZE) {
                        this->not_ok(ErrorCode::INTERNAL_ERROR);
                        return;
                    }
                    std::memcpy(&_current_frame_header, in_buffer.cbegin(), FRAME_HEADER_SIZE);

                    _expected_payload_bytes = _current_frame_header.get_payload_length();

                    if (_continuation_required) {
                        if (_current_frame_header.get_type() != FrameType::CONTINUATION
                            || _current_frame_header.get_stream_id() != _continuation_stream_id) {
                            this->not_ok(ErrorCode::PROTOCOL_ERROR);
                            static_cast<SideProtocol *>(this)->handle_framer_detected_error(
                                ErrorCode::PROTOCOL_ERROR, "Expected CONTINUATION frame for stream " + std::to_string(_continuation_stream_id),
                                _continuation_stream_id);
                            return;
                        }
                    }

                    // The three checks made on a frame's header alone, before it is dispatched: SETTINGS, PING and GOAWAY
                    // name the connection, never a stream (RFC 9113 §6.5, §6.7, §6.8), and a frame longer than the
                    // SETTINGS_MAX_FRAME_SIZE this endpoint advertised is refused before its payload is read (§4.2). Each is
                    // a connection error, ended with a GOAWAY of its code (§5.4.1) by the side's handle_framer_detected_error(),
                    // as every other error the frame layer reports. They called not_ok() alone: the client and the server
                    // closed the connection without a GOAWAY (Huly QB-1270).
                    if (_current_frame_header.get_type() == FrameType::SETTINGS && _current_frame_header.get_stream_id() != 0) [[unlikely]] {
                        (void) report_frame_error(ErrorCode::PROTOCOL_ERROR, "SETTINGS frame on non-zero stream_id",
                                                  _current_frame_header.get_stream_id());
                        return;
                    }

                    if ((_current_frame_header.get_type() == FrameType::PING || _current_frame_header.get_type() == FrameType::GOAWAY)
                        && _current_frame_header.get_stream_id() != 0) [[unlikely]] {
                        (void) report_frame_error(ErrorCode::PROTOCOL_ERROR,
                                                  _current_frame_header.get_type() == FrameType::PING ? "PING frame on non-zero stream_id"
                                                                                                      : "GOAWAY frame on non-zero stream_id",
                                                  _current_frame_header.get_stream_id());
                        return;
                    }

                    if (_expected_payload_bytes > get_our_max_frame_size()) [[unlikely]] {
                        LOG_HTTP_ERROR_PA(_current_frame_header.get_stream_id(),
                                          "Frame size " << _expected_payload_bytes << " exceeds limit " << get_our_max_frame_size());
                        (void) report_frame_error(ErrorCode::FRAME_SIZE_ERROR,
                                                  "Frame size " + std::to_string(_expected_payload_bytes) + " exceeds SETTINGS_MAX_FRAME_SIZE "
                                                      + std::to_string(get_our_max_frame_size()),
                                                  _current_frame_header.get_stream_id());
                        return;
                    }

                    if (!this->ok())
                        return;

                    if (_expected_payload_bytes == 0) {
                        handle_zero_payload_frame_dispatch();
                        if (this->ok()) {
                            _current_state = ParserState::EXPECTING_FRAME_HEADER;
                        }
                    } else {
                        _current_state = ParserState::EXPECTING_FRAME_PAYLOAD;
                    }
                    break;
                }

                case ParserState::EXPECTING_FRAME_PAYLOAD: {
                    if (received_size != _expected_payload_bytes) {
                        this->not_ok(ErrorCode::FRAME_SIZE_ERROR);
                        static_cast<SideProtocol *>(this)->handle_framer_detected_error(ErrorCode::FRAME_SIZE_ERROR, "Payload size incorrect",
                                                                                        _current_frame_header.get_stream_id());
                        return;
                    }

                    if (received_size == 0) {
                        // Zero-payload frame already handled
                    } else {
                        std::string_view payload_view(in_buffer.begin(), received_size);

                        if (!handle_payload_frame_dispatch(payload_view)) {
                            return;
                        }
                        _current_state          = ParserState::EXPECTING_FRAME_HEADER;
                        _expected_payload_bytes = 0;
                    }
                    break;
                }
                default:
                    this->not_ok(ErrorCode::INTERNAL_ERROR);
                    return;
            }
        } catch (const std::exception &e) {
            LOG_HTTP_ERROR("HTTP/2 frame processing threw: " << e.what());
            end_for_exception();
        } catch (...) {
            LOG_HTTP_ERROR("HTTP/2 frame processing threw an unknown exception");
            end_for_exception();
        }
    }

    /**
     * @brief Reset protocol parser state
     */
    void
    reset() noexcept override {
        _current_state = ParserState::EXPECTING_PREFACE;
        _preface_buffer.clear();
        _expected_payload_bytes = 0;
        _last_error_code.reset();
        _memory_refused         = false;
        _continuation_required  = false;
        _continuation_stream_id = 0;
        _queued_control_replies.clear(); // a new connection's output holds none of the last one's replies (Huly QB-1270)
        _no_progress_tokens             = ::qb::http2::protocol_limits::NO_PROGRESS_FRAME_BURST;
        _no_progress_second             = 0;
        _settings_unacknowledged        = 0;
        _pings_unacknowledged           = 0;
        _goaways_received               = 0;
        _goaway_received_last_stream_id = 0;
    }

protected:
    /**
     * @brief Write one PONG or SETTINGS ACK the peer solicited, unless MAX_QUEUED_CONTROL_REPLIES replies it solicited
     *        are still queued in the output (the PING and SETTINGS floods, CVE-2019-9512 / CVE-2019-9515; Huly
     *        QB-1270). Such a reply is exempt from flow control and costs the peer nothing, so a peer that solicits them
     *        and never reads would grow the output up to the io's write-buffer cap. A reply counts from the moment it is
     *        written until the socket has taken its LAST byte, and nothing the peer sends forgives it: a peer is cut
     *        when a thousand of its replies wait in the output at once, and only then -- one that reads them as they
     *        come never is, however many it solicits and whatever else it does. The guard counted the replies between
     *        two units of request (or response) progress: an octet of a body after every 999 PINGs held it at zero,
     *        and a connection kept alive by PINGs alone was closed at the 1001st.
     * @details The position of a reply is the io's count of bytes written plus what its output holds once the reply
     *          is in it (control_reply_end()): every frame the protocol writes moves the output, not the replies alone,
     *          and that count is the same across a partial write, a TLS record boundary and a compaction of the pipe.
     *          It is read here, when a reply is solicited -- the only moment the count decides anything -- and nowhere
     *          on the write path. Two consequences of counting what the OUTPUT holds: a reply waits behind whatever was
     *          written before it, a large response included, and the frames of one read are answered before the
     *          output is written, so the replies solicited within one read queue together. Modelled on nghttp2's
     *          max_outbound_ack (1000 too), which differs twice: it forgives an ACK when the frame leaves its queue to
     *          be serialized, not when the socket has taken it, and it sends ACKs ahead of the data it has queued.
     * @return `false`: the bound is reached and this reply is NOT written; the caller closes the connection with
     *         GOAWAY(ENHANCE_YOUR_CALM). `true` otherwise: the reply was written, or the connection has ended and nothing
     *         is (write_frame()).
     */
    template <typename Reply>
    [[nodiscard]] bool
    queue_control_reply(const Reply &reply) {
        if (control_replies_at_bound()) [[unlikely]] {
            return false;
        }
        if (write_frame(reply)) {
            control_reply_written();
        }
        return true;
    }

    /**
     * @brief Write one frame to the peer -- every frame the protocol writes but the GOAWAY that ends the connection goes
     *        through here -- unless the connection is ended (not ok()): after that GOAWAY nothing may follow, the endpoint
     *        closes the connection (RFC 9113 §5.4.1). A response the application sent to a request read before it, the
     *        trailers of an upload, a reset were written after it, and so was what an observer of the endpoint's own
     *        GOAWAY sent while it was dispatched (Huly QB-1270): the side ends the connection before it dispatches that
     *        GOAWAY, and nothing here writes once it has.
     * @return whether the frame was written
     * @throws std::bad_alloc The output is refused the memory of the frame: nothing of it is in the output (append_frame()).
     */
    template <typename Frame>
    bool
    write_frame(const Frame &frame) {
        if (!this->ok()) [[unlikely]] {
            return false;
        }
        append_frame(frame);
        return true;
    }

    /// Puts @p frame in the output whole, or not at all: refused memory between its header and its last octet, what was
    /// put of it is taken back, and the exception goes on. The peer reads frames one after the other, by the length each
    /// announces: a part of one left there, and the frame after it was read as its end (Huly QB-1284).
    template <typename Frame>
    void
    append_frame(const Frame &frame) {
        auto             &out    = this->_io.out();
        const std::size_t before = out.size();
        try {
            this->_io << frame;
        } catch (...) {
            if (out.size() > before) {
                out.free_back(out.size() - before);
            }
            throw;
        }
    }

    /// Encodes @p fields with @p encoder into @p block. An exception ends the connection: the encoder adds a field to its
    /// table as it encodes it, the peer to its own as it reads it, and a block that does not leave whole parts the two for
    /// every block after it (RFC 9113 §4.3, RFC 7541 §2.2). send_headers_with_continuation() and
    /// send_push_promise_with_continuation() hold the same rule for the frames of the block, and what else may ask for
    /// memory comes before the block is encoded (Huly QB-1284).
    template <typename Encoder, typename Fields>
    [[nodiscard]] bool
    encode_header_block(Encoder &encoder, const Fields &fields, std::vector<uint8_t> &block) {
        return whole_or_ended([&] { return encoder.encode(fields, block); });
    }

    /// Whether the GOAWAY the peer just sent is logged at WARN: one that carries an error, or one whose number on the
    /// connection is a power of two -- the 1st, 2nd, 4th, 8th and so on, the number in the line: a peer that sends
    /// them for ever leaves a bounded trace that still says how many came (admit_goaway(); Huly QB-1270).
    [[nodiscard]] bool
    goaway_logged_at_warn(ErrorCode error_code) const noexcept {
        return error_code != ErrorCode::NO_ERROR || std::has_single_bit(_goaways_received);
    }

    /// The two halves of queue_control_reply(), for a reply its caller writes itself -- the server's reset of a stream
    /// the client never opened, which may follow a response, and the client's reset of anything but a request in
    /// flight: whether MAX_QUEUED_CONTROL_REPLIES replies are still queued, once those the socket has taken are
    /// forgiven -- the next one is then not to be written.
    [[nodiscard]] bool
    control_replies_at_bound() noexcept {
        forgive_control_replies_taken();
        return _queued_control_replies.size() >= ::qb::http2::protocol_limits::MAX_QUEUED_CONTROL_REPLIES;
    }

    /// The reply just written is queued: it ends where the output ends now.
    void
    control_reply_written() {
        _queued_control_replies.push_back(control_reply_end());
    }

private:
    /// Forgive the replies the socket has taken whole. The output holds the bytes at the positions
    /// (taken, taken + queued] of what the io ever wrote: a reply whose end lies there is still queued, wholly or for
    /// its last bytes; any other has left. The difference is taken modulo the width of std::size_t, the type of the
    /// io's count (counts_bytes_written), so the test holds when that count wraps (a 32-bit one does every 4 GiB), and
    /// when the output was emptied without a write. An io that does not count what its socket took is forgiven all of
    /// them once its output is empty.
    void
    forgive_control_replies_taken() noexcept {
        if (_queued_control_replies.size() == 0) {
            return;
        }
        const std::size_t queued = this->_io.out().size();
        if constexpr (counts_bytes_written<IO_Handler>) {
            const std::size_t taken = static_cast<std::size_t>(this->_io.bytes_written());
            while (_queued_control_replies.size() != 0 && _queued_control_replies.front() - taken - 1 >= queued) {
                _queued_control_replies.pop_front();
            }
        } else if (queued == 0) {
            _queued_control_replies.clear();
        }
    }

    /// Where the frame just written ends: what the socket took so far plus what the output holds, the frame included.
    [[nodiscard]] std::size_t
    control_reply_end() noexcept {
        std::size_t end = this->_io.out().size();
        if constexpr (counts_bytes_written<IO_Handler>) {
            end += static_cast<std::size_t>(this->_io.bytes_written());
        }
        return end;
    }

protected:
    /**
     * @brief Send one header block as a HEADERS frame followed by as many CONTINUATION frames as
     *        the peer's SETTINGS_MAX_FRAME_SIZE requires (RFC 9113 §4.2, §6.10).
     * @details @p first_frame_flags (END_STREAM, typically) ride the HEADERS frame; END_HEADERS
     *          is set on the last frame of the block only. An empty block is one empty HEADERS
     *          frame. The frames are written back to back, so nothing can interleave with them.
     *          Every header block this protocol sends -- request and response headers, both
     *          sides' trailers -- goes through here (Huly QB-522).
     */
    [[nodiscard]] bool
    send_headers_with_continuation(uint32_t stream_id, uint8_t first_frame_flags, std::vector<uint8_t> &&encoded_header_block) {
        return whole_or_ended([&] { return write_headers(stream_id, first_frame_flags, std::move(encoded_header_block)); });
    }

    /**
     * @brief Send a PUSH_PROMISE header block: the PUSH_PROMISE frame (promised stream id + the
     *        first fragment) followed by CONTINUATION frames, each within the peer's
     *        SETTINGS_MAX_FRAME_SIZE (RFC 9113 §6.6, §6.10).
     * @details The 4-octet promised stream id counts against the first frame's size.
     */
    [[nodiscard]] bool
    send_push_promise_with_continuation(uint32_t associated_stream_id, uint32_t promised_stream_id,
                                        std::vector<uint8_t> &&encoded_header_block) {
        return whole_or_ended([&] { return write_push_promise(associated_stream_id, promised_stream_id, std::move(encoded_header_block)); });
    }

private:
    /// Runs @p step, one of a header block; an exception it leaves with ends the connection first, then goes on
    /// (encode_header_block()).
    template <typename Step>
    [[nodiscard]] bool
    whole_or_ended(Step &&step) {
        try {
            return std::forward<Step>(step)();
        } catch (...) {
            end_for_exception();
            throw;
        }
    }

    [[nodiscard]] bool
    write_headers(uint32_t stream_id, uint8_t first_frame_flags, std::vector<uint8_t> &&encoded_header_block) {
        const auto        max_fragment_size = static_cast<std::size_t>(std::max<uint32_t>(1, this->get_peer_max_frame_size()));
        const std::size_t first_size        = std::min(max_fragment_size, encoded_header_block.size());
        const bool        last_fragment     = first_size == encoded_header_block.size();

        Http2FrameData<HeadersFrame> headers_frame_data;
        headers_frame_data.header.type  = static_cast<uint8_t>(FrameType::HEADERS);
        headers_frame_data.header.flags = first_frame_flags;
        if (last_fragment) {
            headers_frame_data.header.flags |= FLAG_END_HEADERS;
        } else {
            headers_frame_data.header.flags &= static_cast<uint8_t>(~FLAG_END_HEADERS);
        }
        headers_frame_data.header.set_stream_id(stream_id);
        if (last_fragment) {
            // One frame carries the block: it is the fragment, moved, not copied (Huly QB-1215).
            headers_frame_data.payload.header_block_fragment = std::move(encoded_header_block);
        } else {
            headers_frame_data.payload.header_block_fragment.assign(encoded_header_block.begin(), encoded_header_block.begin() + first_size);
        }
        (void) this->write_frame(headers_frame_data);
        if (!this->ok()) {
            return false;
        }
        return last_fragment || send_continuation_frames(stream_id, encoded_header_block, first_size);
    }

    [[nodiscard]] bool
    write_push_promise(uint32_t associated_stream_id, uint32_t promised_stream_id, std::vector<uint8_t> &&encoded_header_block) {
        const auto max_frame_size =
            static_cast<std::size_t>(std::max<uint32_t>(PUSH_PROMISE_MIN_PAYLOAD_SIZE + 1, this->get_peer_max_frame_size()));
        const std::size_t first_size = std::min(max_frame_size - PUSH_PROMISE_MIN_PAYLOAD_SIZE, encoded_header_block.size());

        Http2FrameData<PushPromiseFrame> push_promise_frame_data;
        push_promise_frame_data.header.type  = static_cast<uint8_t>(FrameType::PUSH_PROMISE);
        push_promise_frame_data.header.flags = first_size == encoded_header_block.size() ? FLAG_END_HEADERS : 0;
        push_promise_frame_data.header.set_stream_id(associated_stream_id);
        push_promise_frame_data.payload.promised_stream_id = promised_stream_id;
        push_promise_frame_data.payload.header_block_fragment.assign(encoded_header_block.begin(), encoded_header_block.begin() + first_size);
        (void) this->write_frame(push_promise_frame_data);
        if (!this->ok()) {
            return false;
        }
        return send_continuation_frames(associated_stream_id, encoded_header_block, first_size);
    }

    /**
     * @brief The CONTINUATION frames carrying @p encoded_header_block from @p offset on, each at
     *        most the peer's SETTINGS_MAX_FRAME_SIZE, END_HEADERS on the last one. Nothing is sent
     *        when the first frame already carried the whole block.
     */
    [[nodiscard]] bool
    send_continuation_frames(uint32_t stream_id, const std::vector<uint8_t> &encoded_header_block, std::size_t offset) {
        const auto max_fragment_size = static_cast<std::size_t>(std::max<uint32_t>(1, this->get_peer_max_frame_size()));
        while (offset < encoded_header_block.size()) {
            const std::size_t fragment_size  = std::min(max_fragment_size, encoded_header_block.size() - offset);
            const bool        last_fragment  = (offset + fragment_size) == encoded_header_block.size();
            const auto        fragment_begin = encoded_header_block.begin() + static_cast<std::ptrdiff_t>(offset);

            Http2FrameData<ContinuationFrame> continuation_frame_data;
            continuation_frame_data.header.type  = static_cast<uint8_t>(FrameType::CONTINUATION);
            continuation_frame_data.header.flags = last_fragment ? FLAG_END_HEADERS : 0;
            continuation_frame_data.header.set_stream_id(stream_id);
            continuation_frame_data.payload.header_block_fragment.assign(fragment_begin,
                                                                         fragment_begin + static_cast<std::ptrdiff_t>(fragment_size));
            (void) this->write_frame(continuation_frame_data);
            if (!this->ok()) {
                return false;
            }
            offset += fragment_size;
        }
        return true;
    }

protected:
    /**
     * @brief Set protocol to error state without specific reason
     */
    void
    not_ok() noexcept override {
        _last_error_code.reset();
        Base::not_ok();
    }

    /// In a handler: ends the connection for the exception being handled, INTERNAL_ERROR, and notes whether it was for
    /// want of memory (refused_memory()).
    void
    end_for_exception() noexcept {
        try {
            throw;
        } catch (std::bad_alloc const &) {
            _memory_refused = true;
        } catch (...) {
        }
        this->not_ok(ErrorCode::INTERNAL_ERROR);
    }

    /**
     * @brief Set protocol to error state with specific error code
     * @param reason The HTTP/2 error code
     */
    void
    not_ok(ErrorCode reason) noexcept {
        if (reason != ErrorCode::NO_ERROR) {
            LOG_HTTP_ERROR("Protocol error: " << static_cast<int>(reason));
        }
        _last_error_code = reason;
        Base::not_ok();
    }

    /**
     * @brief Takes the token of one frame that makes no progress and draws no reply, and refuses the frame once none is
     *        left (protocol_limits::NO_PROGRESS_FRAME_BURST names the frames; the empty-frame flood, CVE-2019-9518; Huly
     *        QB-1270). The bucket holds NO_PROGRESS_FRAME_BURST tokens and regains NO_PROGRESS_FRAME_RATE for each second
     *        of the steady clock since it was last filled -- one second when that clock reads earlier than it did -- as
     *        nghttp2's glitch limiter does (nghttp2_ratelim_update()); with none left the frame is a connection error,
     *        GOAWAY(ENHANCE_YOUR_CALM), reported as the frame layer reports any (report_frame_error()). Such frames went
     *        through, each a dispatch with no reply, and nothing counted them. An IO handler that keeps its own clock
     *        (keeps_no_progress_clock) is read instead of the steady clock.
     * @return true when the frame is refused (the connection is ended), false when it may be dispatched
     */
    [[nodiscard]] bool
    refuse_no_progress_frame() {
        std::int64_t second = 0;
        if constexpr (keeps_no_progress_clock<IO_Handler>) {
            second = this->_io.no_progress_clock_seconds();
        } else {
            second = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
        }
        if (second != _no_progress_second) {
            const std::uint64_t elapsed = second > _no_progress_second ? static_cast<std::uint64_t>(second - _no_progress_second) : 1u;
            // As many seconds as the burst holds tokens regain it whole, whatever the clock's jump: the product cannot
            // wrap (nghttp2_ratelim_update() saturates likewise).
            const std::uint64_t tokens = elapsed >= ::qb::http2::protocol_limits::NO_PROGRESS_FRAME_BURST
                                             ? ::qb::http2::protocol_limits::NO_PROGRESS_FRAME_BURST
                                             : _no_progress_tokens + elapsed * ::qb::http2::protocol_limits::NO_PROGRESS_FRAME_RATE;
            _no_progress_tokens =
                static_cast<std::uint32_t>(std::min<std::uint64_t>(::qb::http2::protocol_limits::NO_PROGRESS_FRAME_BURST, tokens));
            _no_progress_second = second;
        }
        if (_no_progress_tokens != 0) {
            --_no_progress_tokens;
            return false;
        }
        return !report_frame_error(ErrorCode::ENHANCE_YOUR_CALM, "Excessive frames making no progress (flood)",
                                   _current_frame_header.get_stream_id());
    }

    /// The side wrote a SETTINGS (not an ACK) to the peer: its ACK answers it (protocol_limits::NO_PROGRESS_FRAME_BURST).
    void
    settings_sent() noexcept {
        ++_settings_unacknowledged;
    }

    /// The side wrote a PING (not an ACK) to the peer: its ACK answers it (protocol_limits::NO_PROGRESS_FRAME_BURST).
    void
    ping_sent() noexcept {
        ++_pings_unacknowledged;
    }

    /**
     * @brief Helper to report framing error and set not_ok state
     * @param error_code The error code
     * @param message Error message
     * @param stream_id Stream ID context
     * @return Always returns false for convenience in error paths
     */
    [[nodiscard]] bool
    report_frame_error(ErrorCode error_code, const std::string &message, uint32_t stream_id = 0) {
        this->not_ok(error_code);
        static_cast<SideProtocol *>(this)->handle_framer_detected_error(error_code, message, stream_id);
        return false;
    }

    /**
     * @brief Helper to validate frame payload size
     * @param expected_size Expected payload size
     * @param actual_size Actual payload size
     * @param frame_type_name Frame type name for error message
     * @param stream_id Stream ID context
     * @return false if validation fails, true otherwise
     */
    [[nodiscard]] bool
    validate_payload_size(std::size_t expected_size, std::size_t actual_size, const std::string &frame_type_name, uint32_t stream_id) {
        if (expected_size != actual_size) {
            return report_frame_error(ErrorCode::FRAME_SIZE_ERROR, frame_type_name + " frame payload incorrect size.", stream_id);
        }
        return true;
    }

    /**
     * @brief Helper to validate minimum payload size
     * @param min_size Minimum expected payload size
     * @param actual_size Actual payload size
     * @param frame_type_name Frame type name for error message
     * @param stream_id Stream ID context
     * @return false if validation fails, true otherwise
     */
    [[nodiscard]] bool
    validate_min_payload_size(std::size_t min_size, std::size_t actual_size, const std::string &frame_type_name, uint32_t stream_id) {
        if (actual_size < min_size) {
            return report_frame_error(ErrorCode::FRAME_SIZE_ERROR, frame_type_name + " frame payload too short.", stream_id);
        }
        return true;
    }

    /**
     * @brief Helper to validate padded frame structure
     * @param p_data Pointer to payload data
     * @param p_len Payload length
     * @param frame_type_name Frame type name for error message
     * @param stream_id Stream ID context
     * @return Pair<pad_length, success>
     */
    [[nodiscard]] std::pair<uint8_t, bool>
    validate_padded_frame(const uint8_t *&p_data, std::size_t &p_len, const std::string &frame_type_name, uint32_t stream_id) {
        if (p_len == 0) {
            (void) report_frame_error(ErrorCode::FRAME_SIZE_ERROR, "Padded " + frame_type_name + " frame too short for Pad Length.", stream_id);
            return {0, false};
        }

        uint8_t pad_length = p_data[0];
        p_data++;
        p_len--;

        if (pad_length > p_len) {
            (void) report_frame_error(ErrorCode::PROTOCOL_ERROR, "Pad Length in " + frame_type_name + " frame exceeds payload size.",
                                      stream_id);
            return {0, false};
        }

        return {pad_length, true};
    }

    /**
     * @brief Send a frame to the peer
     * @tparam FramePayloadType The frame payload type
     * @param header Frame header
     * @param payload Frame payload
     * @param payload_size_for_header Size to set in header
     * @return true if send succeeded, false otherwise
     */
    template <typename FramePayloadType>
    [[nodiscard]] bool
    send_frame_internal(const FrameHeader &header, const FramePayloadType &payload, std::size_t payload_size_for_header) {
        Http2FrameData<FramePayloadType> frame_to_send;
        frame_to_send.header = header;
        frame_to_send.header.set_payload_length(static_cast<uint32_t>(payload_size_for_header));
        frame_to_send.payload = payload;

        if constexpr (qb::has_on_r<IO_Handler, IO_Handler &, Http2FrameData<FramePayloadType>>) {
            (void) this->write_frame(frame_to_send);
        } else {
            this->not_ok(ErrorCode::INTERNAL_ERROR);
            return false;
        }
        return this->ok();
    }

    /**
     * @brief Handle connection-level error
     * @param error_code The error code
     * @param debug_message Error description
     */
    void
    on_connection_error(ErrorCode error_code, const std::string &debug_message) {
        if constexpr (qb::has_on<SideProtocol, ErrorCode, const std::string &>) {
            static_cast<SideProtocol *>(this)->on_connection_error(error_code, debug_message);
        } else {
            // Default implementation
            this->not_ok(error_code);
        }
    }

    /**
     * @brief Handle stream-level error
     * @param stream_id The stream ID
     * @param error_code The error code
     * @param debug_message Error description
     */
    void
    on_stream_error(uint32_t stream_id, ErrorCode error_code, const std::string &debug_message) {
        if constexpr (qb::has_on<SideProtocol, uint32_t, ErrorCode, const std::string &>) {
            static_cast<SideProtocol *>(this)->on_stream_error(stream_id, error_code, debug_message);
        } else {
            // Default implementation
            this->not_ok(error_code);
        }
    }

    /**
     * @brief Handle error detected by framer: a connection error, which both sides end with a GOAWAY of its code (the
     *        stream errors take the side's on_stream_frame_error(); Huly QB-1270)
     * @param reason Error code
     * @param message Error message
     * @param stream_id_context The frame's stream, 0 for stream 0: context only, never a stream to reset
     */
    void
    handle_framer_detected_error(ErrorCode reason, const std::string &message, uint32_t stream_id_context) {
        if constexpr (qb::has_on<SideProtocol, ErrorCode, const std::string &, uint32_t>) {
            static_cast<SideProtocol *>(this)->handle_framer_detected_error(reason, message, stream_id_context);
        }
        // No default implementation needed - derived classes handle this
    }

    /**
     * @brief Get our advertised max frame size
     * @return Max frame size in bytes
     */
    [[nodiscard]] uint32_t
    get_our_max_frame_size() const noexcept {
        return _our_max_frame_size;
    }

    /**
     * @brief Get last peer-initiated stream ID processed in GOAWAY
     * @return Stream ID
     */
    [[nodiscard]] uint32_t
    get_last_peer_initiated_stream_id_processed_in_goaway() const noexcept {
        return _last_peer_initiated_stream_id_processed_in_goaway;
    }

    /**
     * @brief Set last peer-initiated stream ID processed in GOAWAY
     * @param stream_id Stream ID to set
     */
    void
    set_last_peer_initiated_stream_id_processed_in_goaway(uint32_t stream_id) noexcept {
        _last_peer_initiated_stream_id_processed_in_goaway = stream_id;
    }

    /**
     * @brief Get peer's max frame size setting
     * @return Max frame size in bytes
     */
    [[nodiscard]] uint32_t
    get_peer_max_frame_size() const noexcept {
        return _peer_max_frame_size;
    }

    /**
     * @brief Set peer's max frame size setting
     * @param size Frame size to set (will be clamped to valid range)
     */
    void
    set_peer_max_frame_size(uint32_t size) noexcept {
        _peer_max_frame_size = std::max(qb::protocol::http2::DEFAULT_MAX_FRAME_SIZE, std::min(size, qb::protocol::http2::MAX_FRAME_SIZE_LIMIT));
    }

    /**
     * @brief Check if all relevant streams are closed (for graceful shutdown)
     * @param last_processed_peer_stream_id Last processed peer stream ID
     * @return true if all streams are closed
     */
    [[nodiscard]] bool
    are_all_relevant_streams_closed(uint32_t last_processed_peer_stream_id) const {
        if constexpr (qb::has_on_r<SideProtocol, bool, uint32_t>) {
            return static_cast<const SideProtocol *>(this)->are_all_relevant_streams_closed(last_processed_peer_stream_id);
        } else {
            // Default implementation
            return true;
        }
    }

private:
    /**
     * @brief The header-block state a HEADERS, PUSH_PROMISE or CONTINUATION frame leaves the
     *        framer in, once the side protocol has taken its fragment.
     * @details RFC 9113 §6.10: until a frame carrying END_HEADERS, the next frame on the
     *          connection must be a CONTINUATION on the same stream; END_HEADERS ends the block.
     *          The fragment's size plays no part: an EMPTY fragment opens or closes a block
     *          exactly like a non-empty one. One transition for every such frame and both
     *          dispatch paths (zero-length payload or not), so an empty final CONTINUATION no
     *          longer leaves the framer waiting for another one (Huly QB-497) and an empty
     *          HEADERS without END_HEADERS no longer escapes the CONTINUATION gate.
     */
    void
    track_header_block_after_dispatch() noexcept {
        if (!this->ok()) {
            return;
        }
        if (_current_frame_header.flags & FLAG_END_HEADERS) {
            _continuation_required  = false;
            _continuation_stream_id = 0;
        } else {
            _continuation_required  = true;
            _continuation_stream_id = _current_frame_header.get_stream_id();
        }
    }

    /**
     * @brief Handle frames with zero payload
     */
    void
    handle_zero_payload_frame_dispatch() {
        if (!this->ok())
            return;

        switch (_current_frame_header.get_type()) {
            case FrameType::SETTINGS:
                if (_current_frame_header.flags & FLAG_ACK) {
                    // An ACK that answers no SETTINGS this endpoint sent makes no progress (Huly QB-1270).
                    if (_settings_unacknowledged != 0) {
                        --_settings_unacknowledged;
                    } else if (refuse_no_progress_frame()) {
                        break;
                    }
                    Http2FrameData<SettingsFrame> settings_ack_frame;
                    settings_ack_frame.header = _current_frame_header;
                    static_cast<SideProtocol *>(this)->on(std::move(settings_ack_frame));
                } else {
                    Http2FrameData<SettingsFrame> settings_frame;
                    settings_frame.header = _current_frame_header;
                    static_cast<SideProtocol *>(this)->on(std::move(settings_frame));
                }
                break;

            case FrameType::PING:
                // PING frame payload MUST be 8 octets. Zero payload is FRAME_SIZE_ERROR.
                this->not_ok(ErrorCode::FRAME_SIZE_ERROR);
                static_cast<SideProtocol *>(this)->handle_framer_detected_error(ErrorCode::FRAME_SIZE_ERROR, "PING frame with zero payload.",
                                                                                _current_frame_header.get_stream_id());
                break;

            case FrameType::HEADERS: {
                // A PADDED or PRIORITY HEADERS of no octet has no room for its Pad Length or its priority fields: too
                // small for its mandatory data, and a frame carrying a field block, so a connection error (RFC 9113 §4.2).
                // It was dispatched as an empty block (Huly QB-1270).
                if (_current_frame_header.flags & (FLAG_PADDED | FLAG_PRIORITY)) [[unlikely]] {
                    (void) report_frame_error(ErrorCode::FRAME_SIZE_ERROR,
                                              (_current_frame_header.flags & FLAG_PADDED)
                                                  ? "Padded HEADERS frame too short for Pad Length."
                                                  : "HEADERS with PRIORITY flag frame payload too short.",
                                              _current_frame_header.get_stream_id());
                    break;
                }
                if (!(_current_frame_header.flags & FLAG_END_STREAM) && refuse_no_progress_frame()) {
                    break;
                }
                Http2FrameData<HeadersFrame> hf;
                hf.header = _current_frame_header;
                static_cast<SideProtocol *>(this)->on(std::move(hf));
                track_header_block_after_dispatch(); // an empty fragment opens a block too
            } break;

            case FrameType::DATA: {
                // A PADDED DATA of no octet has no room for its Pad Length (§4.2): it was dispatched as an empty DATA (Huly
                // QB-1270).
                if (_current_frame_header.flags & FLAG_PADDED) [[unlikely]] {
                    (void) report_frame_error(ErrorCode::FRAME_SIZE_ERROR, "Padded DATA frame too short for Pad Length.",
                                              _current_frame_header.get_stream_id());
                    break;
                }
                if (!(_current_frame_header.flags & FLAG_END_STREAM) && refuse_no_progress_frame()) {
                    break;
                }
                Http2FrameData<DataFrame> df;
                df.header = _current_frame_header;
                static_cast<SideProtocol *>(this)->on(std::move(df));
            } break;

            // Frames that MUST have a non-zero payload according to RFC 9113 if type is known:
            case FrameType::PRIORITY: // Payload: 5 octets; any other size is a STREAM error (RFC 9113 §6.3, Huly QB-1270)
                if constexpr (requires(SideProtocol &side) { side.on_stream_frame_error(ErrorCode::FRAME_SIZE_ERROR, std::string{}, 1u); }) {
                    if (_current_frame_header.get_stream_id() != 0) {
                        static_cast<SideProtocol *>(this)->on_stream_frame_error(
                            ErrorCode::FRAME_SIZE_ERROR, "PRIORITY frame with zero payload.", _current_frame_header.get_stream_id());
                        break;
                    }
                }
                [[fallthrough]];
            case FrameType::RST_STREAM:    // Payload: 4 octets
            case FrameType::GOAWAY:        // Payload: Min 8 octets
            case FrameType::WINDOW_UPDATE: // Payload: 4 octets
                // The payload is empty here. None of these frame types can
                // omit its required fields. Report the size error before
                // dispatching a payload to the client or server.
                //
                // PUSH_PROMISE has a separate size check below.
                // An empty CONTINUATION can end a block. Without END_HEADERS
                // it counts against the limit on frames that make no progress.
                this->not_ok(ErrorCode::FRAME_SIZE_ERROR);
                static_cast<SideProtocol *>(this)->handle_framer_detected_error(
                    ErrorCode::FRAME_SIZE_ERROR,
                    "Frame type " + std::to_string(static_cast<int>(_current_frame_header.get_type()))
                        + " received with mandatory zero payload.",
                    _current_frame_header.get_stream_id());
                break;

            case FrameType::PUSH_PROMISE: // Requires at least Promised Stream ID (4 octets)
                this->not_ok(ErrorCode::FRAME_SIZE_ERROR);
                static_cast<SideProtocol *>(this)->handle_framer_detected_error(
                    ErrorCode::FRAME_SIZE_ERROR, "PUSH_PROMISE frame with zero payload.", _current_frame_header.get_stream_id());
                break;

            case FrameType::CONTINUATION: {
                if (!(_current_frame_header.flags & FLAG_END_HEADERS) && refuse_no_progress_frame()) {
                    break;
                }
                Http2FrameData<ContinuationFrame> cf;
                cf.header = _current_frame_header;
                static_cast<SideProtocol *>(this)->on(std::move(cf));
                track_header_block_after_dispatch(); // an empty final fragment ends the block too
            } break;

            default:
                // An unknown type alone is no error. Ignore this empty frame
                // without calling a handler for a known frame type.
                // It still counts against the limit on frames that make
                // no progress. The limit applies across frame types and
                // can end the connection even when each frame is legal.
                // The return value is unused because dispatch ends here.
                (void) refuse_no_progress_frame();
                break;
        }
    }

    /**
     * @brief Parse and dispatch frame payloads
     * @param payload_view View of the payload data
     * @return true if parsing succeeded, false on error
     */
    [[nodiscard]] bool
    handle_payload_frame_dispatch(std::string_view payload_view) {
        if (!this->ok())
            return false;

        const uint8_t *payload_data = reinterpret_cast<const uint8_t *>(payload_view.data());
        std::size_t    payload_size = payload_view.size();

        switch (_current_frame_header.get_type()) {
            case FrameType::DATA:
                return handle_data_frame_payload(payload_data, payload_size);
            case FrameType::HEADERS:
                return handle_headers_frame_payload(payload_data, payload_size);
            case FrameType::PRIORITY:
                return handle_priority_frame_payload(payload_data, payload_size);
            case FrameType::RST_STREAM:
                return handle_rst_stream_frame_payload(payload_data, payload_size);
            case FrameType::SETTINGS:
                return handle_settings_frame_payload(payload_data, payload_size);
            case FrameType::PUSH_PROMISE:
                return handle_push_promise_frame_payload(payload_data, payload_size);
            case FrameType::PING:
                return handle_ping_frame_payload(payload_data, payload_size);
            case FrameType::GOAWAY:
                return handle_goaway_frame_payload(payload_data, payload_size);
            case FrameType::WINDOW_UPDATE:
                return handle_window_update_frame_payload(payload_data, payload_size);
            case FrameType::CONTINUATION:
                return handle_continuation_frame_payload(payload_data, payload_size);
            default:
                // Unknown frame type - ignore per RFC 9113 (§4.1), one token of the bucket of the frames that make no
                // progress taken, as in nghttp2 (Huly QB-1270)
                return !refuse_no_progress_frame();
        }
    }

    /**
     * @brief Handle DATA frame payload parsing
     */
    [[nodiscard]] bool
    handle_data_frame_payload(const uint8_t *payload_data, std::size_t payload_size) {
        Http2FrameData<DataFrame> data_f;
        data_f.header         = _current_frame_header;
        const uint8_t *p_data = payload_data;
        std::size_t    p_len  = payload_size;

        if (_current_frame_header.flags & FLAG_PADDED) {
            auto [pad_length, success] = validate_padded_frame(p_data, p_len, "DATA", _current_frame_header.get_stream_id());
            if (!success)
                return false;

            data_f.payload.data_payload.assign(p_data, p_data + (p_len - pad_length));
            // The Pad Length octet (1) + the pad_length padding bytes are stripped from
            // data_payload but still count against flow control (RFC 9113 §6.1).
            data_f.payload.padding_size = static_cast<std::size_t>(1) + pad_length;
            // Padding alone is an empty DATA: a token of the bucket of the frames that make no progress unless it ends the stream (Huly
            // QB-1270).
            if (data_f.payload.data_payload.empty() && !(_current_frame_header.flags & FLAG_END_STREAM) && refuse_no_progress_frame()) {
                return false;
            }
        } else {
            data_f.payload.data_payload.assign(payload_data, payload_data + payload_size);
        }

        static_cast<SideProtocol *>(this)->on(std::move(data_f));
        return true;
    }

    /**
     * @brief Handle HEADERS frame payload parsing
     */
    [[nodiscard]] bool
    handle_headers_frame_payload(const uint8_t *payload_data, std::size_t payload_size) {
        Http2FrameData<HeadersFrame> headers_f;
        headers_f.header          = _current_frame_header;
        const uint8_t *p_data     = payload_data;
        std::size_t    p_len      = payload_size;
        uint8_t        pad_length = 0;

        if (_current_frame_header.flags & FLAG_PADDED) {
            auto [pad_len, success] = validate_padded_frame(p_data, p_len, "HEADERS", _current_frame_header.get_stream_id());
            if (!success)
                return false;
            pad_length = pad_len;
        }

        if (_current_frame_header.flags & FLAG_PRIORITY) {
            // Validate against p_len (the pad-length byte already consumed by
            // validate_padded_frame), not the original payload_size. Using
            // payload_size was off by one: with FLAG_PADDED, payload_size ==
            // 5 + pad_length passed this check yet left p_len - pad_length to
            // underflow below (SIZE_MAX header_block_size -> OOB read).
            if (!validate_min_payload_size(5 + pad_length, p_len, "HEADERS with PRIORITY flag", _current_frame_header.get_stream_id())) {
                return false;
            }

            Http2PriorityData pri_data;
            uint32_t          stream_dep_raw = extract_uint32_be(p_data);
            pri_data.exclusive_dependency    = (stream_dep_raw >> 31) & 0x1;
            pri_data.stream_dependency       = stream_dep_raw & 0x7FFFFFFF;
            pri_data.weight                  = p_data[4];
            headers_f.payload.priority_info  = pri_data;
            p_data += 5;
            p_len -= 5;
        }

        std::size_t header_block_size = p_len - pad_length;
        // Padding and priority fields alone are an empty HEADERS: a token of the bucket of the frames that make no progress unless it ends the
        // stream (Huly QB-1270).
        if (header_block_size == 0 && !(_current_frame_header.flags & FLAG_END_STREAM) && refuse_no_progress_frame()) {
            return false;
        }
        headers_f.payload.header_block_fragment.assign(p_data, p_data + header_block_size);
        static_cast<SideProtocol *>(this)->on(std::move(headers_f));
        track_header_block_after_dispatch();
        return true;
    }

    /**
     * @brief Handle PRIORITY frame payload parsing
     */
    [[nodiscard]] bool
    handle_priority_frame_payload(const uint8_t *payload_data, std::size_t payload_size) {
        // A PRIORITY that is not 5 octets is a STREAM error (RFC 9113 §6.3): a side that handles stream frame errors gets it
        // and the frame layer reads on; it ended the connection, without a GOAWAY (Huly QB-1270).
        if constexpr (requires(SideProtocol &side) { side.on_stream_frame_error(ErrorCode::FRAME_SIZE_ERROR, std::string{}, 1u); }) {
            if (payload_size != 5 && _current_frame_header.get_stream_id() != 0) {
                static_cast<SideProtocol *>(this)->on_stream_frame_error(ErrorCode::FRAME_SIZE_ERROR, "PRIORITY frame payload incorrect size.",
                                                                         _current_frame_header.get_stream_id());
                return true;
            }
        }
        if (!validate_payload_size(5, payload_size, "PRIORITY", _current_frame_header.get_stream_id())) {
            return false;
        }

        // A signal this endpoint ignores (RFC 9113 §5.3.2): one token of the bucket of the frames that make no progress,
        // as in nghttp2 (Huly QB-1270).
        if (refuse_no_progress_frame()) {
            return false;
        }
        Http2FrameData<PriorityFrame> priority_f;
        priority_f.header                                     = _current_frame_header;
        uint32_t stream_dep_raw                               = extract_uint32_be(payload_data);
        priority_f.payload.priority_data.exclusive_dependency = (stream_dep_raw >> 31) & 0x1;
        priority_f.payload.priority_data.stream_dependency    = stream_dep_raw & 0x7FFFFFFF;
        priority_f.payload.priority_data.weight               = payload_data[4];

        static_cast<SideProtocol *>(this)->on(std::move(priority_f));
        return true;
    }

    /**
     * @brief Handle RST_STREAM frame payload parsing
     */
    [[nodiscard]] bool
    handle_rst_stream_frame_payload(const uint8_t *payload_data, std::size_t payload_size) {
        if (!validate_payload_size(4, payload_size, "RST_STREAM", _current_frame_header.get_stream_id())) {
            return false;
        }

        Http2FrameData<RstStreamFrame> rst_f;
        rst_f.header             = _current_frame_header;
        rst_f.payload.error_code = static_cast<ErrorCode>(extract_uint32_be(payload_data));

        static_cast<SideProtocol *>(this)->on(std::move(rst_f));
        return true;
    }

    /**
     * @brief Handle SETTINGS frame payload parsing
     */
    [[nodiscard]] bool
    handle_settings_frame_payload(const uint8_t *payload_data, std::size_t payload_size) {
        if (_current_frame_header.flags & FLAG_ACK) {
            return report_frame_error(ErrorCode::FRAME_SIZE_ERROR, "SETTINGS ACK frame with payload.", _current_frame_header.get_stream_id());
        }

        if (payload_size % 6 != 0) {
            return report_frame_error(ErrorCode::FRAME_SIZE_ERROR, "SETTINGS frame payload size not a multiple of 6.",
                                      _current_frame_header.get_stream_id());
        }

        Http2FrameData<SettingsFrame> settings_f;
        settings_f.header = _current_frame_header;
        settings_f.payload.entries.reserve(payload_size / 6);

        for (size_t i = 0; i < payload_size; i += 6) {
            SettingsFrameEntry entry;
            entry.identifier = static_cast<Http2SettingIdentifier>(extract_uint16_be(payload_data + i));
            entry.value      = extract_uint32_be(payload_data + i + 2);
            settings_f.payload.entries.push_back(entry);
        }

        static_cast<SideProtocol *>(this)->on(std::move(settings_f));
        return true;
    }

    /**
     * @brief Handle PUSH_PROMISE frame payload parsing
     */
    [[nodiscard]] bool
    handle_push_promise_frame_payload(const uint8_t *payload_data, std::size_t payload_size) {
        Http2FrameData<PushPromiseFrame> pp_f;
        pp_f.header               = _current_frame_header;
        const uint8_t *p_data     = payload_data;
        std::size_t    p_len      = payload_size;
        uint8_t        pad_length = 0;

        if (_current_frame_header.flags & FLAG_PADDED) {
            auto [pad_len, success] = validate_padded_frame(p_data, p_len, "PUSH_PROMISE", _current_frame_header.get_stream_id());
            if (!success)
                return false;
            pad_length = pad_len;
        }

        // Validate against p_len (pad-length byte already consumed), not the
        // original payload_size: the latter was off by one and let
        // p_len - pad_length underflow below (SIZE_MAX -> OOB read).
        if (!validate_min_payload_size(4 + pad_length, p_len, "PUSH_PROMISE", _current_frame_header.get_stream_id())) {
            return false;
        }

        pp_f.payload.promised_stream_id = extract_uint31_be(p_data); // Masks R bit automatically
        p_data += 4;
        p_len -= 4;
        pp_f.payload.header_block_fragment.assign(p_data, p_data + (p_len - pad_length));

        static_cast<SideProtocol *>(this)->on(std::move(pp_f));
        track_header_block_after_dispatch();
        return true;
    }

    /**
     * @brief Handle PING frame payload parsing
     */
    [[nodiscard]] bool
    handle_ping_frame_payload(const uint8_t *payload_data, std::size_t payload_size) {
        if (!validate_payload_size(8, payload_size, "PING", _current_frame_header.get_stream_id())) {
            return false;
        }

        // An ACK that answers no PING this endpoint sent makes no progress (Huly QB-1270).
        if (_current_frame_header.flags & FLAG_ACK) {
            if (_pings_unacknowledged != 0) {
                --_pings_unacknowledged;
            } else if (refuse_no_progress_frame()) {
                return false;
            }
        }
        Http2FrameData<PingFrame> ping_f;
        ping_f.header = _current_frame_header;
        std::copy(payload_data, payload_data + payload_size, ping_f.payload.opaque_data.begin());

        static_cast<SideProtocol *>(this)->on(std::move(ping_f));
        return true;
    }

    /**
     * @brief Handle GOAWAY frame payload parsing
     */
    [[nodiscard]] bool
    handle_goaway_frame_payload(const uint8_t *payload_data, std::size_t payload_size) {
        if (!validate_min_payload_size(8, payload_size, "GOAWAY", _current_frame_header.get_stream_id())) {
            return false;
        }

        Http2FrameData<GoAwayFrame> goaway_f;
        goaway_f.header                 = _current_frame_header;
        goaway_f.payload.last_stream_id = extract_uint31_be(payload_data); // Masks R bit automatically
        goaway_f.payload.error_code     = static_cast<ErrorCode>(extract_uint32_be(payload_data + 4));

        if (!admit_goaway(goaway_f.payload.last_stream_id, goaway_f.payload.error_code)) {
            return this->ok(); // a repeat that changes nothing, ignored; or refused, the connection ended
        }

        if (payload_size > 8) {
            goaway_f.payload.additional_debug_data.assign(payload_data + 8, payload_data + payload_size);
        }

        static_cast<SideProtocol *>(this)->on(std::move(goaway_f));
        return true;
    }

    /**
     * @brief Whether a GOAWAY the peer sent is dispatched to the side. RFC 9113 §6.8 lets an endpoint send more than one
     *        "if circumstances change" -- a graceful shutdown's notice, then the last-stream-id it settles on, or an
     *        error after a NO_ERROR -- and forbids it to raise the last-stream-id. The first is dispatched. Each one after
     *        it takes a token of the bucket of the frames that make no progress (refuse_no_progress_frame()), so that a
     *        peer that sends them for ever is cut while one that sends two or three never is; one that raises the
     *        last-stream-id is a connection error of type PROTOCOL_ERROR, as in nghttp2
     *        (nghttp2_session_on_goaway_received()); one that changes nothing -- the same last-stream-id, NO_ERROR -- is
     *        not dispatched again. A GOAWAY is logged at WARN when it carries an error or when its number on the
     *        connection is a power of two (goaway_logged_at_warn()): here when it is ignored, by the side when it is
     *        dispatched. Every copy was dispatched, the side's handler and the stock sessions each logging it at WARN,
     *        and none was counted (Huly QB-1270). nghttp2 also refuses a last-stream-id of the wrong parity, one naming
     *        the sender's own streams; qb does not: the side takes it as the bound it names.
     * @return true to dispatch it; false when it is ignored or refused (refused: the connection is ended)
     */
    [[nodiscard]] bool
    admit_goaway(uint32_t last_stream_id, ErrorCode error_code) {
        if (_goaways_received++ != 0) {
            if (last_stream_id > _goaway_received_last_stream_id) [[unlikely]] {
                return report_frame_error(ErrorCode::PROTOCOL_ERROR, "GOAWAY last-stream-id increased", 0);
            }
            if (refuse_no_progress_frame()) {
                return false;
            }
            if (last_stream_id == _goaway_received_last_stream_id && error_code == ErrorCode::NO_ERROR) {
                if (goaway_logged_at_warn(error_code)) {
                    LOG_HTTP_WARN_PA(0, "Received GOAWAY #" << _goaways_received << " on this connection, the same as the last: ignored");
                }
                return false;
            }
        }
        _goaway_received_last_stream_id = last_stream_id;
        return true;
    }

    /**
     * @brief Handle WINDOW_UPDATE frame payload parsing
     */
    [[nodiscard]] bool
    handle_window_update_frame_payload(const uint8_t *payload_data, std::size_t payload_size) {
        if (!validate_payload_size(4, payload_size, "WINDOW_UPDATE", _current_frame_header.get_stream_id())) {
            return false;
        }

        Http2FrameData<WindowUpdateFrame> wu_f;
        wu_f.header                        = _current_frame_header;
        wu_f.payload.window_size_increment = extract_uint31_be(payload_data); // Masks R bit automatically

        // Validate window size increment
        if (wu_f.payload.window_size_increment == 0) {
            // On a stream, a STREAM error (RFC 9113 §6.9), as for a short PRIORITY; on the connection, the connection's.
            if constexpr (requires(SideProtocol &side) { side.on_stream_frame_error(ErrorCode::PROTOCOL_ERROR, std::string{}, 1u); }) {
                if (_current_frame_header.get_stream_id() != 0) {
                    static_cast<SideProtocol *>(this)->on_stream_frame_error(ErrorCode::PROTOCOL_ERROR, "WINDOW_UPDATE with zero increment",
                                                                             _current_frame_header.get_stream_id());
                    return true;
                }
            }
            return report_frame_error(ErrorCode::PROTOCOL_ERROR, "WINDOW_UPDATE with zero increment", _current_frame_header.get_stream_id());
        }

        // Unreachable while `extract_uint31_be` masks the reserved bit, and kept only
        // as a guard should that ever change. It is NOT the RFC 9113 section 6.9.1
        // check: that rule is about the window *after* the increment is applied, so it
        // necessarily lives at the application sites (see the `MAX_WINDOW_SIZE_LIMIT -
        // increment` tests in server.h/client.h), never here.
        if (wu_f.payload.window_size_increment > 0x7FFFFFFF) {
            return report_frame_error(ErrorCode::FLOW_CONTROL_ERROR, "WINDOW_UPDATE increment exceeds maximum",
                                      _current_frame_header.get_stream_id());
        }

        static_cast<SideProtocol *>(this)->on(std::move(wu_f));
        return true;
    }

    /**
     * @brief Handle CONTINUATION frame payload parsing
     */
    [[nodiscard]] bool
    handle_continuation_frame_payload(const uint8_t *payload_data, std::size_t payload_size) {
        Http2FrameData<ContinuationFrame> cont_f;
        cont_f.header = _current_frame_header;
        cont_f.payload.header_block_fragment.assign(payload_data, payload_data + payload_size);

        static_cast<SideProtocol *>(this)->on(std::move(cont_f));
        track_header_block_after_dispatch();
        return true;
    }

}; // class Http2Protocol

} // namespace qb::protocol::http2

namespace qb::allocator {

// --- Declarations for Http2FrameData<T> Specializations ---
template <>
pipe<char> &pipe<char>::put<qb::protocol::http2::Http2FrameData<qb::protocol::http2::DataFrame>>(
    const qb::protocol::http2::Http2FrameData<qb::protocol::http2::DataFrame> &frame_to_send);

template <>
pipe<char> &pipe<char>::put<qb::protocol::http2::Http2FrameData<qb::protocol::http2::HeadersFrame>>(
    const qb::protocol::http2::Http2FrameData<qb::protocol::http2::HeadersFrame> &frame_to_send);

template <>
pipe<char> &pipe<char>::put<qb::protocol::http2::Http2FrameData<qb::protocol::http2::PriorityFrame>>(
    const qb::protocol::http2::Http2FrameData<qb::protocol::http2::PriorityFrame> &frame_to_send);

template <>
pipe<char> &pipe<char>::put<qb::protocol::http2::Http2FrameData<qb::protocol::http2::RstStreamFrame>>(
    const qb::protocol::http2::Http2FrameData<qb::protocol::http2::RstStreamFrame> &frame_to_send);

template <>
pipe<char> &pipe<char>::put<qb::protocol::http2::Http2FrameData<qb::protocol::http2::SettingsFrame>>(
    const qb::protocol::http2::Http2FrameData<qb::protocol::http2::SettingsFrame> &frame_to_send);

template <>
pipe<char> &pipe<char>::put<qb::protocol::http2::Http2FrameData<qb::protocol::http2::PushPromiseFrame>>(
    const qb::protocol::http2::Http2FrameData<qb::protocol::http2::PushPromiseFrame> &frame_to_send);

template <>
pipe<char> &pipe<char>::put<qb::protocol::http2::Http2FrameData<qb::protocol::http2::PingFrame>>(
    const qb::protocol::http2::Http2FrameData<qb::protocol::http2::PingFrame> &frame_to_send);

template <>
pipe<char> &pipe<char>::put<qb::protocol::http2::Http2FrameData<qb::protocol::http2::GoAwayFrame>>(
    const qb::protocol::http2::Http2FrameData<qb::protocol::http2::GoAwayFrame> &frame_to_send);

template <>
pipe<char> &pipe<char>::put<qb::protocol::http2::Http2FrameData<qb::protocol::http2::WindowUpdateFrame>>(
    const qb::protocol::http2::Http2FrameData<qb::protocol::http2::WindowUpdateFrame> &frame_to_send);

template <>
pipe<char> &pipe<char>::put<qb::protocol::http2::Http2FrameData<qb::protocol::http2::ContinuationFrame>>(
    const qb::protocol::http2::Http2FrameData<qb::protocol::http2::ContinuationFrame> &frame_to_send);

} // namespace qb::allocator
