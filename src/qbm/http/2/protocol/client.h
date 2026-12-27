/**
 * @file qbm/http/2/protocol/client.h
 * @brief HTTP/2 client protocol implementation for qb-io framework
 *
 * This file provides HTTP/2 client-side protocol handling built on top of
 * the qb-io asynchronous framework. It includes:
 *
 * - Complete HTTP/2 client protocol implementation
 * - HPACK header compression and decompression
 * - Stream multiplexing and flow control management
 * - Server push support and handling
 * - Request/response lifecycle management
 * - Connection and stream error handling
 * - Settings negotiation and window updates
 * - Integration with HTTP/1.1 request/response objects
 *
 * The client supports both single-request mode and multiplexed streaming
 * for optimal performance in different use cases.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#pragma once

#include <algorithm>
#include <bit>
#include <charconv>
#include <cstdint>
#include <optional>
#include <vector>
#include "../../origin.h" // origin::authority: the :authority every protocol writes (Huly QB-1064)
#include "./base.h"

namespace qb::protocol::http2 {

namespace detail {
[[nodiscard]] inline std::optional<int>
parse_status_code(std::string_view status) noexcept {
    if (status.size() != 3) {
        return std::nullopt;
    }
    int         code     = 0;
    const char *begin    = status.data();
    const char *end      = begin + status.size();
    const auto [ptr, ec] = std::from_chars(begin, end, code);
    if (ec != std::errc() || ptr != end) {
        return std::nullopt;
    }
    if (code < 100 || code > 999) {
        return std::nullopt;
    }
    return code;
}

/// The streams the client reset while it held them, the most recent MAX_RESET_STREAMS_REMEMBERED resets
/// (ClientHttp2Protocol::send_rst_stream(), Huly QB-1270): a frame the server sent on one before it read the reset is
/// discarded, not answered (RFC 9113 §5.1) -- one the server had ended is not remembered: nothing of it is in flight.
/// Two views of the same ids: in the order they were reset, a ring, so that the oldest is forgotten first; and sorted,
/// for the lookup of a frame on a stream the client holds nothing for -- the only place it is read. A reset is forgotten
/// by the resets after it, never by its stream's age: a long download reset after a thousand requests has come and gone
/// is remembered as one reset a moment ago. Each sorted entry keeps, with the id, the receive window the stream had
/// left when it was reset: the octets of DATA the server may still send on it, since the client gives it no window
/// again (RFC 9113 §6.9.1; window_left()). 12 octets a reset, 12 KB at the bound; empty, nothing is allocated.
class reset_stream_memory {
public:
    [[nodiscard]] bool
    contains(std::uint32_t stream_id) const noexcept {
        const auto it = find(stream_id);
        return it != _sorted.end() && it->stream_id == stream_id;
    }
    /// The receive window @p stream_id had left when the client reset it, less the DATA discarded on it since; nullptr
    /// when the client does not remember that stream.
    [[nodiscard]] std::uint32_t *
    window_left(std::uint32_t stream_id) noexcept {
        const auto it = find(stream_id);
        return it != _sorted.end() && it->stream_id == stream_id ? &_sorted[static_cast<std::size_t>(it - _sorted.cbegin())].window : nullptr;
    }
    /// Makes the place of one more reset, the only step here that asks for memory: before the reset leaves, so that one that
    /// left is remembered (Huly QB-1284).
    void
    make_room() {
        for_one_more(_by_age);
        for_one_more(_sorted);
    }
    /// Keeps @p stream_id, in the place make_room() made.
    void
    remember(std::uint32_t stream_id, std::uint32_t window) noexcept {
        if (_by_age.size() < capacity) {
            _by_age.push_back(stream_id);
        } else { // the oldest reset is forgotten: its slot takes this one
            std::uint32_t &oldest = _by_age[_oldest];
            _sorted.erase(find(oldest));
            oldest  = stream_id;
            _oldest = (_oldest + 1) % capacity;
        }
        const auto at =
            std::upper_bound(_sorted.cbegin(), _sorted.cend(), stream_id, [](std::uint32_t id, const entry &e) { return id < e.stream_id; });
        _sorted.insert(at, entry{stream_id, window});
    }
    void
    clear() noexcept {
        _by_age.clear();
        _sorted.clear();
        _oldest = 0;
    }
    [[nodiscard]] std::size_t
    size() const noexcept {
        return _sorted.size();
    }

private:
    struct entry {
        std::uint32_t stream_id;
        std::uint32_t window; ///< The octets of DATA the server may still send on it
    };
    [[nodiscard]] std::vector<entry>::const_iterator
    find(std::uint32_t stream_id) const noexcept {
        return std::lower_bound(_sorted.cbegin(), _sorted.cend(), stream_id, [](const entry &e, std::uint32_t id) { return e.stream_id < id; });
    }
    static constexpr std::size_t capacity = ::qb::http2::protocol_limits::MAX_RESET_STREAMS_REMEMBERED;
    /// Room for one more, doubled as a vector's own growth is and never past the bound.
    template <typename T>
    static void
    for_one_more(std::vector<T> &kept) {
        if (kept.size() == kept.capacity() && kept.size() < capacity) {
            kept.reserve(std::min(capacity, std::max<std::size_t>(2 * kept.size(), 8)));
        }
    }
    std::vector<std::uint32_t> _by_age; ///< In the order they were reset; once full, a ring whose oldest is at _oldest
    std::vector<entry>         _sorted; ///< The same ids, ascending, each with its window left
    std::size_t                _oldest = 0;
};
} // namespace detail

/**
 * @brief Type alias for PING frame opaque data
 */
using OpaqueDataArray = std::array<uint8_t, 8>;

/**
 * @brief Test seam: reaches protocol state the wire cannot reach in reasonable time (2^30
 *        requests to exhaust the client stream ids). Declared only; the qbm-http test suite
 *        specializes it, no production code names it.
 */
template <typename Protocol>
struct ProtocolTestPeer;

/**
 * @brief Constants for header field names and values
 */
constexpr std::string_view TE_TRAILERS_VALUE   = "trailers";
constexpr std::string_view HOST_HEADER_NAME_SV = "Host";
constexpr std::string_view TE_HEADER_NAME_SV   = "TE";

/**
 * @brief HTTP/2 client protocol implementation
 * @tparam IO_Handler The I/O handler type from qb-io framework
 *
 * This class implements the HTTP/2 client-side protocol handling according to RFC 9113.
 * It manages:
 * - Client-initiated streams (odd numbered)
 * - Server push streams (even numbered)
 * - HPACK compression/decompression
 * - Flow control (connection and stream level)
 * - Settings negotiation
 * - Request/response processing
 *
 * The client supports:
 * - Multiple concurrent streams
 * - Request body streaming with flow control
 * - Trailer headers
 * - Server push (PUSH_PROMISE)
 * - Graceful shutdown via GOAWAY
 * - Priority hints (deprecated but supported)
 */
template <typename IO_Handler>
class ClientHttp2Protocol : public qb::protocol::http2::Http2Protocol<IO_Handler, ClientHttp2Protocol<IO_Handler>> {
public:
    using FramerBase = qb::protocol::http2::Http2Protocol<IO_Handler, ClientHttp2Protocol<IO_Handler>>;
    friend class qb::protocol::http2::Http2Protocol<IO_Handler, ClientHttp2Protocol<IO_Handler>>;
    template <typename>
    friend struct ProtocolTestPeer;

private:
    /**
     * @brief The client's streams: a stream leaves only through forget(), which notes that one left -- the map's own
     *        erase() and clear() are not reachable from the protocol (Huly QB-1284).
     * @details A stream leaves once it is closed: both halves ended -- its response completed after its request
     *          (process_complete_response_if_ready()), its request after its response (the resumed send, the trailer
     *          block) --, reset either way (send_rst_stream(), a RST_STREAM received), past a GOAWAY's last identifier, or
     *          refused where it was sent; reset() empties it. What it holds is open, so its size bounds the streams
     *          at_peer_stream_limit() counts. The note is told once a frame is applied whole (frame_applied()): a stream
     *          whose response was delivered and that ended later -- the server's RST_STREAM(NO_ERROR) after an early
     *          answer, an upload finishing, a trailer block leaving, the client's own reset -- left with nothing told, and
     *          a request that waited for its slot sat to its deadline. A pushed stream that completes stays half-closed
     *          (remote): unreachable, the client advertising SETTINGS_ENABLE_PUSH = 0.
     *          The map also lists the streams that hold request data they could not send, in the order each began to
     *          hold it -- first to wait, first served, nginx's list of the streams that wait for the connection's window
     *          --, through the streams themselves: a WINDOW_UPDATE of the connection reads that list, as many streams
     *          as hold data, and no slot of the map, whose walk reads every one it ever grew to. A stream enters and
     *          leaves the list in note_data_held() -- called where the one function that sends a body returns --, and
     *          leaves it in forget(): nothing else writes it.
     */
    class stream_map {
    public:
        /// The protocol's own, never copied nor moved: its list of the streams holding data links them by address.
        stream_map()                              = default;
        stream_map(stream_map const &)            = delete;
        stream_map &operator=(stream_map const &) = delete;
        stream_map(stream_map &&)                 = delete;
        stream_map &operator=(stream_map &&)      = delete;

        using map_type       = qb::unordered_map<uint32_t, Http2ClientStream>;
        using iterator       = typename map_type::iterator;
        using const_iterator = typename map_type::const_iterator;

        [[nodiscard]] iterator
        begin() noexcept {
            return _map.begin();
        }
        [[nodiscard]] iterator
        end() noexcept {
            return _map.end();
        }
        [[nodiscard]] const_iterator
        begin() const noexcept {
            return _map.begin();
        }
        [[nodiscard]] const_iterator
        end() const noexcept {
            return _map.end();
        }
        [[nodiscard]] iterator
        find(uint32_t const stream_id) {
            return _map.find(stream_id);
        }
        [[nodiscard]] const_iterator
        find(uint32_t const stream_id) const {
            return _map.find(stream_id);
        }
        [[nodiscard]] std::size_t
        count(uint32_t const stream_id) const {
            return _map.count(stream_id);
        }
        [[nodiscard]] std::size_t
        size() const noexcept {
            return _map.size();
        }
        /// The slots a walk of the map reads: every one it ever grew to, whatever it holds now.
        [[nodiscard]] std::size_t
        slots() const noexcept {
            return _map.bucket_count();
        }
        template <typename... Args>
        auto
        emplace(Args &&...args) {
            return _map.emplace(std::forward<Args>(args)...);
        }
        /// The one way out of the map: the stream leaves the list of those holding data, is erased, and is noted to have
        /// left. @return the map's own answer to an erasure, which becomes the next stream where it is asked for --
        /// forget_all() alone asks: made an iterator, it reads the map's slots up to the next stream.
        auto
        forget(iterator const it) {
            _left = true;
            if (listed(it->second))
                unlist(it->second);
            return _map.erase(it);
        }
        /// Every stream, through forget().
        void
        forget_all() {
            for (auto it = _map.begin(); it != _map.end();)
                it = forget(it);
        }
        /// Whether a stream left since the last call.
        [[nodiscard]] bool
        take_left() noexcept {
            return std::exchange(_left, false);
        }
        /// Notes whether @p stream, one of the map's, holds request data it could not send: one that begins to is listed
        /// after every stream that began before it, one that holds none any more leaves the list, and one asked again
        /// that still holds some keeps its place.
        void
        note_data_held(Http2ClientStream &stream) noexcept {
            if (listed(stream) == stream.has_pending_data_to_send)
                return;
            if (!stream.has_pending_data_to_send) {
                unlist(stream);
                return;
            }
            stream.holds_data_before = _last_holding_data;
            if (_last_holding_data)
                _last_holding_data->holds_data_after = &stream;
            else
                _first_holding_data = &stream;
            _last_holding_data = &stream;
            ++_holding_data;
        }
        /// Whether no stream holds request data it could not send.
        [[nodiscard]] bool
        none_holds_data() const noexcept {
            return _first_holding_data == nullptr;
        }
        /// The numbers of the streams that hold request data they could not send, in the order each began to hold it.
        [[nodiscard]] std::vector<uint32_t>
        holding_data() const {
            std::vector<uint32_t> numbers;
            numbers.reserve(_holding_data);
            for (auto const *stream = _first_holding_data; stream; stream = stream->holds_data_after)
                numbers.push_back(stream->id);
            return numbers;
        }

    private:
        [[nodiscard]] bool
        listed(Http2ClientStream const &stream) const noexcept {
            return stream.holds_data_before || _first_holding_data == &stream;
        }
        void
        unlist(Http2ClientStream &stream) noexcept {
            (stream.holds_data_before ? stream.holds_data_before->holds_data_after : _first_holding_data) = stream.holds_data_after;
            (stream.holds_data_after ? stream.holds_data_after->holds_data_before : _last_holding_data)   = stream.holds_data_before;
            stream.holds_data_before = stream.holds_data_after = nullptr;
            --_holding_data;
        }

        map_type           _map;
        bool               _left               = false;
        Http2ClientStream *_first_holding_data = nullptr; ///< the first that began to hold data, of those that still do
        Http2ClientStream *_last_holding_data  = nullptr; ///< the last that began to
        std::size_t        _holding_data       = 0;       ///< how many do
    };
    stream_map _client_streams;
    /// What the connection's WINDOW_UPDATEs read, counted for the suite's door (ProtocolTestPeer, Huly QB-1284): the
    /// streams listed as holding data when a frame came, and those of them the frame asked to send.
    struct window_update_reads {
        std::uint64_t listed = 0;
        std::uint64_t asked  = 0;
    };
    window_update_reads _window_update_reads;

    /// Called by the framer once a frame step is applied whole (Http2Protocol::onMessage()), whatever way it ended: a
    /// stream that left the map meanwhile is told to the persistent client, once (Http2StreamLeftEvent, Huly QB-1284). A
    /// connection that ended tells nothing: its close answers what waits.
    void
    frame_applied() noexcept {
        if (!_client_streams.take_left() || !this->ok()) {
            return;
        }
        if constexpr (qb::has_on<IO_Handler, Http2StreamLeftEvent>) {
            try {
                this->get_io_handler().on(Http2StreamLeftEvent{});
            } catch (...) {
                LOG_HTTP_ERROR_PA(0, "Client: the handler of a stream that left threw");
                this->end_for_exception();
            }
        }
    }
    uint32_t _next_client_stream_id    = 1;
    uint32_t _last_initiated_stream_id = 0;

    // Header block assembly
    std::vector<uint8_t> _current_header_block_fragment;
    uint32_t             _current_header_stream_id = 0;

    // Flow control
    int64_t              _connection_send_window;
    int64_t              _connection_receive_window          = DEFAULT_SETTINGS_INITIAL_WINDOW_SIZE;
    static constexpr int CONNECTION_WINDOW_THRESHOLD_DIVISOR = 2;

    // Peer settings
    /// Whether the server's first SETTINGS frame has been applied: the fact the stream limit's assumed value ends at
    /// (Huly QB-1284). Set once that frame is applied whole, cleared by reset(); the acknowledgement path reads nothing of it.
    bool     _peer_settings_seen       = false;
    uint32_t _initial_peer_window_size = DEFAULT_SETTINGS_INITIAL_WINDOW_SIZE;
    uint32_t _peer_max_frame_size      = DEFAULT_SETTINGS_MAX_FRAME_SIZE;
    /// The server's limit of concurrent streams as this client applies it: ASSUMED_PEER_MAX_CONCURRENT_STREAMS until the
    /// server's first SETTINGS frame is applied (_peer_settings_seen), then what it advertises, or none when it advertises
    /// none -- the RFC's initial value (Huly QB-1284).
    uint32_t _peer_max_concurrent_streams = ASSUMED_PEER_MAX_CONCURRENT_STREAMS;
    uint64_t _peer_max_header_list_size   = DEFAULT_SETTINGS_MAX_HEADER_LIST_SIZE;
    bool     _peer_allows_push            = true;

    // Our settings
    // Our Settings
    qb::unordered_map<Http2SettingIdentifier, uint32_t> _our_settings;
    bool                                                _initial_settings_sent = false;
    uint32_t                                            _our_max_frame_size; // Set from _our_settings in constructor

    bool _connection_active           = true;  // Removed std::atomic
    bool _graceful_shutdown_initiated = false; // Removed std::atomic // True if we sent or received GOAWAY(NO_ERROR)

    // HPACK (owned by value; no vtable, no heap allocation).
    hpack::Decoder _hpack_decoder;
    hpack::Encoder _hpack_encoder;

    // For sending a single request
    bool                     _single_request_mode     = false;
    const qb::http::Request *_original_single_request = nullptr;

    bool      _received_goaway   = false;
    ErrorCode _goaway_error_code = ErrorCode::NO_ERROR;

    uint32_t _connection_processed_bytes_for_window_update = 0;

    qb::unordered_map<uint32_t, Http2ClientStream> _pending_pushed_streams;

    uint32_t _active_header_block_stream_id = 0;
    bool     _discarding_header_block       = false; ///< The block in assembly is refused: decode it, drop its fields

    // Server-flood guards (mirror the server, hostile-server threat): a peer can flood a client with
    // PING / empty-SETTINGS frames — each begets a PONG / ACK that is exempt from flow control, so
    // the output pipe grows without bound when the server does not read (CVE-2019-9512/9515) — or
    // with many tiny CONTINUATION frames that stay under the header-block byte cap. Bound both: the
    // PONGs and ACKs are counted while the output holds them (queue_control_reply(), Huly QB-1270),
    // and so are the resets the server draws on streams that are not requests in flight
    // (send_rst_stream()); _continuation_frame_count is per-header-block (reset in
    // clear_header_assembly_state).
    /// Highest even (server-initiated) stream id ever promised to us. RFC 9113 §5.1.1 requires
    /// promised ids to increase monotonically; closed streams are erased from `_client_streams`,
    /// so that map alone cannot detect a re-promised id. Mirrors the server's
    /// `_last_client_initiated_stream_id`.
    std::uint32_t _last_promised_stream_id  = 0;
    std::uint32_t _continuation_frame_count = 0;

    /// The streams this client reset while it held them, the most recent resets (send_rst_stream()): what the server sent
    /// on one before it read the reset is discarded, not answered (RFC 9113 §5.1; Huly QB-1270).
    detail::reset_stream_memory _reset_streams;
    /// The HEADERS frames on streams that have closed, on this connection: the first is logged, then one line at each
    /// power of two of this count (log_headers_on_closed_stream(); Huly QB-1270).
    std::uint64_t _headers_on_closed_streams = 0;

    bool _initial_settings_ack_received_placeholder = false; // Placeholder for actual ACK tracking.

    /// What ends a request that announces trailer fields it does not set: true (the protocol's
    /// contract) keeps the stream open, after the body, for send_request_trailers(); false ends
    /// it once the body is out, with an empty trailer block (Huly QB-1061).
    bool _explicit_request_trailers = true;

    std::optional<OpaqueDataArray> _outstanding_ping_data;

    // Add as a private member to ClientHttp2Protocol class
    // private:
    //    bool _debug_send_padded_data = false; // Set to true to test sending padded DATA frames

public:
    /**
     * @brief Construct HTTP/2 client protocol handler
     * @param io_handler_ref Reference to IO handler
     * @param single_request_to_send Optional single request for simple mode
     */
    explicit ClientHttp2Protocol(IO_Handler &io_handler_ref, const qb::http::Request *single_request_to_send = nullptr)
        : FramerBase(io_handler_ref)
        , // ✅ Remove the problematic call from here
        _single_request_mode(single_request_to_send != nullptr)
        , _original_single_request(single_request_to_send) {
        LOG_HTTP_DEBUG_PA(0, "Client: Constructing HTTP/2 client protocol");

        // ✅ Initialize settings and derived values in constructor body (like server does)
        this->_our_max_frame_size = this->initialize_our_max_frame_size();
        _connection_send_window   = this->get_initial_window_size_from_settings();

        LOG_HTTP_DEBUG_PA(0, "Client: Initializing HPACK encoder/decoder");

        // Apply HPACK encoder settings based on _our_settings.
        auto it_table_size = _our_settings.find(Http2SettingIdentifier::SETTINGS_HEADER_TABLE_SIZE);
        if (it_table_size != _our_settings.end()) {
            _hpack_encoder.set_max_capacity(it_table_size->second);
            LOG_HTTP_DEBUG_PA(0, "Client: Set HPACK encoder table size to " << it_table_size->second);
        }

        this->reset();

        LOG_HTTP_DEBUG_PA(0, "Client: HTTP/2 client protocol construction complete");

        // ✅ Framework will send HTTP/2 connection preface automatically
        send_connection_preface();
    }

    ~ClientHttp2Protocol() override = default;

    ClientHttp2Protocol(const ClientHttp2Protocol &)            = delete;
    ClientHttp2Protocol &operator=(const ClientHttp2Protocol &) = delete;
    ClientHttp2Protocol(ClientHttp2Protocol &&)                 = delete;
    ClientHttp2Protocol &operator=(ClientHttp2Protocol &&)      = delete;

    void
    reset() noexcept override {
        FramerBase::reset(); // Call base class reset first

        // Clear stream-specific data: the connection's end, so what left is told to nobody
        _client_streams.forget_all();
        (void) _client_streams.take_left();
        _current_header_block_fragment.clear();
        _current_header_stream_id    = 0;
        _next_client_stream_id       = 1; // a new connection's identifiers start over
        _last_initiated_stream_id    = 0;
        _connection_active           = true;
        _graceful_shutdown_initiated = false;
        _initial_settings_sent       = false;
        _last_promised_stream_id     = 0;
        _continuation_frame_count    = 0;
        _reset_streams.clear();
        _headers_on_closed_streams = 0;

        // Our settings are the constructor's, and stay: made again here, they asked for memory (Huly QB-1284).
        _our_max_frame_size =
            this->get_setting_value_or_default(Http2SettingIdentifier::SETTINGS_MAX_FRAME_SIZE, DEFAULT_SETTINGS_MAX_FRAME_SIZE);

        // Reset connection flow control windows based on our settings
        _connection_send_window    = this->get_initial_window_size_from_settings();
        _connection_receive_window = DEFAULT_SETTINGS_INITIAL_WINDOW_SIZE; // We are prepared to receive this much initially

        // Reset peer settings to defaults
        _initial_peer_window_size    = DEFAULT_SETTINGS_INITIAL_WINDOW_SIZE;
        _peer_max_frame_size         = DEFAULT_SETTINGS_MAX_FRAME_SIZE;
        _peer_max_concurrent_streams = ASSUMED_PEER_MAX_CONCURRENT_STREAMS;
        _peer_settings_seen          = false;
        _peer_max_header_list_size   = DEFAULT_SETTINGS_MAX_HEADER_LIST_SIZE;
        _peer_allows_push            = true; // Default for server

        // Reset HPACK state
        _hpack_decoder.reset();
        _hpack_encoder.reset();
        // Bound the DECODED header-list size we accept from the server. Without this the
        // decoder keeps its 4 GiB no-op default and a malicious server can expand a
        // ≤1 MB encoded block into ~4 GiB of decoded HeaderFields (HPACK decompression
        // bomb) via repeated indexed references to a large dynamic-table entry. The bound is
        // advertised (initialize_our_settings_map), and a response past it is decoded and
        // discarded and its stream reset, up to HPACK_DISCARDED_LIST_FACTOR times it (Huly QB-1211).
        _hpack_decoder.set_max_header_list_size(::qb::http2::protocol_limits::MAX_HEADER_LIST_SIZE);
        // Apply our SETTINGS_HEADER_TABLE_SIZE to the encoder
        auto it_table_size = _our_settings.find(Http2SettingIdentifier::SETTINGS_HEADER_TABLE_SIZE);
        if (it_table_size != _our_settings.end()) {
            _hpack_encoder.set_max_capacity(it_table_size->second);
        }
    }

    // Called by FramerBase (Http2Protocol)
    void
    on(qb::protocol::http2::PrefaceCompleteEvent /*event*/) {
        LOG_HTTP_INFO_PA(0, "Client: HTTP/2 preface complete event received");

        if (!this->ok() || !_connection_active) {
            LOG_HTTP_WARN_PA(0, "Client: Preface complete but protocol not OK or connection inactive. OK: " << this->ok() << ", Active: "
                                                                                                            << _connection_active);
            return;
        }

        if (!_initial_settings_sent) {
            LOG_HTTP_DEBUG_PA(0, "Client: Sending initial SETTINGS frame");
            Http2FrameData<SettingsFrame> settings_frame_data;
            settings_frame_data.header.type  = static_cast<uint8_t>(FrameType::SETTINGS);
            settings_frame_data.header.flags = 0;
            settings_frame_data.header.set_stream_id(0);

            LOG_HTTP_DEBUG_PA(0, "Client: Adding " << _our_settings.size() << " settings to SETTINGS frame");
            for (const auto &setting_pair : _our_settings) {
                settings_frame_data.payload.entries.push_back({setting_pair.first, setting_pair.second});
                LOG_HTTP_TRACE_PA(0, "Client: Setting " << static_cast<uint16_t>(setting_pair.first) << " = " << setting_pair.second);
            }
            // No need to call calculate_length, it's implicit in Http2FrameData serialization

            (void) this->write_frame(settings_frame_data); // Send SETTINGS frame with our settings
            this->settings_sent();                         // its ACK is the one the server owes (Huly QB-1270)
            _initial_settings_sent = true;
            LOG_HTTP_DEBUG_PA(0, "Client: Initial SETTINGS frame sent successfully");
            // HPACK encoder max table size is already set based on _our_settings in constructor/reset
        } else {
            LOG_HTTP_DEBUG_PA(0, "Client: Initial SETTINGS already sent, skipping");
        }

        // If initial settings were just sent (or already sent) and we are in single request mode
        if (_initial_settings_sent && _single_request_mode && _original_single_request) {
            LOG_HTTP_DEBUG_PA(0, "Client: Preface complete, sending single request automatically");
            // Attempt to send the request. The send_request method handles stream creation, etc.
            // The app_request_id from the async::session is not directly available here.
            // If it were needed, the async::session would have to pass it to the protocol,
            // perhaps via a dedicated method or during construction if a single request ID is known then.
            // For now, using default app_request_id = 0.
            if (!this->send_request(*_original_single_request, 0 /* app_request_id */)) {
                LOG_HTTP_ERROR_PA(0, "Client: Failed to send single request automatically");
                // send_request logs its own errors and calls not_ok or GOAWAY on failure.
                // If it was a recoverable issue like flow control, it would return true
                // and set has_pending_data_to_send on the stream.
                // If it returns false, it's generally a more severe issue like HPACK encoding failure
                // or peer limit exceeded before anything could be sent.
                // The connection might be already marked not_ok by send_request.
            } else {
                LOG_HTTP_DEBUG_PA(0, "Client: Single request sent successfully");
            }
            // It's important that this request is only sent once through this mechanism.
            // Subsequent calls to send_request should come from the IO_Handler explicitly if it's a multi-request client.
            // For a true single-shot client, the session might close after this one request/response cycle.
            // We don't clear _single_request_mode or _original_single_request here,
            // as the protocol might be reused if the IO_Handler has such logic,
            // but this automatic send on preface complete should only happen once.
            // The send_request method itself is designed to be callable multiple times for different requests.
        } else {
            LOG_HTTP_DEBUG_PA(0, "Client: Not in single request mode or no request to send. Single mode: "
                                     << _single_request_mode << ", Has request: " << (_original_single_request != nullptr));
        }
    }

    // Called by FramerBase (Http2Protocol)
    void
    on(Http2FrameData<DataFrame> data_event) {
        if (!this->FramerBase::ok())
            return;
        const auto stream_id = data_event.header.get_stream_id(); // Corrected

        auto *stream_ptr = get_stream_by_id(stream_id);

        if (!stream_ptr) {
            // The frame's whole payload, padding included, as flow control counts it (RFC 9113 §6.1) and as below
            handle_data_for_unknown_stream(stream_id,
                                           static_cast<uint32_t>(data_event.payload.data_payload.size() + data_event.payload.padding_size),
                                           data_event.payload.data_payload.empty() && (data_event.header.flags & FLAG_END_STREAM) != 0);
            return;
        }
        Http2ClientStream &stream = *stream_ptr;

        if (stream.state == Http2StreamConcreteState::CLOSED || stream.rst_stream_sent || stream.rst_stream_received) {
            handle_data_for_closed_stream(stream, data_event.header.get_payload_length()); // Corrected
            return;
        }

        if (stream.state != Http2StreamConcreteState::OPEN && stream.state != Http2StreamConcreteState::HALF_CLOSED_LOCAL) {
            // A stream the server ended (half-closed (remote)) and still sends on: a stream error of type STREAM_CLOSED (RFC
            // 9113 §5.1, §6.1). Its octets still count against the connection window and are given back as any DATA's
            // (§6.9: a flow-controlled frame counts "even if the frame is in error"); they were left out of it, and the
            // server's view of the window shrank by them for good (Huly QB-1270). send_rst_stream() already closes (and
            // erases) the stream context; a follow-up try_close_stream_context_by_id(stream.id, ...) would read the freed
            // `stream` reference (heap-use-after-free) and double-close. Do not re-close here.
            send_rst_stream(stream_id, ErrorCode::STREAM_CLOSED, "DATA in invalid state");
            discard_data(static_cast<uint32_t>(data_event.payload.data_payload.size() + data_event.payload.padding_size));
            return;
        }

        const auto &data_payload = data_event.payload.data_payload;
        // RFC 9113 §6.1: the ENTIRE DATA frame payload (Pad Length octet + Padding included)
        // counts against flow control, not just the de-padded application bytes. Debit and
        // replenish the full frame size; data_payload (de-padded) is used for the body below.
        const uint32_t payload_size = static_cast<uint32_t>(data_payload.size() + data_event.payload.padding_size);

        if (stream.local_window_size < payload_size) {
            // send_rst_stream() closes the stream context (do not re-close via the now-freed
            // `stream` reference). As per RFC 9113 Section 5.2.2, this is also a connection error.
            send_rst_stream(stream_id, ErrorCode::FLOW_CONTROL_ERROR, "Stream flow control violation");
            this->send_goaway_and_close(ErrorCode::FLOW_CONTROL_ERROR, "Stream flow control violation by peer.");
            return;
        }
        stream.local_window_size -= payload_size;
        stream.processed_bytes_for_window_update += payload_size;

        if (_connection_receive_window < payload_size) {
            this->send_goaway_and_close(ErrorCode::FLOW_CONTROL_ERROR, "Connection flow control violation by peer.");
            return;
        }
        _connection_receive_window -= payload_size;
        _connection_processed_bytes_for_window_update += payload_size;
        if (!stream.headers_received_main) [[unlikely]] {
            // Informational HEADERS do not begin the final response's content (RFC 9113 section 8.1).
            // Even rejected DATA consumes connection-level flow-control credit.
            refuse_data(stream, data_event.header.flags, ErrorCode::PROTOCOL_ERROR, "DATA before final response headers");
            return;
        }
        if (!data_payload.empty()) {
            stream.assembled_response.body().raw().write(reinterpret_cast<const char *>(data_payload.data()), data_payload.size());
            const auto body_size = stream.assembled_response.body().size();
            // A body the stream is reset for: refuse_data() -- its octets count, and the WINDOW_UPDATE they make due
            // leaves with the reset. send_rst_stream() already closes/erases the stream context.
            if (body_size > response_body_limit()) {
                refuse_data(stream, data_event.header.flags, ErrorCode::ENHANCE_YOUR_CALM, body_limit_error().c_str(), true);
                return;
            }
            if (stream.expected_content_length && body_size > *stream.expected_content_length) {
                refuse_data(stream, data_event.header.flags, ErrorCode::PROTOCOL_ERROR, "HTTP/2 response body exceeds content-length");
                return;
            }
            // Nothing here forgives the PONGs, SETTINGS ACKs and resets the server solicited: they are counted while the
            // output holds them, whatever the server sends (queue_control_reply()). A DATA accepted forgave them -- an
            // empty one first, then one carrying an octet of the body after every 999 PINGs, which held the guard at
            // zero, and so did a completed response (Huly QB-1270).
        }

        if (data_event.header.flags & FLAG_END_STREAM) {
            stream.end_stream_received = true;
            // END_STREAM ends the message: a trailer block can no longer follow, whatever the
            // response's `trailer` header announced -- the announcement is a hint, not a promise
            // (RFC 9110 §6.6.2). The client used to keep waiting for it, and the response never
            // completed (Huly QB-1061).
            stream.trailers_expected = false;
            if (stream.state == Http2StreamConcreteState::OPEN) {
                stream.state = Http2StreamConcreteState::HALF_CLOSED_REMOTE;
            } else if (stream.state == Http2StreamConcreteState::HALF_CLOSED_LOCAL) {
                stream.state = Http2StreamConcreteState::CLOSED;
            }

            if (stream.processed_bytes_for_window_update >= stream.window_update_threshold && stream.window_update_threshold > 0) {
                uint32_t increment = stream.processed_bytes_for_window_update;
                send_window_update(stream_id, increment);
                stream.local_window_size += increment;
                stream.processed_bytes_for_window_update = 0;
            }
            conditionally_send_connection_window_update();

            if (!stream.trailers_expected) { // Only process if not expecting trailers
                if (should_enforce_response_content_length(stream) && stream.expected_content_length
                    && stream.assembled_response.body().size() != *stream.expected_content_length) {
                    // send_rst_stream() already closes/erases the stream context.
                    send_rst_stream(stream_id, ErrorCode::PROTOCOL_ERROR, "HTTP/2 response content-length mismatch");
                    return;
                }
                process_complete_response_if_ready(stream);
            }

            auto after_complete = _client_streams.find(stream_id);
            if (after_complete == _client_streams.end()) {
                return;
            }
            Http2ClientStream &current_stream = after_complete->second;
            if (current_stream.state == Http2StreamConcreteState::CLOSED) {
                try_close_stream_context_by_id(current_stream.id, ErrorCode::NO_ERROR);
            }
            return;
        }

        if (stream.processed_bytes_for_window_update >= stream.window_update_threshold && stream.window_update_threshold > 0) {
            uint32_t increment = stream.processed_bytes_for_window_update; // Send update for all processed bytes
            send_window_update(stream_id, increment);
            stream.local_window_size += increment; // Increment our local window size as we're telling peer they can send more
            stream.processed_bytes_for_window_update = 0;
        }

        conditionally_send_connection_window_update(); // Check for connection-level WINDOW_UPDATE

        if (stream.state == Http2StreamConcreteState::CLOSED) {
            // LOG_DEBUG_PA("ClientHttp2Protocol\\", \\"[HTTP/2 Client] Stream \\" << stream_id << \\" closed after DATA with END_STREAM and no
            // trailers expected (or already half-closed local).\\");
            try_close_stream_context_by_id(stream.id, ErrorCode::NO_ERROR);
        }
    }

    /**
     * @brief Handle HEADERS frame
     * @param headers_event HEADERS frame event
     */
    void
    on(Http2FrameData<HeadersFrame> headers_event) {
        LOG_HTTP_DEBUG_PA(headers_event.header.get_stream_id(), "Client: Received HEADERS frame");

        auto *stream_ptr = get_stream_by_id(headers_event.header.get_stream_id());

        if (!stream_ptr) {
            // Check if it's a pushed stream
            auto it = _pending_pushed_streams.find(headers_event.header.get_stream_id());
            if (it != _pending_pushed_streams.end()) {
                LOG_HTTP_DEBUG_PA(headers_event.header.get_stream_id(), "Client: Processing HEADERS for pushed stream");
                Http2ClientStream &pushed_stream = it->second;
                process_incoming_headers(pushed_stream, headers_event);
                return;
            }

            const auto stream_id   = headers_event.header.get_stream_id();
            const bool end_headers = (headers_event.header.flags & FLAG_END_HEADERS) != 0;
            if (stream_id == 0) [[unlikely]] {
                // A HEADERS frame names a stream (RFC 9113 §6.2): it was read as one on a closed stream, its block
                // decoded and dropped, the connection kept (Huly QB-1270).
                this->send_goaway_and_close(ErrorCode::PROTOCOL_ERROR, "HEADERS frame received on stream 0");
                return;
            }
            if (is_idle_stream(stream_id)) {
                // An unexpected stream identifier (RFC 9113 §5.1.1): an odd id past the last request is not the server's
                // to use, and an even one is its own only once promised (§8.4.1) -- it was reset, each HEADERS for a
                // 13-octet reply (Huly QB-1270).
                this->send_goaway_and_close(ErrorCode::PROTOCOL_ERROR, (stream_id & 1u) != 0u
                                                                           ? "HEADERS frame received on idle client stream"
                                                                           : "HEADERS frame received on idle stream (never promised)");
                return;
            }
            if (_reset_streams.contains(stream_id)) {
                // A stream this client reset: the server sent this block before it read the reset -- trailers, or the
                // response the reset refused -- and it is discarded, not answered (RFC 9113 §5.1). It is still decoded:
                // the server's encoder indexed its fields in the connection's one table, and its next blocks reference
                // them (§4.3). It was reset again, a reply the server drew for nothing (Huly QB-1270). It makes no progress,
                // and nothing ends the memory of the stream: each such HEADERS takes a token of the bucket of the frames
                // that make no progress -- but an empty one without END_STREAM, which the frame layer charged -- as nghttp2
                // charges a HEADERS whose header block it ignores, once, on the HEADERS (protocol_limits::
                // NO_PROGRESS_FRAME_BURST; Huly QB-1270).
                if (!(headers_event.payload.header_block_fragment.empty() && (headers_event.header.flags & FLAG_END_STREAM) == 0)
                    && this->refuse_no_progress_frame()) {
                    return;
                }
                begin_discarded_header_block(stream_id, headers_event.payload.header_block_fragment, end_headers);
                return;
            }

            // A closed stream - send RST_STREAM (counted while queued, send_rst_stream()), and still decode the block
            // (HPACK state, QB-534)
            log_headers_on_closed_stream(stream_id);
            this->send_rst_stream(stream_id, ErrorCode::STREAM_CLOSED, "HEADERS on unknown/closed stream");
            begin_discarded_header_block(stream_id, headers_event.payload.header_block_fragment, end_headers);
            return;
        }
        Http2ClientStream &stream = *stream_ptr;
        LOG_HTTP_DEBUG_PA(stream.id, "Client: Processing HEADERS for known stream");
        process_incoming_headers(stream, headers_event);
    }

    /**
     * @brief Handle CONTINUATION frame
     * @param continuation_event CONTINUATION frame event
     */
    void
    on(Http2FrameData<ContinuationFrame> continuation_event) {
        if (_active_header_block_stream_id == 0 || _active_header_block_stream_id != continuation_event.header.get_stream_id()) {
            this->send_goaway_and_close(ErrorCode::PROTOCOL_ERROR, "CONTINUATION for unexpected stream.");
            return;
        }

        if (_discarding_header_block) {
            // The rest of a refused block: decoded for the HPACK table, never dispatched.
            if (++_continuation_frame_count > qb::http2::protocol_limits::MAX_CONTINUATION_FRAMES) {
                this->send_goaway_and_close(ErrorCode::ENHANCE_YOUR_CALM, "Excessive CONTINUATION frames (server flood)");
                clear_header_assembly_state();
                return;
            }
            append_discarded_header_fragment(continuation_event.payload.header_block_fragment,
                                             (continuation_event.header.flags & FLAG_END_HEADERS) != 0);
            return;
        }

        auto *stream_ptr = get_stream_by_id(_active_header_block_stream_id);
        if (!stream_ptr) {
            this->send_goaway_and_close(ErrorCode::INTERNAL_ERROR, "CONTINUATION for internally inconsistent stream state.");
            clear_header_assembly_state();
            return;
        }
        Http2ClientStream &stream = *stream_ptr;

        if (!stream.expecting_continuation) {
            send_rst_stream(stream.id, ErrorCode::PROTOCOL_ERROR, "Unexpected CONTINUATION");
            this->send_goaway_and_close(ErrorCode::PROTOCOL_ERROR, "Unexpected CONTINUATION frame."); // Connection error
            clear_header_assembly_state();
            return;
        }

        // Bound CONTINUATION amplification (CVE-2024-27316 class): a flood of tiny frames stays under
        // the byte cap yet exhausts CPU/memory reassembling one header block. Cap the per-block count.
        if (++_continuation_frame_count > qb::http2::protocol_limits::MAX_CONTINUATION_FRAMES) {
            this->send_goaway_and_close(ErrorCode::ENHANCE_YOUR_CALM, "Excessive CONTINUATION frames (server flood)");
            clear_header_assembly_state();
            return;
        }

        _current_header_block_fragment.insert(_current_header_block_fragment.end(), continuation_event.payload.header_block_fragment.begin(),
                                              continuation_event.payload.header_block_fragment.end());
        if (_current_header_block_fragment.size() > qb::http2::protocol_limits::MAX_HEADER_BLOCK_SIZE) {
            this->send_goaway_and_close(ErrorCode::ENHANCE_YOUR_CALM, "HTTP/2 header block exceeds configured limit");
            clear_header_assembly_state();
            return;
        }
        // LOG_DEBUG_PA("ClientHttp2Protocol", "[HTTP/2 Client] CONTINUATION for stream " << stream.id << " added "
        //           << continuation_event.payload.header_block_fragment.size() << " bytes to assembly buffer. END_HEADERS: "
        //           << ((continuation_event.header.flags & FLAG_END_HEADERS) ? "yes" : "no"));

        if (continuation_event.header.flags & FLAG_END_HEADERS) {
            // LOG_DEBUG_PA("ClientHttp2Protocol", "[HTTP/2 Client] END_HEADERS received in CONTINUATION frame for stream " << stream.id << ".
            // Decoding...");
            stream.expecting_continuation = false; // No more CONTINUATIONs for this block
            std::vector<hpack::HeaderField> decoded_fields;
            bool                            hpack_incomplete      = false;
            bool                            over_header_list_size = false; // the response is discarded below

            if (!_hpack_decoder.decode(_current_header_block_fragment, decoded_fields, hpack_incomplete, over_header_list_size)) {
                // LOG_ERROR_PA("ClientHttp2Protocol", "[HTTP/2 Client] HPACK decoding failed for CONTINUATION on stream " << stream.id);
                send_rst_stream(stream.id, ErrorCode::COMPRESSION_ERROR, "HPACK decoding failed (CONTINUATION)");
                this->send_goaway_and_close(ErrorCode::COMPRESSION_ERROR, "HPACK decoding error.");
                clear_header_assembly_state();
                return;
            }
            if (hpack_incomplete) {
                // LOG_WARN_PA("ClientHttp2Protocol", "[HTTP/2 Client] HPACK decoding possibly incomplete for stream " << stream.id << "
                // (CONTINUATION)");
                send_rst_stream(stream.id, ErrorCode::COMPRESSION_ERROR, "HPACK incomplete decoding (CONTINUATION)");
                this->send_goaway_and_close(ErrorCode::COMPRESSION_ERROR, "HPACK incomplete decoding.");
                clear_header_assembly_state();
                return;
            }
            clear_header_assembly_state(); // Also resets _active_header_block_stream_id

            if (!process_response_header_block(stream, decoded_fields, stream.end_stream_received, over_header_list_size)) {
                return;
            }
            // State transitions for OPEN/HALF_CLOSED_REMOTE if applicable (e.g. if PUSH_PROMISE HEADERS was split)
            if (stream.state == Http2StreamConcreteState::IDLE && stream.id != 0) {
                stream.state = Http2StreamConcreteState::OPEN;
            } else if (stream.state == Http2StreamConcreteState::RESERVED_REMOTE) {
                // RFC 9113 §5.1: HEADERS on a stream in "reserved (remote)" transitions it to
                // "half-closed (local)", not to "open". "open" means either peer may send; on a
                // server-pushed stream only the server sends the response (§8.4), and §5.1 limits
                // this endpoint there to WINDOW_UPDATE, PRIORITY and RST_STREAM. This corrects the
                // state name only; it changes nothing about how the pushed stream is torn down:
                // process_complete_response_if_ready() below re-derives the state from
                // end_stream_sent/end_stream_received, so a completed pushed response still ends in
                // HALF_CLOSED_REMOTE, which try_close_stream_context() does not erase — exactly as
                // before this change. Unreachable while the client hardcodes SETTINGS_ENABLE_PUSH = 0
                // in initialize_our_settings_map(); corrected defensively, like the rest of this
                // push path, not a live fix.
                stream.state = Http2StreamConcreteState::HALF_CLOSED_LOCAL;
            }
        }
        // Note: CONTINUATION frames do not carry END_STREAM flag. That flag is on the initial HEADERS.
        // So, we don't check for stream.end_stream_received updates here directly from CONTINUATION flags.
        // The original HEADERS frame's END_STREAM flag determines that.

        // Check if the response is now complete and can be dispatched
        // This is important if END_STREAM was on the *initial* HEADERS frame, and this CONTINUATION
        // with END_HEADERS just completed the header block for that.
        process_complete_response_if_ready(stream);
    }

    // Called by FramerBase (Http2Protocol)
    void
    on(Http2FrameData<SettingsFrame> settings_event) {
        LOG_HTTP_DEBUG_PA(0, "Client: Received SETTINGS frame");

        if (!this->ok() || !_connection_active) {
            LOG_HTTP_WARN_PA(0, "Client: Ignoring SETTINGS frame - protocol not OK or connection inactive");
            return;
        }

        const FrameHeader &header = settings_event.header;
        if (header.get_stream_id() != 0) {
            LOG_HTTP_ERROR_PA(0, "Client: SETTINGS frame on non-zero stream_id: " << header.get_stream_id());
            send_goaway_and_close(ErrorCode::PROTOCOL_ERROR, "SETTINGS frame on non-zero stream_id");
            return;
        }

        if (header.flags & FLAG_ACK) {
            if (!settings_event.payload.entries.empty()) {
                LOG_HTTP_ERROR_PA(0, "Client: SETTINGS ACK frame with payload");
                send_goaway_and_close(ErrorCode::FRAME_SIZE_ERROR, "SETTINGS ACK frame with payload");
                return; // Return after sending GOAWAY
            }
            // ACK received. Can apply any local setting changes that were pending ACK if any.
            LOG_HTTP_DEBUG_PA(0, "Client: Received SETTINGS ACK from server");
            _initial_settings_ack_received_placeholder = true; // Mark that we got an ACK
            return;
        }

        // SETTINGS frame from server (not an ACK)
        LOG_HTTP_DEBUG_PA(0, "Client: Processing " << settings_event.payload.entries.size() << " settings from server");
        const uint32_t stream_limit_before = _peer_max_concurrent_streams;
        bool           limit_advertised    = false;
        // The last window size is the one in force: the streams' windows move once, by it, whatever the number of them the
        // frame carries, and what they let out leaves after the ACK (RFC 9113 §6.5.3, Huly QB-1380).
        std::optional<uint32_t> initial_window;

        for (const auto &setting_entry : settings_event.payload.entries) {
            Http2SettingIdentifier id    = setting_entry.identifier;
            uint32_t               value = setting_entry.value;

            LOG_HTTP_TRACE_PA(0, "Client: Received setting ID " << static_cast<uint16_t>(id) << " with value " << value);

            // Validate setting using helper
            auto validation_result = SettingsHelper::validate_setting(id, value, false); // false = from server
            if (!validation_result.is_valid) {
                LOG_HTTP_ERROR_PA(0, "Client: Invalid setting from server: " << validation_result.error_message);
                send_goaway_and_close(validation_result.error_code, validation_result.error_message);
                return;
            }

            switch (id) {
                case Http2SettingIdentifier::SETTINGS_HEADER_TABLE_SIZE:
                    _hpack_encoder.set_peer_max_dynamic_table_size(value);
                    LOG_HTTP_DEBUG_PA(0, "Client: Updated HPACK encoder peer table size to " << value);
                    break;
                case Http2SettingIdentifier::SETTINGS_ENABLE_PUSH:
                    _peer_allows_push = (value == 1);
                    LOG_HTTP_DEBUG_PA(0, "Client: Server push " << (_peer_allows_push ? "enabled" : "disabled"));
                    break;
                case Http2SettingIdentifier::SETTINGS_MAX_CONCURRENT_STREAMS:
                    _peer_max_concurrent_streams = value;
                    limit_advertised             = true;
                    LOG_HTTP_DEBUG_PA(0, "Client: Server max concurrent streams: " << value);
                    break;
                case Http2SettingIdentifier::SETTINGS_INITIAL_WINDOW_SIZE:
                    LOG_HTTP_DEBUG_PA(0, "Client: Updating initial window size from " << _initial_peer_window_size << " to " << value);
                    initial_window = value;
                    break;
                case Http2SettingIdentifier::SETTINGS_MAX_FRAME_SIZE:
                    LOG_HTTP_DEBUG_PA(0, "Client: Updating peer max frame size to " << value);
                    FramerBase::set_peer_max_frame_size(value);
                    break;
                case Http2SettingIdentifier::SETTINGS_MAX_HEADER_LIST_SIZE:
                    _peer_max_header_list_size = value;
                    LOG_HTTP_DEBUG_PA(0, "Client: Server max header list size: " << value);
                    break;
                default:
                    // Unknown setting identifiers MUST be ignored by recipient.
                    LOG_HTTP_TRACE_PA(0, "Client: Ignoring unknown setting ID " << static_cast<uint16_t>(id) << " from server");
                    break;
            }
        }

        // The server's first SETTINGS ends the assumed limit: the one it advertises, or none when it advertises none -- the
        // RFC's initial value (RFC 9113 §6.5.2). Before it, ASSUMED_PEER_MAX_CONCURRENT_STREAMS (Huly QB-1284).
        if (!_peer_settings_seen) {
            if (!limit_advertised) {
                _peer_max_concurrent_streams = DEFAULT_SETTINGS_MAX_CONCURRENT_STREAMS;
            }
            _peer_settings_seen = true;
        }

        std::vector<uint32_t> unblocked;
        if (initial_window) {
            unblocked = update_initial_peer_window_size(*initial_window);
            if (!this->ok() || !_connection_active)
                return; // a window past its limit ended the connection
        }

        // Send the SETTINGS ACK -- unless a thousand ACKs and PONGs the server solicited are still queued. Bound
        // SETTINGS-ACK amplification (CVE-2019-9515): like PONGs, ACKs are exempt from flow control, so a flood of
        // empty SETTINGS from a server that does not read grows the output pipe without limit. One count with the
        // PONGs, of the replies the output still holds (queue_control_reply()).
        LOG_HTTP_DEBUG_PA(0, "Client: Sending SETTINGS ACK to server");
        Http2FrameData<SettingsFrame> ack_frame;
        ack_frame.header.type  = static_cast<uint8_t>(FrameType::SETTINGS);
        ack_frame.header.flags = FLAG_ACK;
        ack_frame.header.set_stream_id(0);
        // ack_frame.header.set_payload_length(0); // Payload is empty, length is 0 (implicit in struct)
        if (!this->queue_control_reply(ack_frame)) [[unlikely]] {
            this->send_goaway_and_close(ErrorCode::ENHANCE_YOUR_CALM, "Excessive SETTINGS control frames (server flood)");
            return;
        }
        LOG_HTTP_DEBUG_PA(0, "Client: SETTINGS ACK sent to server");
        for (const uint32_t stream_id : unblocked) {
            auto it = _client_streams.find(stream_id);
            if (it == _client_streams.end())
                continue; // erased by an earlier one's flush
            if (it->second.has_pending_data_to_send) {
                try_send_pending_data_for_stream(it->first, it->second);
                if (!this->ok() || !_connection_active)
                    return;
            }
        }
        // The frame applied whole and acknowledged: a limit it changed is told now, so that what waits past it is sent
        // under the frame's other settings, never mid-frame (Huly QB-1284).
        if (_peer_max_concurrent_streams != stream_limit_before) {
            Http2StreamLimitEvent limit{_peer_max_concurrent_streams};
            if constexpr (qb::has_on<IO_Handler, Http2StreamLimitEvent>) {
                this->get_io_handler().on(limit);
            }
        }
    }

    // Called by FramerBase (Http2Protocol)
    void
    on(Http2FrameData<RstStreamFrame> rst_event) {
        if (!this->ok() || !_connection_active)
            return;

        const uint32_t  stream_id  = rst_event.header.get_stream_id();
        const ErrorCode error_code = rst_event.payload.error_code;

        if (stream_id == 0) {
            send_goaway_and_close(ErrorCode::PROTOCOL_ERROR, "RST_STREAM frame on stream 0");
            return;
        }

        auto it = _client_streams.find(stream_id);
        if (it != _client_streams.end()) {
            Http2ClientStream &stream  = it->second;
            stream.rst_stream_received = true;
            stream.error_code          = error_code;
            stream.state               = Http2StreamConcreteState::CLOSED;

            if (!stream.response_dispatched) { // Only dispatch error if no response was/will be sent
                Http2StreamErrorEvent stream_error_event{stream_id, error_code, "RST_STREAM received from peer"};
                stream_error_event.response_begun = stream.response_begun; // REFUSED_STREAM after a head: no claim (QB-1284)
                this->_io.on(stream_error_event);
            }
            // Use the local `stream_id`, NOT `stream.id`: the user error handler above can
            // synchronously send_request() → _client_streams.emplace(), relocating the flat
            // (ska) map in release builds and dangling `stream` (UAF, ASan-invisible).
            try_close_stream_context_by_id(stream_id, ErrorCode::STREAM_CLOSED, "RST_STREAM received from peer");
        } else if (is_idle_stream(stream_id)) { // either parity (RFC 9113 §6.4)
            send_goaway_and_close(ErrorCode::PROTOCOL_ERROR, "RST_STREAM frame received on idle stream");
        }
        // If stream not found, RST is for an unknown/already closed stream. Can be ignored.
    }

    // Called by FramerBase (Http2Protocol)
    void
    on(Http2FrameData<PushPromiseFrame> pp_event) {
        if (!this->ok() || !_connection_active)
            return;

        uint32_t associated_stream_id = pp_event.header.get_stream_id();
        uint32_t promised_stream_id   = pp_event.payload.promised_stream_id;

        if (promised_stream_id == 0 || (promised_stream_id % 2 != 0)) {
            // Per RFC 9113, Section 6.6: "Promised stream identifiers MUST be
            // even-numbered integers." and "A PUSH_PROMISE frame that promises an
            // odd-numbered stream identifier MUST be treated as a connection error
            // (Section 5.4.1) of type PROTOCOL_ERROR."
            send_goaway_and_close(ErrorCode::PROTOCOL_ERROR, "PUSH_PROMISE with invalid promised_stream_id (0 or odd)");
            return;
        }

        // Check if this client instance is configured to accept pushes generally.
        // This is based on the SETTINGS_ENABLE_PUSH value *we* would send to the server (default 0 —
        // DEFAULT_SETTINGS_ENABLE_PUSH_CLIENT — so a bare map with no explicit entry stays push-off).
        bool client_allows_push_globally = this->get_setting_value_or_default(Http2SettingIdentifier::SETTINGS_ENABLE_PUSH, 0) == 1;
        if (!client_allows_push_globally) {
            // We advertised SETTINGS_ENABLE_PUSH=0, so a PUSH_PROMISE is illegal — RFC 9113 §8.4: "An
            // endpoint that has ... set this parameter to 0 ... MUST treat the receipt of a PUSH_PROMISE
            // frame as a connection error (Section 5.4.1) of type PROTOCOL_ERROR." GOAWAY-and-close
            // (matching the server's mirror handler on(PushPromiseFrame) and nghttp2) rather than the old
            // RST-and-continue, which (a) diverged from the server and the RFC, (b) let a hostile server
            // flood pushes for an unbounded RST_STREAM reply stream (RST is exempt from flow control),
            // and (c) skipped the promised header block below, desyncing the HPACK decoder table.
            send_goaway_and_close(ErrorCode::PROTOCOL_ERROR, "PUSH_PROMISE received while SETTINGS_ENABLE_PUSH=0");
            return;
        }

        // Server also has a SETTINGS_ENABLE_PUSH. While _peer_allows_push stores what server advertised,
        // for receiving a PUSH_PROMISE, our setting is primary for refusal.
        // If server sends PUSH_PROMISE when _peer_allows_push was false from server's SETTINGS, that's an issue with server.

        auto assoc_it = _client_streams.find(associated_stream_id);
        if (assoc_it == _client_streams.end()
            || !(assoc_it->second.state == Http2StreamConcreteState::OPEN
                 || assoc_it->second.state == Http2StreamConcreteState::HALF_CLOSED_REMOTE)) {
            // Associated stream must be open or half-closed (remote) for PUSH_PROMISE to be valid.
            send_goaway_and_close(ErrorCode::PROTOCOL_ERROR, "PUSH_PROMISE on an invalid or non-existent associated stream");
            return;
        }

        if (_client_streams.count(promised_stream_id)) { // Check only active streams, pending_pushed_streams is for server
            send_goaway_and_close(ErrorCode::PROTOCOL_ERROR, "PUSH_PROMISE for already existing client stream ID");
            return;
        }

        // RFC 9113 §5.1.1: "The identifier of a newly established stream MUST be numerically greater
        // than all streams that the initiating endpoint has opened or reserved... An endpoint that
        // receives an unexpected stream identifier MUST respond with a connection error of type
        // PROTOCOL_ERROR." The `_client_streams.count()` check above cannot enforce this: a closed
        // stream is ERASED from that map, so a server could re-promise an even id it had already
        // used, or promise ids out of order (100 then 4). The server side enforces the mirror rule
        // for client-initiated streams via `_last_client_initiated_stream_id`; this is the half that
        // was missing here.
        //
        // NOTE ON REACHABILITY: everything from here down is currently DEAD CODE. The client
        // hardcodes `_our_settings[SETTINGS_ENABLE_PUSH] = 0` in initialize_our_settings_map(),
        // `_our_settings` is private, and no constructor or setter exposes it — so the
        // `client_allows_push_globally` test above always fails and every PUSH_PROMISE takes the
        // GOAWAY branch. This guard is defensive, for the day push becomes configurable; it is not
        // fixing a reachable defect today.
        if (promised_stream_id <= _last_promised_stream_id) {
            send_goaway_and_close(ErrorCode::PROTOCOL_ERROR, "PUSH_PROMISE with a non-monotonic promised stream id");
            return;
        }

        // Decode headers from PUSH_PROMISE payload.
        //
        // This MUST happen before any refusal that returns. HPACK is a CONNECTION-WIDE stateful
        // compression context: skipping a header block leaves our decoder's dynamic table out of
        // sync with the server's encoder, and every subsequent header block on the connection then
        // decodes to garbage. The SETTINGS_ENABLE_PUSH=0 branch above was already restructured for
        // exactly this reason; the MAX_CONCURRENT_STREAMS refusal (now moved below, after this
        // decode) used to return early and skip it — so once push is enabled, a server merely
        // pushing more than our advertised limit (legitimate behaviour, answered with
        // REFUSED_STREAM) would corrupt the connection.
        //
        // Same reachability caveat as the monotonicity guard above: this path is unreachable while
        // the client hardcodes SETTINGS_ENABLE_PUSH = 0. Corrected defensively, not a live fix.
        std::vector<hpack::HeaderField> temp_decoded_hpack_fields;
        bool                            is_incomplete_dummy = false;
        if (!_hpack_decoder.decode(pp_event.payload.header_block_fragment, temp_decoded_hpack_fields, is_incomplete_dummy)) {
            LOG_HTTP_ERROR_PA(associated_stream_id, "Client: HPACK decode failed for PUSH_PROMISE headers.");
            send_goaway_and_close(ErrorCode::COMPRESSION_ERROR, "HPACK decode failed for PUSH_PROMISE headers");
            return;
        }
        if (is_incomplete_dummy) {
            LOG_HTTP_ERROR_PA(associated_stream_id, "Client: HPACK decode incomplete for PUSH_PROMISE headers.");
            send_goaway_and_close(ErrorCode::COMPRESSION_ERROR, "HPACK decode incomplete for PUSH_PROMISE headers");
            return;
        }

        // The header block is now decoded and the HPACK table is in sync, so it is safe to refuse.
        // Check against our SETTINGS_MAX_CONCURRENT_STREAMS: this bounds how many concurrent streams
        // the server may push to us. RFC 9113 §8.4 — REFUSED_STREAM on the promised stream, which
        // leaves the connection healthy.
        const uint32_t our_advertised_max_concurrent_server_initiated_streams =
            get_setting_value_or_default(Http2SettingIdentifier::SETTINGS_MAX_CONCURRENT_STREAMS, DEFAULT_SETTINGS_MAX_CONCURRENT_STREAMS);
        if (get_active_stream_count(true) >= our_advertised_max_concurrent_server_initiated_streams) {
            _last_promised_stream_id = promised_stream_id; // the id is spent either way
            send_rst_stream(promised_stream_id, ErrorCode::REFUSED_STREAM,
                            "Client refusing PUSH_PROMISE due to its own MAX_CONCURRENT_STREAMS limit for incoming pushes");
            return;
        }

        _last_promised_stream_id = promised_stream_id;

        // Create and store the new stream in RESERVED_REMOTE state
        Http2ClientStream pushed_stream_obj(
            promised_stream_id,
            this->get_setting_value_or_default(Http2SettingIdentifier::SETTINGS_INITIAL_WINDOW_SIZE,
                                               DEFAULT_SETTINGS_INITIAL_WINDOW_SIZE), // Our receive window for this pushed stream
            _initial_peer_window_size); // Server's send window for this pushed stream (based on their settings)
        pushed_stream_obj.state                     = Http2StreamConcreteState::RESERVED_REMOTE;
        pushed_stream_obj.associated_stream_id      = associated_stream_id;
        pushed_stream_obj.synthetic_request_headers = temp_decoded_hpack_fields; // Store for the app

        // Create and emplace the pushed stream directly
        auto [iter, emplaced] = _client_streams.emplace(
            promised_stream_id, Http2ClientStream(promised_stream_id,
                                                  this->get_setting_value_or_default(Http2SettingIdentifier::SETTINGS_INITIAL_WINDOW_SIZE,
                                                                                     DEFAULT_SETTINGS_INITIAL_WINDOW_SIZE),
                                                  _initial_peer_window_size));
        if (!emplaced) {
            // Should not happen if count check above was correct, but as a safeguard.
            send_goaway_and_close(ErrorCode::INTERNAL_ERROR, "Failed to emplace new pushed stream context");
            return;
        }

        // Configure the stream after creation
        Http2ClientStream &pushed_stream        = iter->second;
        pushed_stream.state                     = Http2StreamConcreteState::RESERVED_REMOTE;
        pushed_stream.associated_stream_id      = associated_stream_id;
        pushed_stream.synthetic_request_headers = temp_decoded_hpack_fields; // Store for the app

        // Convert hpack::HeaderField to qb::http::Headers for the event
        qb::http::headers event_pseudo_headers_for_app;
        for (const auto &hf : temp_decoded_hpack_fields) {
            event_pseudo_headers_for_app.add_header(std::string(hf.name), std::string(hf.value));
        }

        Http2PushPromiseEvent event_to_dispatch{associated_stream_id, promised_stream_id, std::move(event_pseudo_headers_for_app)};

        if constexpr (qb::has_on<IO_Handler, Http2PushPromiseEvent>) {
            this->get_io_handler().on(event_to_dispatch);
            // IO_Handler is now responsible for calling application_reject_push if it wants to reject.
            // If it doesn't call reject, the stream remains RESERVED_REMOTE until server sends HEADERS/DATA for it.
        } else {
            // If IO_Handler cannot handle the event, reject the push by default.
            application_reject_push(promised_stream_id);
        }
    }

    /**
     * @brief Explicitly reject a server-promised (pushed) stream.
     *
     * Intended to be called by the application from its @c Http2PushPromiseEvent
     * handler. Sends @c RST_STREAM(REFUSED_STREAM) for the promised stream and
     * tears down its context, but only when the stream is still in the
     * @c RESERVED_REMOTE state; once the server has begun delivering the pushed
     * response (HEADERS/DATA) it is too late to reject this way and the call is a
     * no-op. Unknown or already-closed stream IDs are ignored. No effect if the
     * protocol is not OK or the connection is inactive.
     *
     * @param promised_stream_id The even-numbered stream ID promised by the peer.
     */
    void
    application_reject_push(uint32_t promised_stream_id) {
        if (!this->ok() || !_connection_active)
            return;

        auto it = _client_streams.find(promised_stream_id);
        if (it != _client_streams.end()) {
            Http2ClientStream &stream_to_reject = it->second;
            // Only reject if still in RESERVED_REMOTE. If server already sent HEADERS, it's too late to reject this way.
            if (stream_to_reject.state == Http2StreamConcreteState::RESERVED_REMOTE) {
                // send_rst_stream retires this node before notifying the application.
                send_rst_stream(promised_stream_id, ErrorCode::REFUSED_STREAM, "Push rejected by application");
            } else {
                // QB_LOG_WARN_PA(this->getName(), "Application tried to reject push for stream " << promised_stream_id
                //              << " but it was not in RESERVED_REMOTE state. Current state: " << static_cast<int>(it->second.state));
            }
        } else {
            // QB_LOG_WARN_PA(this->getName(), "Application tried to reject push for unknown/already cleaned stream ID: " <<
            // promised_stream_id);
        }
    }

    // Called by FramerBase (Http2Protocol)
    void
    on(Http2FrameData<GoAwayFrame> goaway_event) {
        const std::string debug_data_str(goaway_event.payload.additional_debug_data.begin(), goaway_event.payload.additional_debug_data.end());
        // At WARN for an error, or at each power of two of their count on the connection: one a server lowers for ever is
        // dispatched each time, and logged each time it was (Huly QB-1270).
        if (this->goaway_logged_at_warn(goaway_event.payload.error_code)) {
            LOG_HTTP_WARN_PA(0, "Client: Received GOAWAY frame #"
                                    << this->_goaways_received << ". Last Stream ID: " << goaway_event.payload.last_stream_id
                                    << ", Error: " << static_cast<int>(goaway_event.payload.error_code) << ", Debug: " << debug_data_str);
        }

        this->set_last_peer_initiated_stream_id_processed_in_goaway(goaway_event.payload.last_stream_id);
        _received_goaway   = true;
        _goaway_error_code = goaway_event.payload.error_code;
        // An error ends the connection now, before any observer runs below -- a response failed, the event: nothing the
        // application sends from them is written (Http2Protocol::write_frame()). It ended it after them (Huly QB-1270).
        if (goaway_event.payload.error_code != ErrorCode::NO_ERROR) {
            this->FramerBase::not_ok(goaway_event.payload.error_code);
        }

        // Mark streams with IDs greater than last_stream_id as effectively closed or failed.
        // Iterate over _client_streams and _pending_pushed_streams.
        //
        // Collect the IDs to close FIRST, then dispatch + erase outside the
        // iteration. process_complete_response_if_ready() can dispatch a ready
        // response and, because we just marked the stream CLOSED +
        // rst_stream_received, immediately erase that same element via
        // try_close_stream_context_by_id(). Erasing inside the loop would then
        // operate on an already-invalidated iterator (use-after-free).
        std::vector<uint32_t> ids_to_close;
        for (auto &entry : _client_streams) {
            if (entry.first > goaway_event.payload.last_stream_id && entry.second.id % 2 != 0) // Client-initiated
                ids_to_close.push_back(entry.first);
        }
        // A stream above the last identifier is never completed as a success: the server says it processed none of it, and
        // a response begun there -- HEADERS, part of a body, no END_STREAM -- was delivered as a complete 200, its failure
        // empty (in 3.3.0 too). Each leaves the map; the client fails its request with the GOAWAY, `not_processed`, or
        // `connection_closed` where a response had begun (the server contradicts itself), told by `responses_begun`
        // (Huly QB-1284).
        std::vector<uint32_t> responses_begun;
        for (uint32_t stream_id : ids_to_close) {
            auto it = _client_streams.find(stream_id);
            if (it == _client_streams.end())
                continue;
            if (it->second.response_begun && !it->second.response_dispatched) {
                responses_begun.push_back(stream_id);
            }
            _client_streams.forget(it);
        }
        for (auto it = _pending_pushed_streams.begin(); it != _pending_pushed_streams.end();) {
            if (it->first > goaway_event.payload.last_stream_id) {
                // LOG_WARN_PA("ClientHttp2Protocol", "[HTTP/2 Client] Pending PUSH stream " << it->first << " cancelled by GOAWAY.");
                // These streams were never fully "opened" to the app, so just remove.
                // No response to dispatch.
                it = _pending_pushed_streams.erase(it);
            } else {
                ++it;
            }
        }

        // Dispatch a general GOAWAY event to the IO_Handler
        if constexpr (qb::has_on<IO_Handler, Http2GoAwayEvent>) {
            Http2GoAwayEvent event{goaway_event.payload.error_code, goaway_event.payload.last_stream_id, debug_data_str};
            event.responses_begun = std::move(responses_begun);
            this->get_io_handler().on(event);
        }

        // An error GOAWAY ended the connection above (FramerBase::not_ok(), which has the qb-io transport close). A NO_ERROR
        // one is a graceful shutdown.
        if (goaway_event.payload.error_code == ErrorCode::NO_ERROR) {
            // For graceful shutdown, we might wait for active streams to complete or set a timer.
            // For now, if graceful, just mark that we received it. The IO layer might have its own logic.
            // If no streams are active that are <= last_stream_id, we can close.
            if (are_all_relevant_streams_closed(goaway_event.payload.last_stream_id)) {
                // LOG_INFO_PA("ClientHttp2Protocol", "[HTTP/2 Client] Graceful GOAWAY received and all relevant streams are closed. Signaling
                // connection closure.");
                this->FramerBase::not_ok(ErrorCode::NO_ERROR); // Signal a clean shutdown to the transport
            } else {
                // LOG_INFO_PA("ClientHttp2Protocol", "[HTTP/2 Client] Graceful GOAWAY received, but some streams <= last_stream_id are still
                // active. Waiting for them to complete.");
                _graceful_shutdown_initiated = true; // Protocol will check this later
            }
        }
    }

    // Called by FramerBase (Http2Protocol)
    void
    on(Http2FrameData<WindowUpdateFrame> wu_event) {
        LOG_HTTP_TRACE_PA(wu_event.header.get_stream_id(),
                          "Client: Received WINDOW_UPDATE frame with increment " << wu_event.payload.window_size_increment);
        // LOG_DEBUG_PA("ClientHttp2Protocol", "[HTTP/2 Client] Received WINDOW_UPDATE frame on stream " << wu_event.header.get_stream_id()
        //           << " with increment " << wu_event.payload.window_size_increment);

        if (wu_event.payload.window_size_increment == 0) { // a guard: the frame layer refuses it first (on_stream_frame_error)
            LOG_HTTP_ERROR_PA(wu_event.header.get_stream_id(), "Client: WINDOW_UPDATE with 0 increment");
            if (wu_event.header.get_stream_id() == 0) {
                this->send_goaway_and_close(ErrorCode::PROTOCOL_ERROR, "WINDOW_UPDATE with 0 increment for connection.");
            } else {
                on_stream_frame_error(ErrorCode::PROTOCOL_ERROR, "WINDOW_UPDATE with 0 increment for stream.", wu_event.header.get_stream_id());
            }
            return;
        }

        if (wu_event.header.get_stream_id() == 0) { // Connection-level window update
            if (_connection_send_window > MAX_WINDOW_SIZE_LIMIT - wu_event.payload.window_size_increment) {
                LOG_HTTP_ERROR_PA(0, "Client: Connection flow control window overflow. Current: " << _connection_send_window << ", Increment: "
                                                                                                  << wu_event.payload.window_size_increment);
                this->send_goaway_and_close(ErrorCode::FLOW_CONTROL_ERROR, "Connection flow control window overflow.");
                return;
            }
            _connection_send_window += wu_event.payload.window_size_increment;
            // LOG_DEBUG_PA("ClientHttp2Protocol", "[HTTP/2 Client] Connection send window updated to " << _connection_send_window);

            // The streams that hold request data they could not send are asked to send it in the order each began to
            // hold it -- first to wait, first served --, read from the stream map's list of them: as many streams as hold
            // data, and no slot of the map, whose walk reads every one it ever grew to, at a frame the server sends as
            // often as it likes. A stream its OWN window holds back stays listed and is asked at each of these frames:
            // whether it may send now is what the frame asks, and one list says who waits. Their numbers are taken first
            // and each is looked up before it is asked: a send may end the stream it serves, which leaves the map then,
            // and nothing of the list is held across one; a number whose stream left meanwhile is skipped. The asking
            // stops when the connection's window is spent: a stream asked then sends nothing (Huly QB-1284).
            if (_client_streams.none_holds_data()) {
                return;
            }
            const auto holding_data = _client_streams.holding_data();
            _window_update_reads.listed += holding_data.size();
            for (const uint32_t holding_id : holding_data) {
                if (_connection_send_window <= 0) {
                    break;
                }
                auto it = _client_streams.find(holding_id);
                if (it == _client_streams.end())
                    continue; // it left the map under an earlier send of this loop
                if (it->second.has_pending_data_to_send) {
                    ++_window_update_reads.asked;
                    try_send_pending_data_for_stream(it->first, it->second);
                    if (!this->_connection_active)
                        break;
                }
            }
        } else { // Stream-level window update
            auto *stream_ptr = get_stream_by_id(wu_event.header.get_stream_id());
            if (!stream_ptr) {
                if (is_idle_stream(wu_event.header.get_stream_id())) { // either parity (RFC 9113 §5.1)
                    this->send_goaway_and_close(ErrorCode::PROTOCOL_ERROR, "WINDOW_UPDATE frame received on idle stream");
                }
                // LOG_WARN_PA("ClientHttp2Protocol", "[HTTP/2 Client] WINDOW_UPDATE for unknown or closed stream " <<
                // wu_event.header.get_stream_id()); As per RFC 9113, Section 6.9: WINDOW_UPDATE can be received for a stream in the "closed"
                // state, as frames might cross paths. It SHOULD NOT be considered an error. For "half-closed (remote)" or "closed" state, it's
                // fine. If truly unknown (never existed or hard-closed long ago), it might be an issue, but spec says be tolerant.
                return;
            }
            Http2ClientStream &stream = *stream_ptr;

            if (stream.state == Http2StreamConcreteState::IDLE) {
                // LOG_ERROR_PA("ClientHttp2Protocol", "[HTTP/2 Client] WINDOW_UPDATE for stream " << stream.id << " in IDLE state.");
                // This is a connection error according to RFC 9113 Sec 6.9
                this->send_goaway_and_close(ErrorCode::PROTOCOL_ERROR, "WINDOW_UPDATE for idle stream");
                return;
            }

            if (stream.peer_window_size > MAX_WINDOW_SIZE_LIMIT - wu_event.payload.window_size_increment) {
                LOG_HTTP_ERROR_PA(stream.id, "Client: Stream flow control window overflow. Current: "
                                                 << stream.peer_window_size << ", Increment: " << wu_event.payload.window_size_increment);
                send_rst_stream(stream.id, ErrorCode::FLOW_CONTROL_ERROR, "Stream flow control window overflow");
                this->send_goaway_and_close(ErrorCode::FLOW_CONTROL_ERROR, "Stream window overflow lead to GOAWAY."); // Connection error
                return;
            }
            stream.peer_window_size += wu_event.payload.window_size_increment;
            // LOG_DEBUG_PA("ClientHttp2Protocol", "[HTTP/2 Client] Stream " << stream.id << " peer window updated to " <<
            // stream.peer_window_size);

            if (stream.has_pending_data_to_send) {
                try_send_pending_data_for_stream(stream.id, stream);
            }
        }
    }

    // Called by FramerBase (Http2Protocol)
    void
    on(Http2FrameData<PriorityFrame> priority_event) {
        if (!this->ok())
            return;

        if (priority_event.header.get_stream_id() == 0) {
            send_goaway_and_close(ErrorCode::PROTOCOL_ERROR, "PRIORITY frame on stream 0");
            return;
        }
        // PRIORITY frames can be received for any stream state.
        // Store it in stream context if stream exists.
        auto it = _client_streams.find(priority_event.header.get_stream_id());
        if (it != _client_streams.end()) {
            it->second.priority_info = priority_event.payload.priority_data;
        }
        // No other action required by client for basic compliance. Actual reprioritization is optional.
    }

    /**
     * @brief Send an HTTP/2 request
     * @param http_request The HTTP request to send
     * @param app_request_id Application-specific request ID
     * @param field_refusal Set, when given, when the request is refused for a field HTTP/1.1 cannot write -- in its
     *        header section or its trailers(): the field named, and why (append_sendable_request_fields(), Huly
     *        QB-1191). Nothing is encoded or sent for it, and the connection is untouched. Left as it was otherwise.
     * @return true if request was successfully initiated, false on error
     * @throws std::bad_alloc The request is refused its memory: it is given up whole -- forgotten when nothing of it left,
     *         its stream reset otherwise --, and the connection serves its other requests, unless part of a header block
     *         was lost, which ends it (encode_header_block(), Huly QB-1284).
     */
    [[nodiscard]] bool
    send_request(qb::http::Request http_request, uint64_t app_request_id = 0, std::string *field_refusal = nullptr) {
        LOG_HTTP_DEBUG_PA(0, "Client: send_request called for app_id " << app_request_id);

        if (!this->ok() || !_connection_active || _received_goaway) {
            LOG_HTTP_WARN_PA(0, "Client: Cannot send request. Protocol OK: " << this->ok() << ", Connection active: " << _connection_active
                                                                             << ", GOAWAY received: " << _received_goaway);
            return false;
        }

        if (at_peer_stream_limit()) {
            LOG_HTTP_WARN_PA(0, "Client: Cannot send request. Active streams: " << get_active_stream_count(false)
                                                                                << ", Peer max: " << _peer_max_concurrent_streams);
            return false;
        }
        if (stream_ids_exhausted()) [[unlikely]] {
            // The next id would carry the reserved bit: FrameHeader masks it, so the wire would
            // name a stream already used while the stream map keeps the unmasked key (Huly QB-525).
            LOG_HTTP_WARN_PA(0, "Client: Cannot send request. This connection has used its last stream identifier");
            return false;
        }

        const uint32_t stream_id = _next_client_stream_id, initiated_before = _last_initiated_stream_id;
        LOG_HTTP_DEBUG_PA(stream_id,
                          "Client: Initiating new request. Method: " << http_request.method() << ", URI: " << http_request.uri().source());

        // Create and emplace stream directly in-place
        auto [iter, emplaced] = _client_streams.emplace(
            stream_id, Http2ClientStream(stream_id, _initial_peer_window_size, get_initial_window_size_from_settings()));
        _next_client_stream_id += 2;
        _last_initiated_stream_id = stream_id;

        if (!emplaced) {
            LOG_HTTP_CRIT_PA(stream_id, "Client: Failed to emplace stream context for new stream");
            return false;
        }
        try {
            return send_request_on(iter, initiated_before, std::move(http_request), app_request_id, field_refusal);
        } catch (...) {
            give_up_request(stream_id, initiated_before);
            throw;
        }
    }

private:
    /// Gives up the request send_request() was sending on @p stream_id, in the handler of the exception that stopped it.
    void
    give_up_request(uint32_t stream_id, uint32_t initiated_before) noexcept {
        const auto it = _client_streams.find(stream_id);
        if (it == _client_streams.end()) {
            return; // reset already
        }
        if (!it->second.request_sent) { // its header block has not left; part of it lost, the connection has ended
            _client_streams.forget(it);
            if (this->ok()) {
                release_unsent_stream_id(stream_id, initiated_before);
            }
            return;
        }
        try {
            send_rst_stream(stream_id, ErrorCode::CANCEL, "request given up: no memory to send it", false);
        } catch (...) {
            this->end_for_exception(); // no memory to say so either: the end of the connection says it
        }
    }

    /// The second half of send_request(): the request on its stream, @p iter.
    [[nodiscard]] bool
    send_request_on(typename stream_map::iterator iter, uint32_t initiated_before, qb::http::Request &&http_request, uint64_t app_request_id,
                    std::string *field_refusal) {
        const uint32_t     stream_id      = iter->first;
        Http2ClientStream &stream_obj     = iter->second;
        stream_obj.application_request_id = app_request_id;
        stream_obj.method                 = std::string(http_request.method());
        stream_obj.state                  = Http2StreamConcreteState::IDLE;

        std::vector<hpack::HeaderField> hf_vector;
        char const *const               refused = prepare_bounded_request_headers(http_request, hf_vector, stream_obj, field_refusal);
        if (refused) [[unlikely]] {
            release_unsent_stream_id(stream_id, initiated_before); // nothing sent (QB-1073 trailers, QB-1274 bound)
            LOG_HTTP_WARN_PA(stream_id, "Client: Request refused: " << refused);
            _client_streams.forget(iter);
            return false;
        }
        // stream_obj.client_will_send_trailers is set by prepare_request_headers

        LOG_HTTP_DEBUG_PA(stream_id, "Client: Prepared " << hf_vector.size() << " headers for encoding");

        std::vector<uint8_t> encoded_header_block;
        if (!this->encode_header_block(_hpack_encoder, hf_vector, encoded_header_block)) {
            LOG_HTTP_ERROR_PA(stream_id, "Client: HPACK encoding failed for new request headers");
            _client_streams.forget(iter); // Remove the stream we just created
            send_goaway_and_close(ErrorCode::INTERNAL_ERROR, "HPACK encoding failed for new request headers");
            return false;
        }
        LOG_HTTP_DEBUG_PA(stream_id,
                          "Client: HPACK encoded " << hf_vector.size() << " headers into " << encoded_header_block.size() << " bytes");

        uint8_t header_flags = 0;

        const bool has_body = !http_request.body().empty();
        LOG_HTTP_DEBUG_PA(stream_id,
                          "Client: Request has body: " << has_body << ", Will send trailers: " << stream_obj.client_will_send_trailers);

        if (!has_body && !stream_obj.client_will_send_trailers) {
            header_flags |= FLAG_END_STREAM;
            LOG_HTTP_DEBUG_PA(stream_id, "Client: Adding END_STREAM flag to HEADERS");
        }

        LOG_HTTP_DEBUG_PA(stream_id, "Client: Sending HEADERS frame");
        if (!this->send_headers_with_continuation(stream_id, header_flags, std::move(encoded_header_block))) {
            LOG_HTTP_ERROR_PA(stream_id, "Client: Failed to send HEADERS frame - protocol not OK");
            _client_streams.forget(iter); // Remove the stream we just created
            return false;
        }

        LOG_HTTP_DEBUG_PA(stream_id, "Client: HEADERS frame sent successfully");

        // HEADERS sent successfully, now update stream state.
        stream_obj.request_sent = true;
        stream_obj.state        = Http2StreamConcreteState::OPEN;
        if (header_flags & FLAG_END_STREAM) {
            stream_obj.end_stream_sent = true;
            stream_obj.state           = Http2StreamConcreteState::HALF_CLOSED_LOCAL;
            LOG_HTTP_DEBUG_PA(stream_id, "Client: Stream state set to HALF_CLOSED_LOCAL");
        } else {
            LOG_HTTP_DEBUG_PA(stream_id, "Client: Stream state set to OPEN");
        }

        // Store the original request if it has a body or if trailers will be sent.
        // The body will be consumed from stream_obj.original_request_to_send.
        if (has_body || stream_obj.client_will_send_trailers) {
            stream_obj.original_request_to_send = std::move(http_request); // Move the input request now
            stream_obj.send_buffer_offset       = 0;
            stream_obj.has_pending_data_to_send = has_body;
            LOG_HTTP_DEBUG_PA(stream_id, "Client: Stored request for body/trailers sending");
        } else {
            stream_obj.has_pending_data_to_send = false;
            LOG_HTTP_DEBUG_PA(stream_id, "Client: No body or trailers to send");
            // http_request goes out of scope if not moved, its body potentially cleaned up.
        }

        // If there's a body to send, make the first attempt now.
        if (stream_obj.has_pending_data_to_send) {
            if (!_send_request_body_data_internal(stream_obj)) {
                // Error occurred during initial body send (e.g., connection broke).
                // _send_request_body_data_internal would have set has_pending_data_to_send if appropriate.
                // No need to remove stream from _client_streams here, error handling in on(IO) or subsequent calls will handle it.
                LOG_HTTP_ERROR_PA(stream_obj.id, "Client: _send_request_body_data_internal failed during initial send.");
                return false;
            }
        }

        // A request that sets the fields its `trailer` header announces ends with them as soon as
        // its body is out: here when the body fit the windows (or there is none), else when they
        // reopen (try_send_pending_data_for_stream). They used to wait for a WINDOW_UPDATE the
        // server had no reason to send, and the request never ended (Huly QB-1061). A request
        // that announces fields it does not set leaves them to send_request_trailers(), unless
        // the caller never hands trailers over (set_explicit_request_trailers(false)): its stream
        // then ends here, with an empty trailer block. Which it is, the plan says, never the fields
        // left once those its `connection` header names are dropped (Huly QB-1202).
        if (stream_obj.client_will_send_trailers && !stream_obj.has_pending_data_to_send && !stream_obj.end_stream_sent
            && !stream_obj.queued_trailer_fields) {
            bool planned        = false;
            auto trailer_fields = outgoing_trailer_fields(stream_obj.original_request_to_send, &planned, true);
            if (planned || !_explicit_request_trailers) {
                // The stream may be closed and erased past this call: nothing below touches it.
                (void) send_request_trailer_block(stream_obj, std::move(trailer_fields));
                return true;
            }
        }

        if (stream_obj.state == Http2StreamConcreteState::CLOSED) {
            try_close_stream_context_by_id(stream_obj.id, ErrorCode::NO_ERROR);
        }
        return true;
    }

public:
    [[nodiscard]] uint32_t
    last_initiated_stream_id() const noexcept {
        return _last_initiated_stream_id;
    }

    /// The highest stream identifier a client may open: identifiers are 31-bit (RFC 9113 §5.1.1).
    static constexpr uint32_t MAX_CLIENT_STREAM_ID = 0x7FFFFFFFu;

    /**
     * @brief True once this connection has opened its last client stream (2^31-1): send_request()
     *        refuses from then on, and new streams need a new connection (RFC 9113 §5.1.1). The
     *        persistent `qb::http2::Client` drains the connection and opens the next one.
     */
    [[nodiscard]] bool
    stream_ids_exhausted() const noexcept {
        return _next_client_stream_id > MAX_CLIENT_STREAM_ID;
    }

    /// The server's limit of concurrent streams this client assumes until the server's first SETTINGS frame is applied
    /// (Huly QB-1284): a client may send before the server's preface (RFC 9113 §3.4), and a burst before the SETTINGS
    /// overflowed a server's smaller limit. 100 is the floor RFC 9113 §6.5.2 recommends a server not go under, and the
    /// value Go's x/net/http2 and nghttp2 assume until those SETTINGS. A server whose limit is under it and under what
    /// was sent before its SETTINGS arrived refuses the streams past it (REFUSED_STREAM): those requests fail
    /// `not_processed`, safe to send again.
    static constexpr uint32_t ASSUMED_PEER_MAX_CONCURRENT_STREAMS = 100;

    /**
     * @brief Whether the server's SETTINGS_MAX_CONCURRENT_STREAMS is reached (RFC 9113 §5.1.2): send_request() opens no
     *        stream past it. The persistent `qb::http2::Client` keeps a request queued until a stream leaves the map
     *        (Http2StreamLeftEvent) or the server raises its limit (Http2StreamLimitEvent) -- it answered it 503
     *        `unavailable`, "Failed to send HTTP/2 request" (Huly QB-1284).
     */
    [[nodiscard]] bool
    at_peer_stream_limit() const noexcept {
        // The streams counted are a part of the map, which holds only streams not closed (_client_streams): under the
        // limit by its size, they are under it with no walk -- every request a server's limit leaves room for. The walk
        // ran once per request sent in 3.3.0, and twice here before this exit (Huly QB-1284).
        if (_client_streams.size() < _peer_max_concurrent_streams) {
            return false;
        }
        return get_active_stream_count(false) >= _peer_max_concurrent_streams;
    }

    /**
     * @brief Choose what ends a request that announces trailer fields (a `trailer` header) it
     *        does not set. A request that sets them sends them, after its body, either way.
     * @param explicit_trailers true (the default): its stream stays open, after the body, for
     *        send_request_trailers(). false: the stream ends once the body is out, with an empty
     *        trailer block -- for a caller that never hands trailers over, as qb::http2::Client,
     *        which would otherwise wait for its request timeout (Huly QB-1061).
     */
    void
    set_explicit_request_trailers(bool explicit_trailers) noexcept {
        _explicit_request_trailers = explicit_trailers;
    }

    /// See set_explicit_request_trailers().
    [[nodiscard]] bool
    explicit_request_trailers() const noexcept {
        return _explicit_request_trailers;
    }

    /**
     * @brief Announce a close the application asked for (RFC 9113 §6.8): queue GOAWAY(NO_ERROR)
     *        behind whatever the connection still has to send, and stop the protocol, so the io
     *        delivers that output, the GOAWAY last, and then closes (close-after-deliver). The
     *        last-stream-id is the last promised stream, 0 while push stays disabled. No GOAWAY
     *        event is dispatched: the caller is the one closing (Huly QB-1059).
     * @return true if the GOAWAY was queued; false if the connection was no longer live, or if there was no memory for
     *         the GOAWAY: the protocol is stopped all the same, and nothing follows what it had to send (Huly QB-1284).
     */
    bool
    send_shutdown_goaway() {
        if (!this->ok() || !_connection_active) {
            return false;
        }
        Http2FrameData<GoAwayFrame> goaway_frame;
        goaway_frame.header.type  = static_cast<uint8_t>(FrameType::GOAWAY);
        goaway_frame.header.flags = 0;
        goaway_frame.header.set_stream_id(0);
        goaway_frame.payload.last_stream_id = _last_promised_stream_id;
        goaway_frame.payload.error_code     = ErrorCode::NO_ERROR;
        bool queued                         = false;
        try {
            queued = this->write_frame(goaway_frame);
        } catch (std::exception const &) {
            LOG_HTTP_WARN("Client: GOAWAY not sent, its memory refused");
        }

        _connection_active           = false;
        _graceful_shutdown_initiated = true;
        this->FramerBase::not_ok(ErrorCode::NO_ERROR);
        return queued;
    }

    /**
     * @brief Give up a request this client sent and still holds: RST_STREAM(CANCEL) on its stream -- the stream is no
     *        longer needed (RFC 9113 §7) --, which is retired at once, so that it no longer counts against the server's
     *        limit; what the server sent on it before it read the reset is discarded (send_rst_stream()). For an
     *        application that takes a request back, as qb::http2::Client does with what a push that throws had already
     *        sent, or that answers it itself, as at the request's timeout (Huly QB-1246).
     * @param stream_id The stream of the request, one this client opened.
     * @param tell_the_handler true (the default): the io handler is told with Http2StreamErrorEvent when the response
     *        had not been dispatched, as for every reset this client sends. false: for an application that has answered
     *        the request already, and would hear a second end for it.
     * @return true if the reset was written; false when the connection is no longer live, or this client holds no
     *         request on that stream.
     */
    bool
    cancel_request(uint32_t stream_id, bool tell_the_handler = true) {
        if (!this->ok() || (stream_id & 1u) == 0u || _client_streams.find(stream_id) == _client_streams.end()) {
            return false;
        }
        send_rst_stream(stream_id, ErrorCode::CANCEL, "request given up by the client", tell_the_handler);
        return true;
    }

    /**
     * @brief Send trailer headers for a request
     * @details The request must have announced a trailer section (a "Trailer" header): otherwise
     *          the stream is reset with PROTOCOL_ERROR. The trailer block carries the stream's
     *          END_STREAM and always follows the LAST DATA frame of the body: while part of the
     *          body still waits for flow-control credit, the trailers are kept and leave right
     *          after it (Huly QB-521). A block larger than the peer's SETTINGS_MAX_FRAME_SIZE is
     *          split over CONTINUATION frames (Huly QB-522). Field names are sent lowercase; a field
     *          the request's `connection` header names is left out, and the block goes out empty
     *          when nothing is left (Huly QB-1202).
     * @param stream_id Stream ID
     * @param trailers Trailer headers to send
     * @return true if the trailers were sent or queued behind the body; false if the stream is unknown or already
     *         ended, a trailer section was already handed over, a field was refused, or the section passes the server's
     *         SETTINGS_MAX_HEADER_LIST_SIZE now (the stream is then reset; past it when it leaves, a reset only; QB-1274).
     */
    [[nodiscard]] bool
    send_request_trailers(uint32_t stream_id, const qb::http::headers &trailers) {
        auto *stream_ptr = get_stream_by_id(stream_id);
        if (!stream_ptr || stream_ptr->end_stream_sent || stream_ptr->queued_trailer_fields) {
            return false;
        }
        Http2ClientStream &stream = *stream_ptr;

        if (!stream.client_will_send_trailers) {
            send_rst_stream(stream.id, ErrorCode::PROTOCOL_ERROR, "Trailers not announced");
            return false;
        }

        // Validate trailers. A field the request's `connection` header names is connection-specific with it, in this
        // section as in the header section (RFC 9110 §7.6.1): left out (Huly QB-1202).
        const auto                      nominated = connection_nominated_fields(stream.original_request_to_send);
        std::vector<hpack::HeaderField> trailer_fields;
        for (const auto &header_item : trailers.headers()) {
            if (header_item.first.empty() || header_item.first[0] == ':') {
                send_rst_stream(stream.id, ErrorCode::PROTOCOL_ERROR, "Invalid trailer field name");
                return false;
            }

            std::string name_lower = header_item.first;
            std::transform(name_lower.begin(), name_lower.end(), name_lower.begin(),
                           [](char c) { return qb::http::utility::ascii_to_lower(c); });
            if (!nominated.empty() && std::find(nominated.begin(), nominated.end(), name_lower) != nominated.end()) [[unlikely]] {
                continue;
            }

            if (qb::http::detail::is_forbidden_trailer_field(name_lower)) {
                send_rst_stream(stream.id, ErrorCode::PROTOCOL_ERROR, "Forbidden header in trailers: " + header_item.first);
                return false;
            }

            // Handle multi-value headers: iterate over all values in the vector
            for (const auto &value : header_item.second) {
                if (!HeaderValidator::is_valid_header_field(name_lower, value)) {
                    send_rst_stream(stream.id, ErrorCode::PROTOCOL_ERROR, "Invalid trailer header field format: " + header_item.first);
                    return false;
                }
                trailer_fields.emplace_back(name_lower, value);
            }
        }

        if (stream.has_pending_data_to_send) {
            // Part of the body still waits for flow-control credit: the trailer block must follow
            // its last DATA frame, so try_send_pending_data_for_stream() sends it then -- judged
            // against the server's bound here, and again there (Huly QB-1274).
            return queue_trailer_section(stream, std::move(trailer_fields));
        }
        return send_request_trailer_block(stream, std::move(trailer_fields));
    }

    /**
     * @brief Get reference to I/O handler
     * @return Reference to I/O handler
     */
    [[nodiscard]] IO_Handler &
    get_io_handler() noexcept {
        return this->_io;
    }

    /**
     * @brief Get reference to I/O handler (const version)
     * @return Const reference to I/O handler
     */
    [[nodiscard]] const IO_Handler &
    get_io_handler() const noexcept {
        return this->_io;
    }

    /**
     * @brief Send HTTP/2 connection preface
     *
     * The client must send the HTTP/2 connection preface immediately after
     * the TLS handshake completes and before sending any HTTP/2 frames.
     * The preface is: "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
     */
    void
    send_connection_preface() {
        LOG_HTTP_DEBUG_PA(0, "Client: Sending HTTP/2 connection preface");

        // Send the raw preface bytes directly to the transport
        this->_io.out() << HTTP2_CONNECTION_PREFACE;

        LOG_HTTP_DEBUG_PA(0, "Client: HTTP/2 connection preface sent (" << HTTP2_CONNECTION_PREFACE.size() << " bytes)");

        // After sending its own preface, the client expects to receive frames from the server (e.g., SETTINGS).
        // Transition the parser state to expect a frame header.
        this->_current_state = FramerBase::ParserState::EXPECTING_FRAME_HEADER;
        LOG_HTTP_DEBUG_PA(0, "Client: State transitioned to EXPECTING_FRAME_HEADER after sending own preface.");

        // Manually trigger the logic that should occur after the client's preface has been sent.
        // This includes sending our initial SETTINGS frame and, if in single request mode, the request itself.
        // This effectively replaces the base class's mechanism of calling on(PrefaceCompleteEvent)
        // which was based on the client *receiving* a preface (which it doesn't).
        this->on(qb::protocol::http2::PrefaceCompleteEvent{});
    }

    /**
     * @brief A frame error RFC 9113 makes a STREAM error -- a WINDOW_UPDATE of 0 (§6.9), a PRIORITY that is not 5 octets,
     *        an empty one included (§6.3): the frame layer hands it here, as it does to the server's hook of this name,
     *        where it ended the client's connection with neither a reset nor a GOAWAY (Huly QB-1270). A request in flight
     *        is reset and fails, the connection serving on; a stream that has closed is reset too, a reply the server draws
     *        for nothing, counted while it is queued (send_rst_stream()); a stream this client reset ignores it, as any
     *        frame the server sent there before it read the reset (§5.1), a frame that makes no progress and takes a token
     *        of their bucket (protocol_limits::NO_PROGRESS_FRAME_BURST). On an idle stream, which no RST_STREAM may name
     *        (§6.4), or on stream 0, it is a connection error, with its GOAWAY (§5.4.1). Public only for the frame layer to
     *        reach it.
     */
    void
    on_stream_frame_error(ErrorCode error_code, const std::string &message, uint32_t stream_id) {
        if (stream_id == 0 || is_idle_stream(stream_id)) {
            send_goaway_and_close(error_code, message);
            return;
        }
        if (_reset_streams.contains(stream_id)) {
            (void) this->refuse_no_progress_frame(); // ignored, as any frame there: no progress (Huly QB-1270)
            return;
        }
        send_rst_stream(stream_id, error_code, message);
    }

private:
    /**
     * @brief A HEADERS frame on a stream that has closed, as the client answers it: the first one on the connection is
     *        logged at WARN, then one line each time their count reaches a power of two, with that count -- 1, 2, 4, 8 and
     *        so on: a server that sends them cannot flood the log, and the trace still says how many came. One WARN line
     *        was written for each, without a bound (Huly QB-1270).
     */
    void
    log_headers_on_closed_stream([[maybe_unused]] uint32_t stream_id) noexcept {
        const std::uint64_t seen = ++_headers_on_closed_streams;
        if (std::has_single_bit(seen)) {
            LOG_HTTP_WARN_PA(stream_id, "Client: Received HEADERS for a closed stream, #"
                                            << seen << " on this connection: sending RST_STREAM"
                                            << (seen == 1 ? " (the next are logged at each power of two of their count)" : ""));
        }
    }
    /**
     * @brief Initialize our max frame size setting
     * @return Max frame size value
     */
    [[nodiscard]] uint32_t
    initialize_our_max_frame_size() {
        this->initialize_our_settings_map();
        return this->get_setting_value_or_default(Http2SettingIdentifier::SETTINGS_MAX_FRAME_SIZE, DEFAULT_SETTINGS_MAX_FRAME_SIZE);
    }

    /**
     * @brief Initialize our settings map with default values
     */
    void
    initialize_our_settings_map() {
        _our_settings[Http2SettingIdentifier::SETTINGS_HEADER_TABLE_SIZE]   = 4096;
        _our_settings[Http2SettingIdentifier::SETTINGS_ENABLE_PUSH]         = 0;
        _our_settings[Http2SettingIdentifier::SETTINGS_INITIAL_WINDOW_SIZE] = 65535;
        _our_settings[Http2SettingIdentifier::SETTINGS_MAX_FRAME_SIZE]      = 16384;
        // The bound the decoder enforces (set in reset()), advertised, as the server advertises its own: nothing was,
        // and a response past 1 MiB closed the connection (Huly QB-1211). Past it a response's stream is reset.
        _our_settings[Http2SettingIdentifier::SETTINGS_MAX_HEADER_LIST_SIZE] =
            static_cast<uint32_t>(::qb::http2::protocol_limits::MAX_HEADER_LIST_SIZE);
    }

    /**
     * @brief Get initial window size from settings
     * @return Initial window size
     */
    [[nodiscard]] uint32_t
    get_initial_window_size_from_settings() const noexcept {
        return get_setting_value_or_default(Http2SettingIdentifier::SETTINGS_INITIAL_WINDOW_SIZE, DEFAULT_SETTINGS_INITIAL_WINDOW_SIZE);
    }

    /**
     * @brief Get setting value or default
     * @param id Setting identifier
     * @param default_val Default value if setting not found
     * @return Setting value
     */
    [[nodiscard]] uint32_t
    get_setting_value_or_default(Http2SettingIdentifier id, uint32_t default_val) const noexcept {
        auto it = _our_settings.find(id);
        if (it != _our_settings.end()) {
            return it->second;
        }
        return default_val;
    }

    /**
     * @brief Clear header assembly state
     */
    void
    clear_header_assembly_state() noexcept {
        _current_header_block_fragment.clear();
        _active_header_block_stream_id = 0;
        _continuation_frame_count      = 0; // per-header-block CONTINUATION flood budget
        _discarding_header_block       = false;
    }

    /**
     * @brief Start a header block the client refuses (a stream it already reset or closed, a
     *        block it does not expect): it is decoded, and its fields dropped.
     * @details The server's encoder indexed the block's fields in the connection's one dynamic
     *          table whether or not the client wants them, and its later blocks reference them
     *          (RFC 9113 §4.3, Huly QB-534). The block is assembled across its CONTINUATION
     *          frames under the usual limits; one that does not decode is a connection
     *          COMPRESSION_ERROR.
     */
    void
    begin_discarded_header_block(uint32_t stream_id, const std::vector<uint8_t> &fragment, bool end_headers) {
        if (!this->ok() || !_connection_active) {
            return; // the connection is going away: its compression state no longer matters
        }
        _current_header_block_fragment.clear();
        _active_header_block_stream_id = stream_id;
        _discarding_header_block       = true;
        _continuation_frame_count      = 0;
        append_discarded_header_fragment(fragment, end_headers);
    }

    /**
     * @brief Add a fragment to the refused block in assembly; at END_HEADERS decode it through
     *        the connection's decoder and drop the fields.
     */
    void
    append_discarded_header_fragment(const std::vector<uint8_t> &fragment, bool end_headers) {
        _current_header_block_fragment.insert(_current_header_block_fragment.end(), fragment.begin(), fragment.end());
        if (_current_header_block_fragment.size() > qb::http2::protocol_limits::MAX_HEADER_BLOCK_SIZE) {
            this->send_goaway_and_close(ErrorCode::ENHANCE_YOUR_CALM, "HTTP/2 header block exceeds configured limit");
            clear_header_assembly_state();
            return;
        }
        if (!end_headers) {
            return;
        }
        std::vector<hpack::HeaderField> dropped;
        bool                            incomplete = false;
        bool                            over_list  = false; // dropped all the same (Huly QB-1211)
        const bool decoded = _hpack_decoder.decode(_current_header_block_fragment, dropped, incomplete, over_list) && !incomplete;
        clear_header_assembly_state();
        if (!decoded) {
            this->send_goaway_and_close(ErrorCode::COMPRESSION_ERROR, "HPACK decoding error.");
        }
    }

    /**
     * @brief Check if all relevant streams are closed
     * @param last_peer_stream_id Last peer stream ID
     * @return true if all streams are closed
     */
    [[nodiscard]] bool
    are_all_relevant_streams_closed(uint32_t last_peer_stream_id) const noexcept {
        for (const auto &[stream_id, stream] : _client_streams) {
            if (stream_id % 2 != 0 && stream_id <= last_peer_stream_id) {
                if (stream.state != Http2StreamConcreteState::CLOSED && !stream.rst_stream_sent && !stream.rst_stream_received) {
                    return false;
                }
            }
        }
        return true;
    }

    /**
     * @brief Try to close stream context
     * @param stream_ref Stream reference
     * @param reason Error code
     * @param message Optional error message
     */
    void
    try_close_stream_context(Http2ClientStream &stream_ref, ErrorCode reason = ErrorCode::NO_ERROR, const std::string &message = "") {
        // FIX: Use reason and message for logging (previously unused TODO)
        if (reason != ErrorCode::NO_ERROR && !message.empty()) {
            LOG_HTTP_DEBUG_PA(stream_ref.id, "Closing stream with reason: " << static_cast<int>(reason) << " (" << message << ")");
        }
        auto it = _client_streams.find(stream_ref.id);
        if (it != _client_streams.end()
            && (it->second.state == Http2StreamConcreteState::CLOSED || it->second.rst_stream_sent || it->second.rst_stream_received)) {
            _client_streams.forget(it);
        }
    }

    /**
     * @brief Try to close stream context by ID
     * @param stream_id_param Stream ID
     * @param reason Error code
     * @param message Optional error message
     */
    void
    try_close_stream_context_by_id(uint32_t stream_id_param, ErrorCode reason = ErrorCode::NO_ERROR, const std::string &message = "") {
        auto *stream_ptr = get_stream_by_id(stream_id_param);
        if (stream_ptr) {
            try_close_stream_context(*stream_ptr, reason, message);
        }
    }

    /**
     * @brief A DATA frame on a stream the client holds nothing for.
     * @details On stream 0 (RFC 9113 §6.1) or an idle stream (§5.1) it is a connection error. On a stream this client
     *          reset (_reset_streams) it is discarded: the server sent it before it read the reset, and it still counts
     *          against the connection window, given back by a WINDOW_UPDATE as any DATA is (§5.1, §6.9). It closed the
     *          connection: a server streaming a body past MAX_BODY_SIZE had the stream reset, and its DATA already in
     *          flight then ended every other request on the connection (Huly QB-1270). It counts against the stream's
     *          window too, what the stream had left when it was reset, which the client never grows again: past it the
     *          server sends what it may not (§6.9.1), a connection error of type FLOW_CONTROL_ERROR. Only the connection
     *          window counted it, given back each time, and DATA on a reset stream had no bound (Huly QB-1270). A pushed stream that has closed
     *          answers it with a reset; a client stream closed otherwise -- its response completed, or the server reset
     *          it -- makes it a connection error of type STREAM_CLOSED (§5.1, closed; it was PROTOCOL_ERROR).
     * @param stream_id Stream ID
     * @param data_payload_size The frame's whole payload, padding included: what flow control counts (§6.1)
     * @param empty_end_stream The frame carries END_STREAM and no octet of data: on a stream this client reset it ends
     *        nothing, a frame that makes no progress (protocol_limits::NO_PROGRESS_FRAME_BURST)
     */
    void
    handle_data_for_unknown_stream(uint32_t stream_id, uint32_t data_payload_size, bool empty_end_stream) {
        if (stream_id == 0) [[unlikely]] {
            // It was read as a DATA on a closed pushed stream: a reset of stream 0 the client never sends, the connection
            // window spent and the connection kept (Huly QB-1270).
            send_goaway_and_close(ErrorCode::PROTOCOL_ERROR, "DATA frame received on stream 0");
            return;
        }
        if (is_idle_stream(stream_id)) {
            // Idle, where only HEADERS and PRIORITY are frames at all (RFC 9113 §5.1). An even one never promised was
            // reset, each DATA for a 13-octet reply (Huly QB-1270).
            send_goaway_and_close(ErrorCode::PROTOCOL_ERROR, (stream_id & 1u) != 0u ? "DATA for unknown client stream"
                                                                                    : "DATA frame received on idle stream (never promised)");
            return;
        }
        if (std::uint32_t *const window_left = _reset_streams.window_left(stream_id)) {
            // Its END_STREAM ends nothing here: an empty one takes a token of the bucket of the frames that make no progress,
            // as an empty DATA without END_STREAM did in the frame layer -- a server could send them for ever (Huly QB-1270).
            if (empty_end_stream && this->refuse_no_progress_frame()) {
                return;
            }
            if (*window_left < data_payload_size) [[unlikely]] {
                send_goaway_and_close(ErrorCode::FLOW_CONTROL_ERROR, "Stream flow control violation by peer.");
                return;
            }
            *window_left -= data_payload_size;
            discard_data(data_payload_size);
            return;
        }
        if (stream_id % 2 == 0) {
            // Even stream ID - a pushed stream
            auto it = _pending_pushed_streams.find(stream_id);
            if (it != _pending_pushed_streams.end()) {
                send_rst_stream(stream_id, ErrorCode::PROTOCOL_ERROR, "DATA before HEADERS on pushed stream");
                _pending_pushed_streams.erase(it);
            } else {
                send_rst_stream(stream_id, ErrorCode::STREAM_CLOSED, "DATA for unknown pushed stream");
            }
            discard_data(data_payload_size);
        } else {
            // Odd stream ID - client-initiated, closed by its response or the server's reset: the server sent it after its
            // END_STREAM or its RST_STREAM, a connection error of type STREAM_CLOSED (RFC 9113 §5.1, closed). It was
            // PROTOCOL_ERROR (Huly QB-1270).
            send_goaway_and_close(ErrorCode::STREAM_CLOSED, "DATA for closed client stream");
        }
    }

    /**
     * @brief Reset a stream for the DATA frame just read, whose octets the windows already took: a connection
     *        WINDOW_UPDATE they make due leaves first, with the reset -- it waited for whatever DATA came next, which the
     *        reset may leave none of (RFC 9113 §6.9). The frame's END_STREAM, if it has one, is recorded first: the
     *        server sent nothing behind it, and send_rst_stream() remembers only a stream the server could still send on
     *        (Huly QB-1270). @p stream is erased past this call.
     */
    void
    refuse_data(Http2ClientStream &stream, uint8_t flags, ErrorCode error_code, const char *reason, bool body_limit = false) {
        conditionally_send_connection_window_update();
        if ((flags & FLAG_END_STREAM) != 0) {
            stream.end_stream_received = true;
        }
        send_rst_stream(stream.id, error_code, reason, true, body_limit);
    }

    /**
     * @brief A DATA frame the client discards still counts against the connection window, and is given back with the
     *        connection WINDOW_UPDATE once the octets taken reach the threshold, as for a DATA the client reads (RFC 9113
     *        §6.9): the window is not lost. A server that sends past it is a connection FLOW_CONTROL_ERROR (§6.9.1). It
     *        was taken from the window without that check (Huly QB-1270).
     */
    void
    discard_data(uint32_t data_payload_size) {
        if (_connection_receive_window < data_payload_size) [[unlikely]] {
            this->send_goaway_and_close(ErrorCode::FLOW_CONTROL_ERROR, "Connection flow control violation by peer.");
            return;
        }
        _connection_receive_window -= data_payload_size;
        _connection_processed_bytes_for_window_update += data_payload_size;
        conditionally_send_connection_window_update();
    }

    /**
     * @brief Handle DATA frame for closed stream
     * @param stream Stream reference
     * @param data_payload_size Data payload size
     */
    void
    handle_data_for_closed_stream(Http2ClientStream &stream, uint32_t data_payload_size) {
        if (stream.id > 0 && stream.id <= _last_initiated_stream_id) {
            send_goaway_and_close(ErrorCode::STREAM_CLOSED, "DATA for closed stream");
        } else {
            // Ignore DATA for streams we haven't initiated yet
        }

        // Update windows
        _connection_receive_window -= data_payload_size;
        _connection_processed_bytes_for_window_update += data_payload_size;
        stream.local_window_size -= data_payload_size;
        stream.processed_bytes_for_window_update += data_payload_size;

        if (stream.processed_bytes_for_window_update >= stream.window_update_threshold && stream.window_update_threshold > 0) {
            uint32_t increment = stream.processed_bytes_for_window_update;
            send_window_update(stream.id, increment);
            stream.local_window_size += increment;
            stream.processed_bytes_for_window_update = 0;
        }

        conditionally_send_connection_window_update();
    }

    /**
     * @brief Prepare request headers for HPACK encoding
     * @param http_request The HTTP request
     * @param out_hf_vector Output vector for header fields
     * @param stream_context Stream context
     * @param field_refusal Set, when given, when the request is refused for a field HTTP/1.1 cannot write (send_request()).
     * @return nullptr when the block is ready; otherwise why the request is refused (its trailers()
     *         carries a field a trailer section cannot, Huly QB-1073; a field HTTP/1.1 cannot write, QB-1191).
     */
    [[nodiscard]] const char *
    prepare_request_headers(const qb::http::Request &http_request, std::vector<hpack::HeaderField> &out_hf_vector,
                            Http2ClientStream &stream_context, std::string *field_refusal = nullptr) {
        // Add pseudo-headers first (required order)
        out_hf_vector.emplace_back(":method", http_request.method());

        // Determine scheme
        std::string scheme = "https"; // Default
        const auto &uri    = http_request.uri();
        if (!uri.scheme().empty()) {
            scheme = std::string(uri.scheme());
        }
        out_hf_vector.emplace_back(":scheme", scheme);

        // Add :authority header: the URI's authority as every protocol writes it (qb::http::origin::authority,
        // Huly QB-1064), else the request's Host header.
        std::string authority;
        if (!uri.host().empty()) {
            authority = qb::http::origin::authority(uri);
        } else if (http_request.has_header("host")) {
            authority = http_request.header("host");
        }

        if (!authority.empty()) {
            out_hf_vector.emplace_back(":authority", authority);
        }

        // Add :path header
        std::string path = "/"; // Default
        if (!uri.path().empty()) {
            path = std::string(uri.path());
        }
        if (!uri.encoded_queries().empty()) {
            path += "?" + std::string(uri.encoded_queries());
        }
        out_hf_vector.emplace_back(":path", path);

        // The regular fields, under the clients' rule (append_sendable_request_fields, Huly QB-1191): a field HTTP/1.1
        // cannot write refuses the request, before anything of it is encoded; a connection-specific field -- or one
        // the `connection` header names, a `te` other than `trailers`, `host` (folded into :authority) and
        // `content-length` (written below) -- is left out; a value leaves without the SP and HTAB at its edges. A name
        // is lowercase already: the headers map stores it folded.
        if (!append_sendable_request_fields(http_request, out_hf_vector, field_refusal)) [[unlikely]] {
            return "a header field cannot be sent";
        }
        // A trailer announcement: the stream ends with a trailer section
        if (const auto trailer = http_request.headers().find("trailer"); trailer != http_request.headers().end() && !trailer->second.empty()) {
            stream_context.client_will_send_trailers = true;
        }

        // The fields the `trailer` header announces leave in the trailer section
        // (outgoing_trailer_fields), not here: they used to be sent twice (Huly QB-1061). A request
        // with trailers() ends with a trailer section too, announced if it announces nothing itself;
        // one a trailer section cannot carry is refused before anything is sent (Huly QB-1073).
        if (http_request.has_trailers()) {
            stream_context.client_will_send_trailers = true;
        }
        if (stream_context.client_will_send_trailers) {
            if (const char *refused = prepare_trailed_header_block(out_hf_vector, http_request, true, field_refusal)) {
                return refused;
            }
        }

        // Add content-length if body is present and not using trailers
        if (!http_request.body().empty() && !stream_context.client_will_send_trailers) {
            out_hf_vector.emplace_back("content-length", std::to_string(http_request.body().size()));
        }
        return nullptr;
    }

    bool
    _send_request_body_data_internal(Http2ClientStream &active_stream) {
        // However this ends, the stream map is told whether the stream holds data it could not send -- listed for the
        // connection's WINDOW_UPDATE from then on, or out of that list. This function alone leaves a stream holding
        // data, or holding none any more (send_request() sets the flag and comes here at once), Huly QB-1284.
        const struct noted_on_return {
            stream_map        &streams;
            Http2ClientStream &stream;
            ~noted_on_return() {
                streams.note_data_held(stream);
            }
        } noted{_client_streams, active_stream};
        // Check if there is actually a body to send from the stored original request
        if (!active_stream.has_pending_data_to_send || active_stream.original_request_to_send.body().empty()) {
            active_stream.has_pending_data_to_send = false;
            return true; // Nothing to send, or body is empty
        }

        const auto &body_pipe     = std::as_const(active_stream.original_request_to_send).body().raw(); // a read: creates no pipe
        size_t      body_size     = body_pipe.size();
        const char *body_data_ptr = body_pipe.data();

        // active_stream.send_buffer_offset tracks progress within body_pipe

        while (active_stream.send_buffer_offset < body_size) {
            if (!this->ok() || !_connection_active) {
                // Connection issue, data remains pending, offset is preserved.
                active_stream.has_pending_data_to_send = (active_stream.send_buffer_offset < body_size);
                return false; // Indicate connection/protocol error
            }

            int64_t connection_can_send = _connection_send_window;
            int64_t stream_can_send     = active_stream.peer_window_size;

            if (connection_can_send <= 0 || stream_can_send <= 0) {
                // Flow control blocked, data remains pending, offset is preserved.
                active_stream.has_pending_data_to_send = (active_stream.send_buffer_offset < body_size);
                return true; // Indicate flow control block, not a protocol error from this function's perspective
            }

            size_t max_frame_payload_size = this->get_peer_max_frame_size();
            size_t remaining_body_to_send = body_size - active_stream.send_buffer_offset;

            size_t chunk_size = std::min(
                {remaining_body_to_send, max_frame_payload_size, static_cast<size_t>(connection_can_send),
                 static_cast<size_t>(stream_can_send)});

            if (chunk_size == 0 && remaining_body_to_send > 0) {
                // Still effectively blocked by calculated chunk_size being zero.
                active_stream.has_pending_data_to_send = true;
                return true;
            }
            if (chunk_size == 0 && remaining_body_to_send == 0) { // Should imply offset == body_size
                break;                                            // All body data sent
            }

            Http2FrameData<DataFrame> data_frame;
            data_frame.header.type  = static_cast<uint8_t>(FrameType::DATA);
            data_frame.header.flags = 0; // No PADDED flag by default
            data_frame.header.set_stream_id(active_stream.id);

            // Populate payload directly with data chunk
            data_frame.payload.data_payload.assign(body_data_ptr + active_stream.send_buffer_offset,
                                                   body_data_ptr + active_stream.send_buffer_offset + chunk_size);

            if (active_stream.send_buffer_offset + chunk_size == body_size && !active_stream.client_will_send_trailers) {
                data_frame.header.flags |= FLAG_END_STREAM;
            }

            (void) this->write_frame(data_frame);
            if (!this->ok()) {
                active_stream.has_pending_data_to_send = true;
                return false;
            }

            // Once the frame is in the output, and not before: a refused one takes nothing of the body nor of the windows
            // (Huly QB-1284).
            active_stream.send_buffer_offset += chunk_size;
            _connection_send_window -= chunk_size;
            active_stream.peer_window_size -= chunk_size;

            if (data_frame.header.flags & FLAG_END_STREAM) {
                active_stream.end_stream_sent = true;
                if (active_stream.state == Http2StreamConcreteState::OPEN) {
                    active_stream.state = Http2StreamConcreteState::HALF_CLOSED_LOCAL;
                } else if (active_stream.state == Http2StreamConcreteState::HALF_CLOSED_REMOTE) {
                    active_stream.state = Http2StreamConcreteState::CLOSED;
                }
            }
        } // end while loop for sending data

        // After the loop, update has_pending_data_to_send based on whether all data was processed.
        active_stream.has_pending_data_to_send = (active_stream.send_buffer_offset < body_size);
        return true; // Return true if operations were successful or gracefully blocked by flow control
    }

    // (dispatch_complete_response was removed: it had zero callers and carried the exact
    //  capture-before-dispatch UAF the dispatch order closes — it did `_io.on(std::move(...))` and then
    //  wrote/read the `stream` ref, which a handler that re-entrantly closes that stream has
    //  already erased (see the CAUTION in process_complete_response_if_ready: with ska's chained
    //  map the hazard is the erase, not a relocation). Deleted so it cannot be resurrected as a
    //  landmine; the live completion path is process_complete_response_if_ready, which snapshots
    //  first. See git history if a client-side final-dispatch helper is ever needed again.)

    // (the try_close_stream_context(uint32_t) overload was removed: it had zero callers, and its
    //  erase rule diverged from the live try_close_stream_context(Http2ClientStream &) above — it
    //  additionally erased on `end_stream_sent && end_stream_received` without the state having
    //  reached CLOSED, and it dispatched an Http2StreamErrorEvent before erasing, which the live
    //  overload never does. Two same-named overloads with different semantics, picked by whether a
    //  caller happened to hold an id or a reference, is a landmine; deleted so it cannot be called
    //  by accident. See git history if a by-id close helper is ever needed again — the by-id entry
    //  point is try_close_stream_context_by_id(), which forwards to the reference overload.)

    /**
     * @brief Send RST_STREAM frame
     * @details The reset of a request in flight retires it: the server draws one for each request this client opened,
     *          no more. Any other reset -- of a stream that is closed, of one the server opened -- is a reply the
     *          server draws for nothing, as a PONG or a SETTINGS ACK is, and counts with them while the output holds it
     *          (control_replies_at_bound(), control_reply_written()): with MAX_QUEUED_CONTROL_REPLIES of them queued it
     *          is not written and the connection is closed with GOAWAY(ENHANCE_YOUR_CALM). They had no bound: a server
     *          that read nothing and sent HEADERS on a closed stream queued a reset for each, up to the write-buffer
     *          cap (Huly QB-1270; CVE-2019-9514 from the client's side). A stream the client held when it reset it,
     *          and that the server had not ended, is remembered (_reset_streams): what the server sent on it before it
     *          read the reset is discarded, not answered. Only these resets are remembered, at most one per stream the
     *          client holds -- a request it opened, a stream promised: a frame on a stream it does not hold adds
     *          nothing to that memory.
     * @param stream_id Stream ID
     * @param error_code Error code
     * @param debug_message Optional debug message
     * @param tell_the_handler false: the io handler is not told of the reset (cancel_request())
     * @param body_limit true for the reset of a response body past the client's limit (Http2StreamErrorEvent::body_limit)
     * @param own_request true for the reset of the client's own request: its trailer section (Http2StreamErrorEvent::own_request)
     */
    void
    send_rst_stream(uint32_t stream_id, ErrorCode error_code, const std::string &debug_message = "", bool tell_the_handler = true,
                    bool body_limit = false, bool own_request = false) {
        if (!this->ok() || stream_id == 0)
            return;

        const auto it        = _client_streams.find(stream_id);
        const bool solicited = (stream_id & 1u) == 0u || it == _client_streams.end(); // not a request in flight
        if (solicited && this->control_replies_at_bound()) [[unlikely]] {
            this->send_goaway_and_close(ErrorCode::ENHANCE_YOUR_CALM, "Excessive stream resets solicited (server flood)");
            return;
        }
        if (it != _client_streams.end()) {
            _reset_streams.make_room(); // refused, nothing has left
        }

        Http2FrameData<RstStreamFrame> rst_frame;
        rst_frame.header.type  = static_cast<uint8_t>(FrameType::RST_STREAM);
        rst_frame.header.flags = 0;
        rst_frame.header.set_stream_id(stream_id);
        rst_frame.payload.error_code = error_code;

        (void) this->write_frame(rst_frame);
        if (solicited) {
            this->control_reply_written(); // counted while it is queued, as control_replies_at_bound() admitted it
        }

        // Retire before notifying: an error handler can re-enter RST/reset/send_request.
        // Keeping this node through the callback both permits duplicate notification and
        // leaves a dangling iterator if that callback erases it. Touch no stream afterwards.
        if (it != _client_streams.end()) {
            const bool notify_error = tell_the_handler && !it->second.response_dispatched;
            // A stream the server could still send on -- it has not ended it: what it sent before it read the reset is
            // discarded (on(DataFrame), on(HeadersFrame)). After its END_STREAM nothing is in flight, and a frame there
            // stays the error it is (RFC 9113 §5.1).
            const bool in_flight = !it->second.end_stream_received;
            // What the server may still send on it: the window the stream had left, which the client never grows again.
            const auto window_left =
                static_cast<std::uint32_t>(std::clamp<std::int64_t>(it->second.local_window_size, 0, MAX_WINDOW_SIZE_LIMIT));
            _client_streams.forget(it);
            if (in_flight) {
                _reset_streams.remember(stream_id, window_left);
            }
            if (notify_error) {
                Http2StreamErrorEvent stream_error_event{
                    stream_id, error_code, qb::http::detail::reason_text("RST_STREAM sent by client: ", debug_message), true, body_limit
                };
                stream_error_event.own_request = own_request;
                // Check if IO_Handler has the 'on' method for this event type
                if constexpr (qb::has_on<IO_Handler, Http2StreamErrorEvent>) {
                    this->get_io_handler().on(stream_error_event);
                }
            }
        }
    }

    /**
     * @brief Send GOAWAY frame and close connection
     * @param error_code Error code
     * @param debug_message Debug message
     */
    void
    send_goaway_and_close(ErrorCode error_code, const std::string &debug_message) {
        if (!this->ok())
            return; // Don't send if protocol already not ok
        write_goaway_and_close(error_code, debug_message);
    }

    /// send_goaway_and_close() past its guard: also for the frame layer, which ends the connection (not_ok()) before it
    /// reports why (handle_framer_detected_error()).
    void
    write_goaway_and_close(ErrorCode error_code, const std::string &debug_message) {
        LOG_HTTP_WARN_PA(0, "Client: Sending GOAWAY frame. Error: " << static_cast<int>(error_code) << ", Message: " << debug_message);

        // The last-stream-id of a GOAWAY names the highest stream the SENDER's peer initiated that the
        // sender processed or might process (RFC 9113 §6.8): for a client, the last promised stream
        // -- 0 while push stays disabled. It used to name the client's own last request (Huly QB-1059).
        const uint32_t last_stream_id_to_report = _last_promised_stream_id;

        try {
            Http2FrameData<GoAwayFrame> goaway_frame;
            goaway_frame.header.type  = static_cast<uint8_t>(FrameType::GOAWAY);
            goaway_frame.header.flags = 0;
            goaway_frame.header.set_stream_id(0);
            goaway_frame.payload.last_stream_id = last_stream_id_to_report;
            goaway_frame.payload.error_code     = error_code;

            if (!debug_message.empty()) {
                goaway_frame.payload.additional_debug_data.assign(debug_message.begin(), debug_message.end());
            }

            this->append_frame(goaway_frame);
        } catch (std::exception const &) {
            // No memory for it: the connection ends all the same, without the word that says why (Huly QB-1284).
            LOG_HTTP_WARN("Client: GOAWAY not sent, its memory refused");
        }

        _connection_active           = false; // Connection is being shut down
        _graceful_shutdown_initiated = true;  // Mark that we've started shutdown

        // The connection is ended before the IO_Handler hears of it: nothing an observer of the event sends is written after
        // this GOAWAY (write_frame()). It was ended after the observers had run (Huly QB-1270).
        this->FramerBase::not_ok(error_code); // Signal base protocol and underlying transport to close

        // Notify IO_Handler about sending GOAWAY: `sent`, and the debug data as written. The reason followed a « GOAWAY sent by
        // client: » prefix, by which the handler told this GOAWAY from a server's (Huly QB-1270).
        if constexpr (qb::has_on<IO_Handler, Http2GoAwayEvent>) {
            Http2GoAwayEvent goaway_event_to_dispatch{error_code, last_stream_id_to_report, debug_message, true};
            this->get_io_handler().on(goaway_event_to_dispatch);
        }
    }

    /**
     * @brief Send WINDOW_UPDATE frame
     * @param stream_id Stream ID (0 for connection)
     * @param increment Window increment
     */
    void
    send_window_update(uint32_t stream_id, uint32_t increment) {
        if (!this->ok() || increment == 0 || increment > 0x7FFFFFFF)
            return;

        Http2FrameData<WindowUpdateFrame> wu_frame;
        wu_frame.header.type  = static_cast<uint8_t>(FrameType::WINDOW_UPDATE);
        wu_frame.header.flags = 0;
        wu_frame.header.set_stream_id(stream_id);
        wu_frame.payload.window_size_increment = increment;

        (void) this->write_frame(wu_frame);
    }

    /**
     * @brief Conditionally send connection-level WINDOW_UPDATE
     */
    void
    conditionally_send_connection_window_update() {
        const int64_t threshold = DEFAULT_SETTINGS_INITIAL_WINDOW_SIZE / CONNECTION_WINDOW_THRESHOLD_DIVISOR;

        if (_connection_processed_bytes_for_window_update >= threshold) {
            uint32_t increment = static_cast<uint32_t>(_connection_processed_bytes_for_window_update);
            send_window_update(0, increment);
            _connection_receive_window += increment;
            _connection_processed_bytes_for_window_update = 0;
        }
    }

    /**
     * @brief Update initial peer window size setting
     * @param new_size New window size
     * @return The streams that waited and have a window again: the caller lets them send, once the frame is acknowledged.
     */
    [[nodiscard]] std::vector<uint32_t>
    update_initial_peer_window_size(uint32_t new_size) {
        const uint32_t old_size   = _initial_peer_window_size;
        _initial_peer_window_size = new_size;

        // Every window first; what they let out, by the caller: a stream flushed may close and leave the table.
        std::vector<uint32_t> unblocked_ids;
        if (new_size != old_size) {
            for (auto &[stream_id, stream] : _client_streams) {
                if (stream_id % 2 != 0) { // Client-initiated streams
                    const int64_t old_stream_peer_window = stream.peer_window_size;
                    // The shared rule (Http2StreamBase::update_peer_window_size, the server's too): a
                    // decrease may leave a legal debt, only a window past 2^31-1 is an error.
                    if (!stream.update_peer_window_size(new_size, old_size)) {
                        send_goaway_and_close(ErrorCode::FLOW_CONTROL_ERROR,
                                              "SETTINGS_INITIAL_WINDOW_SIZE change caused stream window to exceed limit");
                        return {};
                    }

                    if (old_stream_peer_window <= 0 && stream.peer_window_size > 0 && stream.has_pending_data_to_send)
                        unblocked_ids.push_back(stream_id);
                }
            }
        }
        return unblocked_ids;
    }

    /**
     * @brief A frame the frame layer refused: a connection error, which it has already ended (not_ok()) when it calls
     *        this. The GOAWAY the error owes is sent (RFC 9113 §5.4.1), its code and the frame layer's reason as debug
     *        data. Every refusal that comes here is a connection error -- a padding past the payload, a frame of the
     *        wrong size (PING, RST_STREAM, WINDOW_UPDATE, SETTINGS, a HEADERS too short for its priority fields), a
     *        CONTINUATION missing, a SETTINGS, PING or GOAWAY on a stream, a frame past SETTINGS_MAX_FRAME_SIZE, a
     *        WINDOW_UPDATE of 0 or a PRIORITY that is not 5 octets on stream 0 -- the stream errors take
     *        on_stream_frame_error(). The protocol was no longer ok() here, and every one of them ended the connection
     *        without a GOAWAY (Huly QB-1270); the checks on a frame's header alone did not come here at all.
     * @param reason Error code
     * @param message Error message
     * @param stream_id_context The frame's stream, 0 for stream 0
     */
    void
    handle_framer_detected_error(ErrorCode reason, const std::string &message, uint32_t /*stream_id_context*/) {
        if (!_connection_active) {
            return; // this client has sent its GOAWAY already
        }
        write_goaway_and_close(reason, message);
    }

    /**
     * @brief Handle stream-level error
     *
     * CRTP implementation to handle stream errors properly
     *
     * @param stream_id Stream ID
     * @param error_code Error code
     * @param debug_message Error description
     */
    void
    on_stream_error(uint32_t stream_id, ErrorCode error_code, const std::string &debug_message) {
        // Send RST_STREAM for the specific stream
        this->send_rst_stream(stream_id, error_code, debug_message);
    }

    /**
     * @brief Handle connection-level error
     *
     * CRTP implementation to handle connection errors properly
     *
     * @param error_code Error code
     * @param debug_message Error description
     */
    void
    on_connection_error(ErrorCode error_code, const std::string &debug_message) {
        // Send GOAWAY and close the connection
        this->send_goaway_and_close(error_code, debug_message);
    }

    /**
     * @brief Whether @p stream_id names a stream that is still idle on this connection (RFC 9113 §5.1.1): an odd one
     *        past the last request this client opened, or an even one past the last the server promised -- every even
     *        one while SETTINGS_ENABLE_PUSH stays 0, since the server can then reserve none (§6.6). Only HEADERS and
     *        PRIORITY are frames an idle stream may receive (§5.1; no RST_STREAM names one, §6.4), and a server opens a
     *        stream with PUSH_PROMISE alone (§8.4.1): any other frame there, and a server's HEADERS -- an unexpected
     *        stream identifier (§5.1.1) -- are connection errors (PROTOCOL_ERROR). Stream 0 is not idle.
     */
    [[nodiscard]] bool
    is_idle_stream(uint32_t stream_id) const noexcept {
        return stream_id > ((stream_id & 1u) == 0u ? _last_promised_stream_id : _last_initiated_stream_id);
    }

    /**
     * @brief Get stream by ID
     * @param stream_id Stream ID
     * @return Pointer to stream or nullptr if not found
     */
    [[nodiscard]] Http2ClientStream *
    get_stream_by_id(uint32_t stream_id) noexcept {
        auto it = _client_streams.find(stream_id);
        if (it == _client_streams.end()) {
            return nullptr;
        }
        return &it->second;
    }

    /**
     * @brief Get stream by ID (const version)
     * @param stream_id Stream ID
     * @return Const pointer to stream or nullptr if not found
     */
    [[nodiscard]] const Http2ClientStream *
    get_stream_by_id(uint32_t stream_id) const noexcept {
        auto it = _client_streams.find(stream_id);
        if (it == _client_streams.end()) {
            return nullptr;
        }
        return &it->second;
    }

    [[nodiscard]] bool
    should_enforce_response_content_length(const Http2ClientStream &stream) const noexcept {
        if (stream.method == "HEAD") {
            return false;
        }

        const auto status_code = stream.assembled_response.status().code();
        return !((status_code >= 100 && status_code < 200) || status_code == 204 || status_code == 304);
    }

    /**
     * @brief Process and dispatch complete response
     * @param stream Stream reference
     */
    void
    process_complete_response_if_ready(Http2ClientStream &stream) {
        LOG_HTTP_TRACE_PA(stream.id, "Client: Checking if response is ready for dispatch");

        if (stream.response_dispatched) {
            LOG_HTTP_TRACE_PA(stream.id, "Client: Response already dispatched");
            return;
        }

        // Check if response is complete
        bool main_headers_ok           = stream.headers_received_main;
        bool stream_terminated_by_peer = stream.end_stream_received || stream.rst_stream_received;

        if (!main_headers_ok) {
            return;
        }

        if (!stream_terminated_by_peer) {
            return;
        }

        if (stream.trailers_expected && !stream.trailers_received && !stream.rst_stream_received) {
            return;
        }
        if (should_enforce_response_content_length(stream) && stream.expected_content_length
            && stream.assembled_response.body().size() != *stream.expected_content_length) {
            send_rst_stream(stream.id, ErrorCode::PROTOCOL_ERROR, "HTTP/2 response content-length mismatch");
            return;
        }

        // Response is complete - dispatch it. Its cookies first: no memory for them ends the connection, and a stream not marked
        // dispatched is one this protocol still reports (Huly QB-1284).
        stream.assembled_response.parse_set_cookie_headers();
        stream.response_dispatched = true;

        // CAUTION: the user handler below runs arbitrary code and can synchronously re-enter this
        // protocol — send_request(), close, RST — so `stream` must not be touched afterwards.
        // Snapshot everything needed and apply the terminal state transition BEFORE handing control
        // to user code; touch only locals after. Mirrors the server-side
        // dispatch_complete_request hardening.
        //
        // The hazard is the re-entrant ERASE of this very stream, NOT a container relocation:
        // `qb::unordered_map` is `ska::unordered_map`, which chains (see
        // qb/src/qb/vendor/ska_hash/unordered_map.hpp) — `rehash()` re-links the existing nodes into a
        // fresh bucket array and frees only that array, so value references survive a rehash, and
        // `erase()` unlinks and frees exactly one node, leaving other references intact. What does
        // NOT survive is a reference to a stream the handler closed, and iterators, which hold a
        // pointer into the bucket array. Reserving capacity would therefore NOT make this safe.
        const auto sid            = stream.id;
        const auto app_request_id = stream.application_request_id;
        const auto rst_received   = stream.rst_stream_received;
        const auto err_code       = stream.error_code;
        auto       response       = std::move(stream.assembled_response);

        if (stream.end_stream_sent && stream.end_stream_received) {
            stream.state = Http2StreamConcreteState::CLOSED;
        } else if (stream.end_stream_received) {
            stream.state = Http2StreamConcreteState::HALF_CLOSED_REMOTE;
        }

        // The response handlers below run user code reached from the noexcept
        // frame handlers; contain a throw so it cannot call std::terminate. After
        // this point `stream` may be dangling (see above) — use only locals.
        try {
            if (rst_received) {
                // Dispatch error response. An arm no case reaches, nor any path by reading (Huly QB-1284): the flag is set at
                // one place, the RST_STREAM handler, which closes that stream by id -- forgotten, the flag set -- before it
                // returns; this function's three callers reach a stream found in the map, and DATA on a reset stream returns first.
                if constexpr (qb::has_on<IO_Handler, qb::http::Response, uint64_t, ErrorCode>) {
                    this->get_io_handler().on(std::move(response), app_request_id, err_code);
                } else if constexpr (qb::has_on<IO_Handler, qb::http::Response, uint64_t>) {
                    this->get_io_handler().on(std::move(response), app_request_id);
                }
            } else {
                // Dispatch successful response
                if constexpr (qb::has_on<IO_Handler, qb::http::Response, uint64_t, ErrorCode>) {
                    this->get_io_handler().on(std::move(response), app_request_id, ErrorCode::NO_ERROR);
                } else if constexpr (qb::has_on<IO_Handler, qb::http::Response, uint64_t>) {
                    this->get_io_handler().on(std::move(response), app_request_id);
                }
            }
        } catch (const std::exception &e) {
            LOG_HTTP_ERROR_PA(sid, "HTTP/2 response handler threw: " << e.what());
        } catch (...) {
            LOG_HTTP_ERROR_PA(sid, "HTTP/2 response handler threw an unknown exception");
        }

        try_close_stream_context_by_id(sid);
    }

    /**
     * @brief Process incoming headers
     * @param stream Stream reference
     * @param headers_event Headers frame event
     */
    void
    process_incoming_headers(Http2ClientStream &stream, const Http2FrameData<HeadersFrame> &headers_event) {
        const bool end_headers = (headers_event.header.flags & FLAG_END_HEADERS) != 0;
        stream.response_begun  = true; // a response HEADERS frame, interim or final (Huly QB-1284)
        if (stream.end_stream_received) {
            // Half-closed (remote): the server ended the stream, and a HEADERS after its END_STREAM is a stream error of
            // type STREAM_CLOSED (RFC 9113 §5.1), as the server answers the client's. It was PROTOCOL_ERROR, and none at
            // all after a trailer section, which leaves trailers_expected set: the block was decoded as a second trailer
            // section of a response already delivered, and dropped (Huly QB-1270).
            const uint32_t stream_id = stream.id; // send_rst_stream() erases the stream
            send_rst_stream(stream_id, ErrorCode::STREAM_CLOSED, "HEADERS after END_STREAM");
            begin_discarded_header_block(stream_id, headers_event.payload.header_block_fragment, end_headers);
            return;
        }

        // A second header block is a trailer section when it ends the stream, announced or not: the
        // `trailer` header is a SHOULD (RFC 9110 §6.6.2, RFC 9113 §8.1), and a trailer section a
        // server did not announce reset the stream (Huly QB-1073). One that leaves the stream open is
        // neither a trailer section nor a response. An unannounced one is then awaited as an announced
        // one is: the response completes once its block does, CONTINUATION frames included.
        if (stream.headers_received_main && !stream.trailers_expected) {
            if (!(headers_event.header.flags & FLAG_END_STREAM)) {
                const uint32_t stream_id = stream.id; // send_rst_stream() erases the stream
                send_rst_stream(stream_id, ErrorCode::PROTOCOL_ERROR, "Multiple HEADERS frames not as trailers");
                begin_discarded_header_block(stream_id, headers_event.payload.header_block_fragment, end_headers);
                return;
            }
            stream.trailers_expected = true;
        }

        if (stream.expecting_continuation) {
            send_rst_stream(stream.id, ErrorCode::PROTOCOL_ERROR, "HEADERS while expecting CONTINUATION");
            this->send_goaway_and_close(ErrorCode::PROTOCOL_ERROR, "HEADERS while expecting CONTINUATION.");
            return;
        }

        _active_header_block_stream_id = stream.id;
        _current_header_block_fragment.insert(_current_header_block_fragment.end(), headers_event.payload.header_block_fragment.begin(),
                                              headers_event.payload.header_block_fragment.end());
        if (_current_header_block_fragment.size() > qb::http2::protocol_limits::MAX_HEADER_BLOCK_SIZE) {
            this->send_goaway_and_close(ErrorCode::ENHANCE_YOUR_CALM, "HTTP/2 header block exceeds configured limit");
            clear_header_assembly_state();
            return;
        }

        if (headers_event.header.flags & FLAG_END_HEADERS) {
            std::vector<hpack::HeaderField> decoded_fields;
            bool                            hpack_incomplete      = false;
            bool                            over_header_list_size = false; // the response is discarded below

            // A list past the bound SETTINGS_MAX_HEADER_LIST_SIZE advertises is decoded to its end -- the
            // table kept in step with the server's encoder (RFC 9113 §10.5.1) -- and its fields past the bound
            // dropped: the response is discarded on its stream, the connection serving on. It failed the decode,
            // COMPRESSION_ERROR, every stream with it (Huly QB-1211).
            if (!_hpack_decoder.decode(_current_header_block_fragment, decoded_fields, hpack_incomplete, over_header_list_size)) {
                send_rst_stream(stream.id, ErrorCode::COMPRESSION_ERROR, "HPACK decoding failed");
                this->send_goaway_and_close(ErrorCode::COMPRESSION_ERROR, "HPACK decoding error.");
                clear_header_assembly_state();
                return;
            }

            if (hpack_incomplete) {
                send_rst_stream(stream.id, ErrorCode::COMPRESSION_ERROR, "HPACK incomplete decoding");
                this->send_goaway_and_close(ErrorCode::COMPRESSION_ERROR, "HPACK incomplete decoding.");
                clear_header_assembly_state();
                return;
            }

            clear_header_assembly_state();

            // A block refused below ends the stream all the same when the frame carries END_STREAM: recorded first, so
            // that the reset remembers nothing -- nothing follows it (send_rst_stream(); Huly QB-1270). Set again below.
            if ((headers_event.header.flags & FLAG_END_STREAM) != 0) {
                stream.end_stream_received = true;
            }
            if (!process_response_header_block(stream, decoded_fields, (headers_event.header.flags & FLAG_END_STREAM) != 0,
                                               over_header_list_size)) {
                return;
            }

            // Update stream state
            if (stream.state == Http2StreamConcreteState::IDLE && stream.id != 0) {
                stream.state = Http2StreamConcreteState::OPEN;
            } else if (stream.state == Http2StreamConcreteState::RESERVED_REMOTE) {
                // RFC 9113 §5.1: HEADERS on a stream in "reserved (remote)" transitions it to
                // "half-closed (local)", not to "open". "open" means either peer may send; on a
                // server-pushed stream only the server sends the response (§8.4), and §5.1 limits
                // this endpoint there to WINDOW_UPDATE, PRIORITY and RST_STREAM. This corrects the
                // state name only; it changes nothing about how the pushed stream is torn down:
                // process_complete_response_if_ready() below re-derives the state from
                // end_stream_sent/end_stream_received, so a completed pushed response still ends in
                // HALF_CLOSED_REMOTE, which try_close_stream_context() does not erase — exactly as
                // before this change. Unreachable while the client hardcodes SETTINGS_ENABLE_PUSH = 0
                // in initialize_our_settings_map(); corrected defensively, like the rest of this
                // push path, not a live fix.
                stream.state = Http2StreamConcreteState::HALF_CLOSED_LOCAL;
            }

        } else {
            stream.expecting_continuation = true;
        }

        if (headers_event.header.flags & FLAG_END_STREAM) {
            stream.end_stream_received = true;

            if (!stream.headers_received_main && (headers_event.header.flags & FLAG_END_HEADERS)) {
                stream.headers_received_main = true;
            }

            if (stream.trailers_expected && !stream.trailers_received && (headers_event.header.flags & FLAG_END_HEADERS)) {
                stream.trailers_received = true;
            }

            if (stream.end_stream_sent) {
                stream.state = Http2StreamConcreteState::CLOSED;
            } else {
                if (stream.state == Http2StreamConcreteState::OPEN) {
                    stream.state = Http2StreamConcreteState::HALF_CLOSED_REMOTE;
                }
            }
        }

        process_complete_response_if_ready(stream);
    }

    // Both HEADERS and its final CONTINUATION use the same classification. Only a final
    // status establishes headers_received_main; informational fields never leak into it. A block
    // past the advertised header-list bound -- its fields past it dropped by the decoder -- is
    // discarded once the fields kept say it is well-formed: its stream is reset with
    // ENHANCE_YOUR_CALM, the client's refusal of a response too large, and its request fails
    // (Huly QB-1211); a malformed one stays the PROTOCOL_ERROR it is.
    [[nodiscard]] bool
    process_response_header_block(Http2ClientStream &stream, const std::vector<hpack::HeaderField> &decoded_fields, bool end_stream,
                                  bool over_header_list_size) {
        const bool is_trailers_block = stream.headers_received_main;
        if (!parse_and_validate_headers_into_response(stream, decoded_fields, is_trailers_block)) {
            return false; // The stream may already have been erased by the error callback.
        }
        if (over_header_list_size) [[unlikely]] {
            send_rst_stream(stream.id, ErrorCode::ENHANCE_YOUR_CALM, "HTTP/2 response header list exceeds SETTINGS_MAX_HEADER_LIST_SIZE");
            return false;
        }
        if (is_trailers_block) {
            stream.trailers_received = true;
            return true;
        }
        const auto status = stream.assembled_response.status().code();
        if (status < 200) [[unlikely]] {
            // RFC 9113 sections 8.1 and 8.6: 1xx cannot end the stream, and 101 is not an HTTP/2 status.
            if (end_stream || status == 101) {
                send_rst_stream(stream.id, ErrorCode::PROTOCOL_ERROR, "Invalid informational response");
                return false;
            }
            stream.assembled_response.reset();
            stream.expected_content_length.reset();
            return true;
        }
        stream.headers_received_main = true;
        if (!end_stream) {
            for (const auto &hf : decoded_fields) {
                if (hf.name == "trailer" || hf.name == "Trailer") {
                    stream.trailers_expected = true;
                    break;
                }
            }
        }
        return true;
    }

    /**
     * @brief Parse and validate headers into response
     * @param stream Stream reference
     * @param decoded_fields Decoded header fields
     * @param is_trailers_block Whether this is a trailers block
     * @return true if parsing succeeded, false on error
     */
    [[nodiscard]] bool
    parse_and_validate_headers_into_response(Http2ClientStream &stream, const std::vector<hpack::HeaderField> &decoded_fields,
                                             bool is_trailers_block) {
        qb::http::Response &response = stream.assembled_response;
        std::string         status_str;

        // Validation flags
        bool regular_headers_started = false;

        if (!HeaderValidator::validate_pseudo_header_order(decoded_fields)) {
            send_rst_stream(stream.id, ErrorCode::PROTOCOL_ERROR, "Pseudo-header after regular header");
            return false;
        }

        if (!is_trailers_block) {
            const auto response_pseudo_validation = HeaderValidator::validate_response_pseudo_headers(decoded_fields);
            if (!response_pseudo_validation.is_valid) {
                send_rst_stream(stream.id, response_pseudo_validation.error_code, response_pseudo_validation.error_message);
                return false;
            }
        }

        for (const auto &hf : decoded_fields) {
            if (hf.name.empty()) {
                send_rst_stream(stream.id, ErrorCode::PROTOCOL_ERROR, "Empty header name");
                return false;
            }

            if (hf.name[0] == ':') { // Pseudo-header
                if (is_trailers_block) {
                    send_rst_stream(stream.id, ErrorCode::PROTOCOL_ERROR, "Pseudo-header in trailers: " + hf.name);
                    return false;
                }
                if (regular_headers_started) {
                    send_rst_stream(stream.id, ErrorCode::PROTOCOL_ERROR, "Pseudo-header after regular: " + hf.name);
                    return false;
                }

                if (hf.name == ":status") {
                    if (!status_str.empty()) {
                        send_rst_stream(stream.id, ErrorCode::PROTOCOL_ERROR, "Duplicate :status header");
                        return false;
                    }
                    if (hf.value.length() != 3) {
                        send_rst_stream(stream.id, ErrorCode::PROTOCOL_ERROR, "Invalid :status length: " + hf.value);
                        return false;
                    }
                    for (char sc : hf.value) {
                        if (sc < '0' || sc > '9') {
                            send_rst_stream(stream.id, ErrorCode::PROTOCOL_ERROR, "Non-digit in :status");
                            return false;
                        }
                    }
                    status_str = hf.value;
                } else {
                    send_rst_stream(stream.id, ErrorCode::PROTOCOL_ERROR, "Invalid pseudo-header in response: " + hf.name);
                    return false;
                }
            } else { // Regular header
                regular_headers_started = true;

                if (!HeaderValidator::is_valid_header_field(hf.name, hf.value)) {
                    send_rst_stream(stream.id, ErrorCode::PROTOCOL_ERROR, "Invalid header field name or value format");
                    return false;
                }

                // Check for forbidden headers. The name is lowercase: is_valid_header_field() refused an uppercase
                // one above. It was copied and folded again (Huly QB-1191).
                const std::string &name_lower = hf.name;
                if (HeaderValidator::is_forbidden_response_header(name_lower)) {
                    send_rst_stream(stream.id, ErrorCode::PROTOCOL_ERROR, "Forbidden connection-specific header: " + hf.name);
                    return false;
                }
                // A trailer section never frames, routes or authenticates: the list HTTP/1.1, HTTP/2
                // and HTTP/3 share. A response trailer `content-length` or `trailer` was accepted
                // here, and merged into the response's headers (Huly QB-1073).
                if (is_trailers_block && qb::http::detail::is_forbidden_trailer_field(name_lower)) {
                    send_rst_stream(stream.id, ErrorCode::PROTOCOL_ERROR, "Forbidden header in trailers: " + hf.name);
                    return false;
                }
                if (name_lower == "content-length") {
                    auto parsed = HeaderValidator::parse_content_length(hf.value);
                    if (!parsed) {
                        send_rst_stream(stream.id, ErrorCode::PROTOCOL_ERROR, "Invalid content-length header");
                        return false;
                    }
                    if (stream.expected_content_length && *stream.expected_content_length != *parsed) {
                        send_rst_stream(stream.id, ErrorCode::PROTOCOL_ERROR, "Conflicting content-length headers");
                        return false;
                    }
                    stream.expected_content_length = *parsed; // judged against the body limit once :status is known (below)
                }

                if (is_trailers_block) {
                    // To the response's trailers(), and its header fields for 3.x (Huly QB-1073).
                    qb::http::detail::store_received_trailer(response, hf.name, hf.value);
                } else {
                    response.add_header(std::string(hf.name), std::string(hf.value));
                }
            }
        }

        if (!is_trailers_block) {
            if (status_str.empty()) {
                send_rst_stream(stream.id, ErrorCode::PROTOCOL_ERROR, "Missing :status header");
                return false;
            }

            const auto status_code_opt = detail::parse_status_code(status_str);
            if (!status_code_opt) {
                send_rst_stream(stream.id, ErrorCode::PROTOCOL_ERROR, "Invalid :status value: " + status_str);
                return false;
            }
            response.status() = *status_code_opt;
            // A declared length past the client's body limit refuses the response only where it frames content: a 1xx,
            // a 204, a 304 and a response to HEAD carry none, whatever their `content-length` says (RFC 9110 section
            // 8.6) -- the exemption should_enforce_response_content_length() applies, as HTTP/1.1 reads such a
            // response's length as 0. Judged with the field, before :status was known, a 304 that declared the
            // representation's length past the limit failed 502, and was answered 304 on HTTP/1.1 (Huly QB-1246).
            if (stream.expected_content_length && *stream.expected_content_length > response_body_limit()
                && should_enforce_response_content_length(stream)) {
                send_rst_stream(stream.id, ErrorCode::ENHANCE_YOUR_CALM, body_limit_error(), true, true);
                return false;
            }
        }

        return true;
    }

    /**
     * @brief Send a request's trailer section: one header block carrying END_STREAM, split over
     *        CONTINUATION frames past the peer's SETTINGS_MAX_FRAME_SIZE (Huly QB-522).
     * @details Called only once the body's last DATA frame is out. The stream may be erased by
     *          the time this returns (closed after END_STREAM): callers do not touch it again.
     * @return false if the section passes the server's bound or encoding or sending failed (the first two reset it).
     */
    [[nodiscard]] bool
    send_request_trailer_block(Http2ClientStream &stream, std::vector<hpack::HeaderField> &&trailer_fields) {
        const uint32_t       stream_id = stream.id;
        std::vector<uint8_t> encoded_trailers;
        if (!encode_trailer_section(stream_id, trailer_fields, encoded_trailers)) {
            // Reset there -- INTERNAL_ERROR past the server's SETTINGS_MAX_HEADER_LIST_SIZE in force as it leaves (Huly
            // QB-1274), COMPRESSION_ERROR on a failed encoding -- and send_rst_stream() closed/erased the stream context.
            return false;
        }
        if (!this->send_headers_with_continuation(stream_id, FLAG_END_STREAM, std::move(encoded_trailers))) {
            return false;
        }

        stream.end_stream_sent           = true;
        stream.client_will_send_trailers = false;
        stream.queued_trailer_fields.reset();
        if (stream.state == Http2StreamConcreteState::OPEN) {
            stream.state = Http2StreamConcreteState::HALF_CLOSED_LOCAL;
        } else if (stream.state == Http2StreamConcreteState::HALF_CLOSED_REMOTE) {
            stream.state = Http2StreamConcreteState::CLOSED;
        }
        if (stream.state == Http2StreamConcreteState::CLOSED) {
            try_close_stream_context_by_id(stream_id, ErrorCode::NO_ERROR);
        }
        return true;
    }

    // This method is called when a WINDOW_UPDATE is received or to resume sending.
    void
    try_send_pending_data_for_stream(uint32_t /*stream_id_param*/, Http2ClientStream &active_stream) {
        if (!this->ok() || !_connection_active) {
            return;
        }

        // Only a stream whose request is not finished sends: OPEN, or HALF_CLOSED_REMOTE when the
        // server answered before the request ended (RFC 9113 §8.1 lets it; the client still
        // sends the rest). After END_STREAM -- HALF_CLOSED_LOCAL -- nothing more may follow on
        // this stream: resuming there emitted DATA behind a trailer block (Huly QB-521).
        if (active_stream.end_stream_sent
            || (active_stream.state != Http2StreamConcreteState::OPEN && active_stream.state != Http2StreamConcreteState::HALF_CLOSED_REMOTE)) {
            return;
        }

        // Attempt to send pending body data first
        if (active_stream.has_pending_data_to_send) {
            if (!this->_send_request_body_data_internal(active_stream)) {
                // A connection/protocol error occurred during body send.
                if (active_stream.state == Http2StreamConcreteState::CLOSED) { // Check if _send_request_body_data_internal closed it
                    try_close_stream_context_by_id(active_stream.id, ErrorCode::STREAM_CLOSED,
                                                   "DATA in invalid state for stream."); // Pass stream.id
                }
                return;
            }
            if (active_stream.has_pending_data_to_send) {
                return; // Still blocked by flow control for body
            }
        }

        // All body data (if any) is out. The trailer section, when announced, ends the stream:
        // the fields handed to send_request_trailers() while the body was blocked, else the
        // trailer section the request sets. One it announces and does not set waits for
        // send_request_trailers() under explicit request trailers, as send_request() waits: it
        // ended the stream here with an empty block (Huly QB-1202).
        if (active_stream.client_will_send_trailers && !active_stream.end_stream_sent) {
            std::vector<hpack::HeaderField> trailer_fields_to_send;
            if (active_stream.queued_trailer_fields) {
                trailer_fields_to_send = std::move(*active_stream.queued_trailer_fields);
            } else {
                bool planned           = false;
                trailer_fields_to_send = outgoing_trailer_fields(active_stream.original_request_to_send, &planned, true);
                if (!planned && _explicit_request_trailers) {
                    return;
                }
            }
            // The stream may be closed and erased past this call: nothing below touches it.
            (void) send_request_trailer_block(active_stream, std::move(trailer_fields_to_send));
            return;
        }

        if (active_stream.state == Http2StreamConcreteState::CLOSED) {
            try_close_stream_context_by_id(active_stream.id, active_stream.error_code, "Stream closed"); // Pass stream.id
        }
    }

    /**
     * @brief Get the count of active streams.
     * @param server_initiated_check If true, counts even-numbered (pushed) streams.
     *                               If false, counts odd-numbered (client-initiated) streams.
     * @return Number of active streams matching the criteria.
     */
    [[nodiscard]] uint32_t
    get_active_stream_count(bool server_initiated_check) const noexcept {
        uint32_t count = 0;
        for (const auto &[stream_id, stream_obj] : _client_streams) {
            if (stream_obj.state != Http2StreamConcreteState::IDLE && stream_obj.state != Http2StreamConcreteState::CLOSED
                && !stream_obj.rst_stream_sent && !stream_obj.rst_stream_received) {
                if (server_initiated_check) { // Count server-initiated (even) streams
                    if (stream_id % 2 == 0) {
                        count++;
                    }
                } else { // Count client-initiated (odd) streams
                    if (stream_id % 2 != 0) {
                        count++;
                    }
                }
            }
        }
        // Also consider _pending_pushed_streams if they count towards a limit before full activation
        // For client checking MAX_CONCURRENT_STREAMS from server (for pushes), active + pending reserved pushes matter.
        if (server_initiated_check) {
            // The _pending_pushed_streams are already accounted for when they are moved to _client_streams in RESERVED_REMOTE state.
            // So, iterating _client_streams with state != IDLE/CLOSED is sufficient.
        }
        return count;
    }

    /**
     * @brief Try to close stream context by stream ID
     * @param stream_id_param Stream ID
     * @param reason Error code
     * @param message Optional error message
     */

    /**
     * @brief Handle PING frame
     * @param ping_event PING frame data
     */
    void
    on(Http2FrameData<PingFrame> ping_event) {
        // If this is a PING request (ACK flag not set), send PING response
        if (!(ping_event.header.flags & 0x01)) { // ACK flag is bit 0
            // A PING flood (each begets an exempt-from-flow-control PONG) must not grow the output
            // pipe without bound (CVE-2019-9512). The PONGs are counted while the output holds them,
            // with the SETTINGS ACKs, and forgiven as the socket takes them (queue_control_reply());
            // when a thousand are queued this one is not written, and the connection closes.
            Http2FrameData<PingFrame> ping_response;
            ping_response.header.type  = static_cast<uint8_t>(FrameType::PING);
            ping_response.header.flags = 0x01; // ACK flag
            ping_response.header.set_stream_id(0);
            ping_response.payload.opaque_data = ping_event.payload.opaque_data;

            if (!this->queue_control_reply(ping_response)) [[unlikely]] {
                this->send_goaway_and_close(ErrorCode::ENHANCE_YOUR_CALM, "Excessive PING control frames (server flood)");
            }
        }
        // If this is a PING response (ACK flag set), we can ignore it or handle it
        // For now, we just ignore PING responses
    }

    /**
     * @brief prepare_request_headers(), then the server's SETTINGS_MAX_HEADER_LIST_SIZE (RFC 9113 §6.5.2): the leading
     *        block and the trailer section the request sets are each judged against it before anything is encoded or
     *        sent, as the server judges a response's (Huly QB-1235, QB-1240), so the HPACK table never runs ahead of the
     *        server's. The bound was stored and never read: both left past it (Huly QB-1274).
     * @return nullptr, or why the request is refused.
     */
    [[nodiscard]] const char *
    prepare_bounded_request_headers(const qb::http::Request &request, std::vector<hpack::HeaderField> &fields, Http2ClientStream &stream,
                                    std::string *field_refusal = nullptr) {
        if (const char *refused = prepare_request_headers(request, fields, stream, field_refusal)) {
            return refused;
        }
        if (_peer_max_header_list_size >= DEFAULT_SETTINGS_MAX_HEADER_LIST_SIZE) {
            return nullptr;
        }
        if (!fits_peer_header_list(stream.id, fields)) {
            return "header list past the server's SETTINGS_MAX_HEADER_LIST_SIZE";
        }
        if (stream.client_will_send_trailers && !fits_peer_header_list(stream.id, outgoing_trailer_fields(request, nullptr, true))) {
            return "trailer section past the server's SETTINGS_MAX_HEADER_LIST_SIZE";
        }
        return nullptr;
    }

    /**
     * @brief Encode a request's trailer section, judged first by the server's SETTINGS_MAX_HEADER_LIST_SIZE in force as
     *        it leaves: past it the stream is reset with INTERNAL_ERROR, the section never encoded (Huly QB-1274); a
     *        failed encoding resets it with COMPRESSION_ERROR. send_rst_stream() closes and erases the stream context.
     */
    [[nodiscard]] bool
    encode_trailer_section(uint32_t stream_id, const std::vector<hpack::HeaderField> &fields, std::vector<uint8_t> &encoded) {
        if (!fits_peer_header_list(stream_id, fields)) {
            send_rst_stream(stream_id, ErrorCode::INTERNAL_ERROR, "Trailer section past the server's SETTINGS_MAX_HEADER_LIST_SIZE", true,
                            false, true); // its own request (Huly QB-1284)
            return false;
        }
        if (!fields.empty() && !this->encode_header_block(_hpack_encoder, fields, encoded)) {
            send_rst_stream(stream_id, ErrorCode::COMPRESSION_ERROR, "HPACK encoding failed for trailers", true, false,
                            true); // its own request (Huly QB-1284)
            return false;
        }
        return true;
    }

    /**
     * @brief Give back the stream id of a request refused before anything was sent, both counters as they were: the next
     *        request takes it, and a frame the server sends on it is one on an idle stream (RFC 9113 §5.1). It stayed spent
     *        -- recorded as initiated, never on the wire -- and such a frame was read as one on a closed stream until the
     *        next request opened a higher id (Huly QB-1274).
     */
    void
    release_unsent_stream_id(uint32_t stream_id, uint32_t initiated_before) noexcept {
        _next_client_stream_id    = stream_id;
        _last_initiated_stream_id = initiated_before;
    }

    /**
     * @brief Keep a trailer section until the body's last DATA frame is out, judged first by the server's
     *        SETTINGS_MAX_HEADER_LIST_SIZE: past it the stream is reset with INTERNAL_ERROR and nothing is kept --
     *        send_request_trailers() returned true and the reset came only once the body was out (Huly QB-1274).
     */
    [[nodiscard]] bool
    queue_trailer_section(Http2ClientStream &stream, std::vector<hpack::HeaderField> &&fields) {
        if (!fits_peer_header_list(stream.id, fields)) {
            send_rst_stream(stream.id, ErrorCode::INTERNAL_ERROR, "Trailer section past the server's SETTINGS_MAX_HEADER_LIST_SIZE", true,
                            false, true); // its own request (Huly QB-1284)
            return false;
        }
        stream.queued_trailer_fields = std::move(fields);
        return true;
    }

    /// @brief Whether a field section fits the server's SETTINGS_MAX_HEADER_LIST_SIZE, counted as RFC 9113 §6.5.2 counts
    ///        it -- each name and value, and 32 octets; one that does not is logged (Huly QB-1274).
    [[nodiscard]] bool
    fits_peer_header_list(uint32_t stream_id, const std::vector<hpack::HeaderField> &fields) const {
        if (_peer_max_header_list_size >= DEFAULT_SETTINGS_MAX_HEADER_LIST_SIZE) {
            return true;
        }
        std::uint64_t list_size = 0;
        for (const auto &field : fields) {
            list_size += field.hpack_size();
        }
        if (list_size <= _peer_max_header_list_size) {
            return true;
        }
        LOG_HTTP_WARN_PA(stream_id,
                         "Client: field section " << list_size << " exceeds the server's MAX_HEADER_LIST_SIZE " << _peer_max_header_list_size);
        return false;
    }

    /// The largest response body the client accepts (Huly QB-1248): its `max_body_size()`, 0 none; the constant,
    /// `qb::http::protocol_limits::MAX_BODY_SIZE`, for an io without the setting (a test's).
    [[nodiscard]] std::size_t
    response_body_limit() const noexcept {
        if constexpr (requires(const IO_Handler &io) { io.max_body_size(); })
            return this->_io.max_body_size() ? this->_io.max_body_size() : std::numeric_limits<std::size_t>::max();
        else
            return qb::http::protocol_limits::MAX_BODY_SIZE;
    }

    /// The error a response body past it gets -- its stream's reset, the request's failure: the limit, named.
    [[nodiscard]] std::string
    body_limit_error() const {
        return "HTTP/2 response body exceeds the client's limit of " + std::to_string(response_body_limit()) + " bytes";
    }
}; // class ClientHttp2Protocol

} // namespace qb::protocol::http2
