/**
 * @file qbm/http/tests/shared/quic_held_backend.h
 * @brief The native QUIC backend, with what arrives held unread on demand and the bytes handed for one stream counted.
 *
 * A side that reads nothing more acknowledges nothing more: a case holds a peer's datagrams to keep a stream from
 * closing -- the reset its peer answers with is never acknowledged -- and reads them, in order, once it releases them.
 * It may also tell an event no peer sent, `told`, ahead of the next drain's own: a peer's act no client here can be made
 * to do. And it may end the connection under a send, `overfill_past`: the native backend closes a connection whose owner
 * hands it more than its bounds, inside the send that passes them -- what the HTTP/3 adapter does not do (Huly QB-1284),
 * and the one way to have a connection end there. And `drop_resets` keeps this side's resets of a stream from the wire,
 * so that its STOP_SENDING alone is what the peer reads. It may refuse a send or a reset, as a backend without memory
 * does: it throws, nothing of it taken.
 *
 * Platforms: every platform the HTTP/3 suites build on; nothing in it is platform-specific.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#ifndef QBM_HTTP_TESTS_SHARED_QUIC_HELD_BACKEND_H
#define QBM_HTTP_TESTS_SHARED_QUIC_HELD_BACKEND_H

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <iterator>
#include <map>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <qb/io/quic/backend.h>

namespace qb::http::test {

/// The native QUIC backend, the datagrams that arrive kept unread while `hold` is set (read in order at release()), and
/// the bytes this side hands for `counted_stream` counted.
class HeldQuicBackend final : public qb::io::quic::backend {
    std::unique_ptr<qb::io::quic::backend> _native  = qb::io::quic::make_native_backend();
    bool                                   _started = false; ///< a native backend starts once: a fresh one for each start

public:
    bool                              hold        = false;
    bool                              drop_resets = false; ///< a reset of a stream is kept from the native backend
    std::vector<qb::io::quic::packet> held;
    std::optional<std::uint64_t>      counted_stream;
    std::uint64_t                     counted_bytes = 0;
    /// Told by the next drain, before its own events.
    std::vector<qb::io::quic::backend_event> told;
    /// Called after each send -- the connection, the stream -- until it returns true.
    std::function<bool(std::uint64_t, std::uint64_t)> after_first_send_on;
    /// Not 0: the send by which a stream was handed more bytes than this is followed by one past the connection's bound.
    std::uint64_t overfill_past = 0;
    int           overfilled    = 0; ///< the connections ended so
    /// Asked before each send, and each reset -- the connection, the stream --: true refuses it.
    std::function<bool(std::uint64_t, std::uint64_t)> refuse_send, refuse_reset;

private:
    std::uint64_t                                                    _most_bytes = 0; ///< `max_pending_stream_bytes`
    std::map<std::pair<std::uint64_t, std::uint64_t>, std::uint64_t> _handed;         ///< by connection and stream

    void
    overfill(std::uint64_t connection_id, std::uint64_t stream_id, std::size_t size) {
        auto &handed = _handed[{connection_id, stream_id}];
        handed += size;
        if (handed <= overfill_past || handed - size > overfill_past)
            return;
        ++overfilled;
        const std::vector<std::byte> too_much(static_cast<std::size_t>(_most_bytes) + 1);
        _native->send_stream_data(connection_id, stream_id, too_much, false);
    }

public:
    void
    release() {
        hold      = false;
        auto kept = std::move(held);
        held.clear();
        for (auto const &packet : kept)
            _native->on_udp_datagram(qb::io::quic::packet_view{packet.remote, packet.local, packet.payload});
    }
    void
    configure(qb::io::quic::settings const &config) override {
        if (std::exchange(_started, false))
            _native = qb::io::quic::make_native_backend();
        _most_bytes = config.max_pending_stream_bytes;
        _handed.clear();
        _native->configure(config);
    }
    void
    start_server(qb::io::endpoint const &local, std::vector<std::string> const &alpn, qb::io::quic::tls_config const &tls) override {
        _started = true;
        _native->start_server(local, alpn, tls);
    }
    void
    start_client(qb::io::endpoint const &local, qb::io::endpoint const &remote, std::vector<std::string> const &alpn,
                 qb::io::quic::tls_config const &tls) override {
        _started = true;
        _native->start_client(local, remote, alpn, tls);
    }
    void
    on_udp_datagram(qb::io::quic::packet_view packet) override {
        if (hold) {
            held.push_back(qb::io::quic::packet{packet.remote, packet.local, {packet.payload.begin(), packet.payload.end()}});
            return;
        }
        _native->on_udp_datagram(packet);
    }
    void
    on_timeout(std::chrono::steady_clock::time_point now) override {
        _native->on_timeout(now);
    }
    [[nodiscard]] std::chrono::steady_clock::time_point
    next_timeout() const override {
        return _native->next_timeout();
    }
    [[nodiscard]] bool
    wants_write() const noexcept override {
        return _native->wants_write();
    }
    std::vector<qb::io::quic::packet>
    drain_packets() override {
        return _native->drain_packets();
    }
    std::vector<qb::io::quic::backend_event>
    drain_events() override {
        auto events = _native->drain_events();
        if (!told.empty()) [[unlikely]] {
            auto first = std::exchange(told, {});
            first.insert(first.end(), std::make_move_iterator(events.begin()), std::make_move_iterator(events.end()));
            return first;
        }
        return events;
    }
    [[nodiscard]] std::uint64_t
    open_stream(qb::io::quic::stream_direction direction) override {
        return _native->open_stream(direction);
    }
    [[nodiscard]] std::uint64_t
    open_stream(std::uint64_t connection_id, qb::io::quic::stream_direction direction) override {
        return _native->open_stream(connection_id, direction);
    }
    void
    send_stream_data(std::uint64_t connection_id, std::uint64_t stream_id, std::span<const std::byte> data, bool fin) override {
        if (refuse_send && refuse_send(connection_id, stream_id))
            throw std::bad_alloc{};
        if (counted_stream && *counted_stream == stream_id)
            counted_bytes += data.size();
        _native->send_stream_data(connection_id, stream_id, data, fin);
        if (overfill_past != 0)
            overfill(connection_id, stream_id, data.size());
        if (after_first_send_on && after_first_send_on(connection_id, stream_id))
            after_first_send_on = nullptr;
    }
    void
    extend_stream_credit(std::uint64_t connection_id, std::uint64_t stream_id, std::uint64_t bytes) override {
        _native->extend_stream_credit(connection_id, stream_id, bytes);
    }
    void
    reset_stream(std::uint64_t connection_id, std::uint64_t stream_id, std::uint64_t code) override {
        if (refuse_reset && refuse_reset(connection_id, stream_id))
            throw std::bad_alloc{};
        if (!drop_resets)
            _native->reset_stream(connection_id, stream_id, code);
    }
    void
    stop_stream(std::uint64_t connection_id, std::uint64_t stream_id, std::uint64_t code) override {
        _native->stop_stream(connection_id, stream_id, code);
    }
    void
    send_datagram(std::uint64_t connection_id, std::span<const std::byte> data) override {
        _native->send_datagram(connection_id, data);
    }
    void
    close_connection(std::uint64_t connection_id, std::uint64_t code, std::string_view reason) override {
        _native->close_connection(connection_id, code, reason);
    }
    void
    close(std::uint64_t code, std::string_view reason) override {
        _native->close(code, reason);
    }
    [[nodiscard]] qb::io::quic::stats
    current_stats() const noexcept override {
        return _native->current_stats();
    }
    [[nodiscard]] std::optional<qb::duration>
    smoothed_rtt(std::uint64_t connection_id) const noexcept override {
        return _native->smoothed_rtt(connection_id);
    }
    [[nodiscard]] bool
    set_accepting_connections(bool accepting) noexcept override {
        return _native->set_accepting_connections(accepting);
    }
    [[nodiscard]] std::optional<std::uint64_t>
    do_local_streams_left(std::uint64_t connection_id, qb::io::quic::stream_direction direction,
                          qb::io::quic::backend_hook) const noexcept override {
        return _native->local_streams_left(connection_id, direction);
    }
    [[nodiscard]] bool
    do_tells_received_stop_sending(qb::io::quic::backend_hook) const noexcept override {
        return _native->tells_received_stop_sending();
    }
    [[nodiscard]] std::optional<qb::io::endpoint>
    do_peer_endpoint(std::uint64_t connection_id, qb::io::quic::backend_hook) const noexcept override {
        return _native->peer_endpoint(connection_id);
    }
};

/// Whether this build's native QUIC backend tells a received STOP_SENDING at its receipt (ngtcp2 1.24.0 and later).
[[nodiscard]] inline bool
hears_a_stop_at_its_receipt() {
    return qb::io::quic::make_native_backend()->tells_received_stop_sending();
}

} // namespace qb::http::test

#endif // QBM_HTTP_TESTS_SHARED_QUIC_HELD_BACKEND_H
