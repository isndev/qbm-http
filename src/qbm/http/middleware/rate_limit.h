/**
 * @file qbm/http/middleware/rate_limit.h
 * @brief Defines middleware for HTTP request rate limiting.
 *
 * This file provides the `RateLimitMiddleware` class template and its configuration
 * class `RateLimitOptions`. This middleware tracks the number of requests from client
 * identifiers (e.g., IP address) within a defined time window and rejects requests
 * that exceed a configured maximum, responding with a customizable status code and message.
 * It also adds standard `X-RateLimit-*` headers to responses.
 *
 * @note Threading model:
 * Each qb listener / VirtualCore is strictly mono-thread; HTTP sessions
 * registered on a given listener are never accessed concurrently. The
 * `RateLimitMiddleware` therefore stores its client map without any
 * locking.  If the same middleware instance is shared across multiple
 * listeners (e.g. a multi-core server), each listener must own its own
 * instance &mdash; use the `make_rate_limit_middleware` factory per
 * `io_handler` rather than as a static singleton.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#pragma once

#include <chrono>     // For std::chrono::duration, minutes, milliseconds, steady_clock
#include <functional> // For std::function
#include <limits>     // For std::numeric_limits (the explicit sweep's bound)
#include <memory>     // For std::shared_ptr, std::make_shared
#include <string>     // For std::string, std::to_string
#include <typeindex>  // For std::type_index (type-safe client-id extractor)
#include <utility>    // For std::move
#include <vector>     // For std::vector (used in RateLimitOptions setters indirectly)

#include <qb/system/container/unordered_map.h> // For qb::unordered_map

#include "../request.h"            // For qb::http::Request (used by Context)
#include "../response.h"           // For qb::http::Response (used by Context)
#include "../routing/middleware.h" // For IMiddleware, Context, AsyncTaskResult
#include "../types.h"              // For qb::http::status enum

// Security limits for rate limiting to prevent memory exhaustion
namespace qb::http::rate_limit_security {
/** @brief Maximum number of unique clients to track (prevents memory DoS) */
constexpr std::size_t MAX_TRACKED_CLIENTS = 100000;

/** @brief Maximum client ID string length (prevents memory DoS) */
constexpr std::size_t MAX_CLIENT_ID_LENGTH = 256;

/** @brief Default interval at which the opportunistic stale-entry sweep fires. */
constexpr qb::duration STALE_ENTRY_CLEANUP_INTERVAL = std::chrono::minutes{1};

/** @brief Fraction (numerator / denominator) of `MAX_TRACKED_CLIENTS` above which an
 *         emergency sweep is triggered on every incoming request. */
constexpr std::size_t MEMORY_PRESSURE_NUMERATOR   = 9;
constexpr std::size_t MEMORY_PRESSURE_DENOMINATOR = 10;
// The sweep is due at the cap: it is what removes an entry whose window has elapsed before a new client is refused there.
static_assert(MEMORY_PRESSURE_NUMERATOR <= MEMORY_PRESSURE_DENOMINATOR, "the memory-pressure mark must not be above the cap");
} // namespace qb::http::rate_limit_security

namespace qb::http {
/**
 * @brief Configuration options for the `RateLimitMiddleware`.
 *
 * Allows specification of the maximum number of requests allowed per time window,
 * the HTTP status code and message for rate-limited responses, and a customizable
 * function to extract client identifiers from requests.
 */
class RateLimitOptions {
public:
    /**
     * @brief Default constructor.
     *
     * Initializes with default rate limiting parameters:
     * - Max requests: 100
     * - Time window: 1 minute
     * - Status code on limit: 429 Too Many Requests
     * - Message on limit: "Rate limit exceeded. Please try again later."
     * - Client identifier: the address of the connection (see `extract_client_id()`)
     */
    RateLimitOptions()
        : _max_requests(100)
        , _window(std::chrono::minutes(1))
        , _status_code(qb::http::status::TOO_MANY_REQUESTS)
        , _message("Rate limit exceeded. Please try again later.") {}

    /**
     * @brief Sets the maximum number of requests allowed from a single client within the defined time window.
     * @param max_requests_val The maximum number of requests.
     * @return Reference to this `RateLimitOptions` instance for chaining.
     */
    RateLimitOptions &
    max_requests(size_t max_requests_val) noexcept {
        _max_requests = max_requests_val;
        return *this;
    }

    /**
     * @brief Sets the duration of the time window for rate limiting.
     * @tparam DurationRep The representation type of the duration (e.g., `long long`).
     * @tparam DurationPeriod The period of the duration (e.g., `std::milli`, `std::ratio<1>`).
     * @param window_val The duration of the time window (e.g., `std::chrono::seconds(60)`).
     * @return Reference to this `RateLimitOptions` instance for chaining.
     */
    RateLimitOptions &
    window(qb::duration window_val) noexcept {
        _window = window_val;
        return *this;
    }

    /**
     * @brief Sets the HTTP status code to be returned when a request is rate-limited.
     * @param status_code_val The `qb::http::status` enum value. Default is `qb::http::status::TOO_MANY_REQUESTS` (429).
     * @return Reference to this `RateLimitOptions` instance for chaining.
     */
    RateLimitOptions &
    status_code(qb::http::status status_code_val) noexcept {
        _status_code = status_code_val;
        return *this;
    }

    /**
     * @brief Sets the custom message for the response body when a request is rate-limited.
     * @param msg The message string. Passed by value for potential move.
     * @return Reference to this `RateLimitOptions` instance for chaining.
     */
    RateLimitOptions &
    message(std::string msg) {
        // std::string assignment can allocate
        _message = std::move(msg);
        return *this;
    }

    /**
     * @brief Sets a custom function to extract a client identifier string from the request context.
     * This identifier is used as the key for tracking request counts.
     * If not set, the client is the address of its connection, or the one a trusted proxy tells (`extract_client_id()`).
     * @tparam SessionType The session type of the `Context` that the extractor function will receive.
     * @param extractor A function with signature `std::string(const Context<SessionType>&)`.
     * @return Reference to this `RateLimitOptions` instance for chaining.
     */
    template <typename SessionType>
    RateLimitOptions &
    client_id_extractor(std::function<std::string(const Context<SessionType> &)> extractor) {
        // std::function assignment can allocate
        _client_id_extractor_type = std::type_index(typeid(SessionType));
        _client_id_extractor_fn   = [extractor_cb = std::move(extractor)](const void *ctx_ptr) -> std::string {
            // Safe: extract_client_id verifies SessionType matches the
            // type recorded above before invoking this, so ctx_ptr is
            // always a Context<SessionType>.
            const auto *typed_ctx = static_cast<const Context<SessionType> *>(ctx_ptr);
            return extractor_cb(*typed_ctx);
        };
        return *this;
    }

    /**
     * @brief The client's address is the one the proxy in front of this server tells, in `forwarded_header()`.
     *
     * Off by default: the client is the address of its connection, which it cannot forge. Enable it only when every request
     * comes through proxies that write that header themselves; on a direct connection the client writes it. Behind such a
     * proxy it is needed: every request comes from the proxy's own address otherwise.
     * @param enabled Whether to read the header.
     * @return Reference to this `RateLimitOptions` for chaining.
     */
    RateLimitOptions &
    trust_forwarded_headers(bool enabled = true) noexcept {
        _trust_forwarded_headers = enabled;
        return *this;
    }

    /**
     * @brief The one header read for the client's address once `trust_forwarded_headers()` is on: the one the proxy writes.
     *
     * `X-Forwarded-For` by default. A header the proxy does not write is one the client can send through it: name
     * `CF-Connecting-IP` or `True-Client-IP` only behind the network that sets it. No other header is read.
     * @param name A header whose value is an address, or a list of them each proxy adds to on the right.
     * @return Reference to this `RateLimitOptions` for chaining.
     * @throw std::invalid_argument for an empty name, or `Forwarded`, whose values (RFC 7239) are not addresses.
     */
    RateLimitOptions &forwarded_header(std::string name);

    /**
     * @brief How many proxies each request comes through, each adding the address it was reached from: 1 by default.
     *
     * The client is the address at that place from the right of the header's list, all of its lines read as one (RFC 9110
     * section 5.3): what stands on its left was sent by the client. A shorter list did not come through all of them: the
     * client is then the address of the connection.
     * @return Reference to this `RateLimitOptions` for chaining.
     * @throw std::invalid_argument for 0.
     */
    RateLimitOptions &trusted_hops(std::size_t hops);

    /**
     * @brief How many leading bits of an IPv6 address name one client: 64 by default, the subnet one subscriber is given and
     *        takes any address of (RFC 4291 section 2.5.4). 128 counts each address by itself.
     * @return Reference to this `RateLimitOptions` for chaining.
     * @throw std::invalid_argument for 0 or more than 128.
     */
    RateLimitOptions &ipv6_prefix(unsigned bits);

    /**
     * @brief Provides a pre-configured `RateLimitOptions` instance with permissive settings.
     * Suitable for development or internal services where rate limiting is less strict.
     * Defaults: 1000 requests per minute.
     * @return A `RateLimitOptions` instance with permissive settings.
     */
    [[nodiscard]] static RateLimitOptions permissive();

    /**
     * @brief Provides a pre-configured `RateLimitOptions` instance with more restrictive, secure defaults.
     * Suitable as a baseline for production environments.
     * Defaults: 60 requests per minute.
     * @return A `RateLimitOptions` instance with secure settings.
     */
    [[nodiscard]] static RateLimitOptions secure();

    // --- Getters ---
    [[nodiscard]] size_t
    get_max_requests() const noexcept {
        return _max_requests;
    }
    [[nodiscard]] qb::duration
    get_window() const noexcept {
        return _window;
    }
    [[nodiscard]] qb::http::status
    get_status_code() const noexcept {
        return _status_code;
    }
    [[nodiscard]] const std::string &
    get_message() const noexcept {
        return _message;
    }

    [[nodiscard]] bool
    get_trust_forwarded_headers() const noexcept {
        return _trust_forwarded_headers;
    }
    [[nodiscard]] const std::string &
    get_forwarded_header() const noexcept {
        return _forwarded_header;
    }
    [[nodiscard]] std::size_t
    get_trusted_hops() const noexcept {
        return _trusted_hops;
    }
    [[nodiscard]] unsigned
    get_ipv6_prefix() const noexcept {
        return _ipv6_prefix;
    }

    /**
     * @brief The identifier the limiter counts the client of this address under.
     *
     * An IPv4 address is its own identifier, and so is one carried in IPv6 (`::ffff:192.0.2.1`); of another IPv6 address, the
     * subnet of `ipv6_prefix()`: `2001:db8:0:1::/64`. A text that is no IPv6 address is returned as it is.
     */
    [[nodiscard]] std::string client_id_of(std::string address) const;

    [[nodiscard]] bool
    has_custom_client_id_extractor() const noexcept {
        return static_cast<bool>(_client_id_extractor_fn);
    }

    /**
     * @brief The identifier of the client a request comes from.
     *
     * The custom function's answer if one was set (`client_id_extractor()`); one that throws is passed over, unless it was
     * refused memory. Otherwise, the first of these there is, an address as `client_id_of()` gives it:
     * - with `trust_forwarded_headers()`, the address `forwarded_header()` tells, `trusted_hops()` from the right of it;
     * - the address of the connection, HTTP/3's included: one the peer has proven it receives at;
     * - `connection:` and the id of the connection, for a session that tells one and no address;
     * - an identifier made for the session, one for each connection on HTTP/1.1 and HTTP/2;
     * - `unknown_client`, for a request without a session.
     *
     * A header is never read unless trusted: a client that sends one, whatever it says, is counted by its connection.
     *
     * @tparam SessionType The session type of the `Context`.
     * @param ctx The request's `Context`.
     * @throw std::bad_alloc when the memory for the identifier is refused.
     */
    template <typename SessionType>
    [[nodiscard]] std::string
    extract_client_id(const Context<SessionType> &ctx) const {
        // Only invoke the type-erased extractor when the Context type matches
        // the SessionType it was configured with; otherwise the static_cast
        // inside it would be undefined behaviour. On mismatch, fall through to
        // the built-in extractor.
        if (_client_id_extractor_fn && _client_id_extractor_type == std::type_index(typeid(SessionType))) {
            try {
                return _client_id_extractor_fn(static_cast<const void *>(&ctx));
            } catch (const std::bad_function_call & /*e*/) {
                // Fallthrough to default if custom extractor fails (e.g. null after move)
            } catch (std::bad_alloc const &) {
                throw; // counted under another client's name otherwise
            } catch (...) {
                // Fall through to the built-in extractor to keep middleware resilient.
            }
        }

        if (_trust_forwarded_headers) {
            if (auto told = forwarded_client(ctx.request()); !told.empty())
                return told;
        }
        if (const auto session = ctx.session()) {
            if constexpr (requires { std::string(session->ip()); }) {
                if (auto peer = client_id_of(std::string(session->ip())); !peer.empty())
                    return peer;
            }
            if constexpr (requires { std::to_string(session->connection_id()); })
                return "connection:" + std::to_string(session->connection_id());
            else
                return "session_placeholder_id:" + std::to_string(reinterpret_cast<uintptr_t>(session.get()));
        }
        return "unknown_client";
    }

private:
    /// The identifier of the address the trusted header tells; empty when it tells none (`trusted_hops()`).
    [[nodiscard]] std::string forwarded_client(qb::http::Request const &request) const;

    size_t                                   _max_requests;
    qb::duration                             _window;
    qb::http::status                         _status_code;
    std::string                              _message;
    std::function<std::string(const void *)> _client_id_extractor_fn;                 // Type-erased client ID extractor
    std::type_index                          _client_id_extractor_type{typeid(void)}; // SessionType the extractor was configured for
    bool                                     _trust_forwarded_headers = false;
    std::string                              _forwarded_header        = "X-Forwarded-For";
    std::size_t                              _trusted_hops            = 1;
    unsigned                                 _ipv6_prefix             = 64;
};

/// The tests' door to a rate limiter's table: declared and befriended here, defined by no shipped file.
template <typename Middleware>
struct RateLimitTestPeer;

/**
 * @brief Middleware to limit the rate of HTTP requests from clients based on a configured policy.
 *
 * This middleware tracks the number of requests associated with a client identifier (e.g., IP address,
 * user ID) within a defined time window. If a client exceeds the maximum allowed requests for that
 * window, subsequent requests are rejected with a specific HTTP status code (e.g., 429 Too Many Requests)
 * and a custom message. It also adds standard rate limit headers (`X-RateLimit-Limit`,
 * `X-RateLimit-Remaining`, `X-RateLimit-Reset`) to all responses for clients being tracked.
 *
 * @note The middleware is lock-free: it relies on the qb mono-thread
 * per-listener guarantee. If the same instance is used from multiple
 * listeners, instantiate one per listener (see the factory helper at
 * the bottom of this file).
 *
 * @tparam SessionType The type of the session object managed by the router, used by `Context`.
 */
template <typename SessionType>
class RateLimitMiddleware final : public IMiddleware<SessionType> {
    template <typename>
    friend struct RateLimitTestPeer;

public:
    using ContextPtr = std::shared_ptr<Context<SessionType>>;

    /**
     * @brief Constructs `RateLimitMiddleware` with default `RateLimitOptions`.
     * @param name An optional name for this middleware instance (for logging/debugging).
     */
    explicit RateLimitMiddleware(std::string name = "RateLimitMiddleware")
        : _options(std::make_shared<RateLimitOptions>())
        , // Uses default RateLimitOptions
        _name(std::move(name)) {}

    /**
     * @brief Constructs `RateLimitMiddleware` with specified `RateLimitOptions`.
     * @param options The rate limiting configuration. Passed by value and moved.
     * @param name An optional name for this middleware instance.
     */
    explicit RateLimitMiddleware(RateLimitOptions options, std::string name = "RateLimitMiddleware")
        : _options(std::make_shared<RateLimitOptions>(std::move(options)))
        , _name(std::move(name)) {}

    /**
     * @brief A limiter of its own: the same options and tracked entries, in the same order, linked within its own table.
     */
    RateLimitMiddleware(RateLimitMiddleware const &other)
        : IMiddleware<SessionType>(other)
        , _options(other._options)
        , _name(other._name)
        , _client_data(other._client_data)
        , _next_cleanup_time(other._next_cleanup_time)
        , _sweep_in_progress(other._sweep_in_progress) {
        copy_order(other);
    }

    /**
     * @brief Takes @p other's entries and their order; @p other is left empty and usable, with the same options.
     */
    RateLimitMiddleware(RateLimitMiddleware &&other) noexcept
        : IMiddleware<SessionType>(std::move(other))
        , _options(other._options) // shared, not taken: the moved-from limiter serves requests
        , _name(std::move(other._name))
        , _client_data(std::move(other._client_data))
        , _oldest(std::exchange(other._oldest, nullptr))
        , _newest(std::exchange(other._newest, nullptr))
        , _next_cleanup_time(other._next_cleanup_time)
        , _sweep_in_progress(std::exchange(other._sweep_in_progress, false)) {
        other._client_data.clear();
    }

    /// Releases what this limiter held and becomes a copy of @p other (unchanged if the copy fails).
    RateLimitMiddleware &
    operator=(RateLimitMiddleware const &other) {
        if (this != &other)
            *this = RateLimitMiddleware(other);
        return *this;
    }

    /// Releases what this limiter held and takes @p other's entries; @p other is left empty and usable.
    RateLimitMiddleware &
    operator=(RateLimitMiddleware &&other) noexcept {
        if (this == &other)
            return *this;
        _options     = other._options;
        _name        = std::move(other._name);
        _client_data = std::move(other._client_data);
        other._client_data.clear();
        _oldest            = std::exchange(other._oldest, nullptr);
        _newest            = std::exchange(other._newest, nullptr);
        _next_cleanup_time = other._next_cleanup_time;
        _sweep_in_progress = std::exchange(other._sweep_in_progress, false);
        return *this;
    }

    ~RateLimitMiddleware() override = default;

    /**
     * @brief Processes the incoming request, applying rate limiting logic.
     *
     * Extracts a client ID, checks if the request count for this ID exceeds the configured limit
     * within the time window. If rate-limited, sends an error response. Otherwise, increments
     * the count and allows the request to proceed. Sets `X-RateLimit-*` headers on the response.
     * @param ctx The shared `Context` for the current request.
     */
    void
    process(ContextPtr ctx) override {
        // Security: Validate client ID length to prevent memory DoS
        const std::string client_id_raw = _options->extract_client_id(*ctx);
        if (client_id_raw.length() > rate_limit_security::MAX_CLIENT_ID_LENGTH) {
            // Reject requests with excessively long client IDs
            ctx->response().status() = qb::http::status::BAD_REQUEST;
            ctx->response().body()   = "Invalid client identifier";
            ctx->response().set_header("Content-Type", "text/plain; charset=utf-8");
            ctx->complete(AsyncTaskResult::COMPLETE);
            return;
        }

        // Use truncated client ID for tracking if needed
        const std::string client_id = client_id_raw.substr(0, rate_limit_security::MAX_CLIENT_ID_LENGTH);

        const auto now = std::chrono::steady_clock::now();

        // Opportunistic housekeeping.
        //
        // Every unseen client adds an entry; without removals the table would
        // grow until `MAX_TRACKED_CLIENTS`, where new clients get 503. An
        // entry whose window has elapsed (its client silent for at least one
        // full window) is removed by a sweep, due either:
        //
        //   * periodically, throttled by STALE_ENTRY_CLEANUP_INTERVAL;
        //   * whenever the table is past the memory-pressure mark (90 % of
        //     the cap by default), regardless of the throttle -- what
        //     recovers capacity before the cap refuses clients.
        //
        // The entries are held in the order of their window's start, so the
        // stale ones are the oldest: a sweep removes the oldest entry while it
        // is stale, at most STALE_REMOVALS_PER_REQUEST a request, and one that
        // could not finish goes on at the next request (`_sweep_in_progress`)
        // until the oldest entry is not stale; the next periodic sweep is then
        // scheduled. A request reads at most that many entries, whatever the
        // number tracked (Huly QB-1288).
        const bool periodic_due    = (now >= _next_cleanup_time);
        const bool memory_pressure = _client_data.size() * rate_limit_security::MEMORY_PRESSURE_DENOMINATOR
                                     >= rate_limit_security::MAX_TRACKED_CLIENTS * rate_limit_security::MEMORY_PRESSURE_NUMERATOR;
        if (_sweep_in_progress || periodic_due || memory_pressure) {
            _sweep_in_progress = remove_oldest_while_stale(now, STALE_REMOVALS_PER_REQUEST);
            if (!_sweep_in_progress)
                _next_cleanup_time = now + rate_limit_security::STALE_ENTRY_CLEANUP_INTERVAL;
        }

        bool       rate_limited_flag    = false;
        bool       memory_limit_reached = false;
        ClientData client_data_for_headers; // Snapshot used to build rate-limit headers.

        // qb sessions on a given listener are mono-thread, so no locking
        // is required to access `_client_data`. See the note on the
        // class doc for multi-listener topologies.
        //
        // A new client is refused at the cap only when no tracked entry's
        // window has elapsed: the sweep above is due there (past the mark)
        // and removes the oldest entry first when it is stale -- and when the
        // oldest is not stale, none is.
        auto       found  = _client_data.find(client_id);
        const bool is_new = found == _client_data.end();
        if (is_new && _client_data.size() >= rate_limit_security::MAX_TRACKED_CLIENTS) {
            memory_limit_reached = true;
        } else {
            if (is_new) {
                found            = _client_data.emplace(client_id, ClientData{}).first;
                found->second.id = &found->first;
                link_newest(found->second); // its window starts now: the newest
            }
            ClientData &current_client_record = found->second;

            // Check if the window has reset for this client. Compared in the clock's own units: a
            // cast to whole milliseconds first read every elapsed time under 1 ms as 0 and kept a
            // sub-millisecond window from ever ending (Huly QB-536).
            if (now - current_client_record.last_reset_time >= _options->get_window()) {
                current_client_record.request_count   = 0;
                current_client_record.last_reset_time = now;
                unlink(current_client_record); // its window restarts: it moves to the newest end
                link_newest(current_client_record);
            }

            if (current_client_record.request_count >= _options->get_max_requests()) {
                rate_limited_flag = true;
            } else {
                current_client_record.request_count++;
            }
            client_data_for_headers = current_client_record;
        }

        // Handle memory limit reached
        if (memory_limit_reached) {
            ctx->response().status() = qb::http::status::SERVICE_UNAVAILABLE;
            ctx->response().body()   = "Server capacity exceeded";
            ctx->response().set_header("Content-Type", "text/plain; charset=utf-8");
            ctx->complete(AsyncTaskResult::COMPLETE);
            return;
        }

        add_rate_limit_headers(ctx->response(), client_data_for_headers);

        if (rate_limited_flag) {
            ctx->response().status() = _options->get_status_code();
            ctx->response().body()   = _options->get_message(); // Assumes message is plain text or Body handles type
            ctx->response().set_header("Content-Type", "text/plain; charset=utf-8");
            // Example, adjust if message is e.g. JSON
            ctx->complete(AsyncTaskResult::COMPLETE); // Stop processing
        } else {
            ctx->complete(AsyncTaskResult::CONTINUE); // Proceed to next middleware/handler
        }
    }

    /** @brief Gets the configured name of this middleware instance. */
    [[nodiscard]] std::string
    name() const override {
        return _name;
    }

    /** @brief Handles cancellation; currently a no-op for this middleware. */
    void
    cancel() noexcept override {
        // No specific asynchronous operations to cancel.
    }

    /**
     * @brief Resets rate limiting data for all tracked clients.
     * This clears all client request counts and effectively starts fresh windows for everyone.
     * @return Reference to this `RateLimitMiddleware` for chaining.
     */
    RateLimitMiddleware &
    reset_all_clients() noexcept {
        _client_data.clear();
        _oldest = _newest  = nullptr;
        _sweep_in_progress = false;
        return *this;
    }

    /**
     * @brief Resets rate limiting data for a specific client identifier.
     * @param client_id The identifier of the client whose rate limit data should be reset, or its address
     *                  (`RateLimitOptions::client_id_of()`).
     * @return Reference to this `RateLimitMiddleware` for chaining.
     */
    RateLimitMiddleware &
    reset_client(const std::string &client_id) {
        auto it = _client_data.find(client_id);
        if (it == _client_data.end())
            it = _client_data.find(_options->client_id_of(client_id));
        if (it != _client_data.end()) {
            unlink(it->second);
            _client_data.erase(it);
        }
        return *this;
    }

    /** @brief Gets a constant reference to the current `RateLimitOptions`. */
    [[nodiscard]] const RateLimitOptions &
    get_options() const noexcept {
        return *_options;
    }

    /**
     * @brief Returns the number of clients currently tracked.
     *
     * Primarily useful for tests, telemetry, and diagnostics: the
     * entries tracked now -- a due sweep removes stale ones a few a
     * request, so some may wait for the next requests (or for
     * `evict_stale_entries_now()`). In production code, prefer driving
     * behaviour from the rate-limit response headers instead of this figure.
     */
    [[nodiscard]] std::size_t
    tracked_client_count() const noexcept {
        return _client_data.size();
    }

    /**
     * @brief Forces an immediate sweep of stale entries, on demand.
     *
     * Entries whose window has elapsed (i.e. the corresponding client
     * has been silent for at least one full window duration) are
     * removed, all of them in this one call: the oldest entry while it
     * is stale, reading the stale entries and one more. `process()` runs
     * the same sweep opportunistically, a few entries a request;
     * exposing it here lets callers reclaim memory proactively without
     * waiting for the next requests.
     *
     * @return Number of entries evicted.
     */
    std::size_t
    evict_stale_entries_now() {
        const auto before = _client_data.size();
        evict_stale_entries_internal(std::chrono::steady_clock::now());
        return before - _client_data.size();
    }

private:
    /** @brief Internal struct to store rate limit tracking data per client. */
    struct ClientData {
        size_t                                request_count   = 0; ///< Number of requests made in the current window.
        std::chrono::steady_clock::time_point last_reset_time = std::chrono::steady_clock::now();
        ///< Time when the window was last reset.
        /// The entries in the order of their window's start, the oldest first: this one's neighbours, within this
        /// limiter's own table (a copy links its own: copy_order()).
        ClientData        *older = nullptr;
        ClientData        *newer = nullptr;
        std::string const *id    = nullptr; ///< its key in the table, by which the removal of the oldest erases it
    };

    /// The stale entries one request's sweep removes at most (Huly QB-1288).
    static constexpr std::size_t STALE_REMOVALS_PER_REQUEST = 2;

    void
    link_newest(ClientData &entry) noexcept {
        entry.older                                     = _newest;
        entry.newer                                     = nullptr;
        (_newest != nullptr ? _newest->newer : _oldest) = &entry;
        _newest                                         = &entry;
    }

    void
    unlink(ClientData &entry) noexcept {
        (entry.older != nullptr ? entry.older->newer : _oldest) = entry.newer;
        (entry.newer != nullptr ? entry.newer->older : _newest) = entry.older;
        entry.older = entry.newer = nullptr;
    }

    /// The order of @p other's entries, linked within this limiter's own table (which holds the same keys).
    void
    copy_order(RateLimitMiddleware const &other) noexcept {
        _oldest = _newest = nullptr;
        for (ClientData const *entry = other._oldest; entry != nullptr; entry = entry->newer) {
            const auto it = _client_data.find(*entry->id);
            it->second.id = &it->first;
            link_newest(it->second);
        }
    }

    /**
     * @brief (Private) Removes the oldest entry while its window has elapsed, @p budget entries at most.
     *
     * The order of the windows' starts is the order of staleness: one window for every entry (the options are the
     * limiter's own, fixed at construction), an entry enters the table at the newest end, and an entry whose window
     * restarts moves there (`process()`); the steady clock does not go back. So when the oldest entry is not stale,
     * none is. "Stale" is the condition `process()` resets a counter by, compared in the clock's own units.
     * @return True when the budget ran out first: the sweep is not finished.
     */
    bool
    remove_oldest_while_stale(std::chrono::steady_clock::time_point now, std::size_t budget) noexcept {
        const auto window = _options->get_window();
        for (; _oldest != nullptr; --budget) {
            if (budget == 0)
                return true;
            ++_entries_examined;
            if (now - _oldest->last_reset_time < window)
                return false;
            ClientData &entry = *_oldest;
            const auto  it    = _client_data.find(*entry.id);
            unlink(entry);
            _client_data.erase(it);
        }
        return false;
    }

    /**
     * @brief (Private) Evicts every entry whose rate-limit window has already elapsed, in one call.
     *
     * "Stale" is defined as `now - entry.last_reset_time >= window`,
     * which is the exact condition that `process()` uses to reset a
     * client's counter: any entry matching it would, on its next
     * request, be reset to a fresh window anyway &mdash; so holding on
     * to it only burns memory. It reads the stale entries and one more.
     */
    void
    evict_stale_entries_internal(std::chrono::steady_clock::time_point now) noexcept {
        (void) remove_oldest_while_stale(now, std::numeric_limits<std::size_t>::max());
    }

    std::shared_ptr<RateLimitOptions>          _options;     ///< Shared pointer to the rate limiting configuration.
    std::string                                _name;        ///< Name of this middleware instance.
    qb::unordered_map<std::string, ClientData> _client_data; ///< Stores request counts per client ID. Accessed from the owning listener only.
    std::size_t                                _entries_examined = 0; ///< every entry a sweep has read, for the tests' door (RateLimitTestPeer)
    ClientData                                *_oldest           = nullptr; ///< the entry whose window started first
    ClientData                                *_newest           = nullptr; ///< the entry whose window started last
    /// Time point of the next scheduled periodic stale-entry sweep.
    /// Initialised lazily on the first call to `process()`; reset every
    /// time a sweep runs.
    std::chrono::steady_clock::time_point _next_cleanup_time{
        std::chrono::steady_clock::now() + rate_limit_security::STALE_ENTRY_CLEANUP_INTERVAL
    };
    /// A due sweep could not finish within its bound: the next request goes on with it, due or not.
    bool _sweep_in_progress = false;

    /**
     * @brief (Private) Adds standard `X-RateLimit-*` headers to the HTTP response.
     * @param response The `Response` object to which headers will be added.
     * @param client_record The `ClientData` for the current client, used to calculate remaining requests and reset time.
     */
    void
    add_rate_limit_headers(Response &response, const ClientData &client_record) const {
        response.set_header("X-RateLimit-Limit", std::to_string(_options->get_max_requests()));

        size_t remaining_requests =
            (_options->get_max_requests() > client_record.request_count) ? (_options->get_max_requests() - client_record.request_count) : 0;
        response.set_header("X-RateLimit-Remaining", std::to_string(remaining_requests));

        const auto   now              = std::chrono::steady_clock::now();
        qb::duration time_until_reset = _options->get_window() - (now - client_record.last_reset_time);
        if (time_until_reset < qb::duration::zero()) {
            time_until_reset = qb::duration::zero();
        }
        response.set_header("X-RateLimit-Reset", std::to_string(std::chrono::duration_cast<std::chrono::seconds>(time_until_reset).count()));
    }
};

// --- Factory Functions ---

/**
 * @brief Creates a `std::shared_ptr` to a `RateLimitMiddleware` instance.
 * @tparam SessionType The session type used by the HTTP context.
 * @param options `RateLimitOptions` to configure the middleware. Defaults to default-constructed `RateLimitOptions`.
 * @param name An optional name for the middleware instance.
 * @return A `std::shared_ptr<RateLimitMiddleware<SessionType>>`.
 */
template <typename SessionType>
[[nodiscard]] std::shared_ptr<RateLimitMiddleware<SessionType>>
rate_limit_middleware(RateLimitOptions   options = RateLimitOptions(), // Pass by value for potential move
                      const std::string &name    = "RateLimitMiddleware") {
    return std::make_shared<RateLimitMiddleware<SessionType>>(std::move(options), name);
}

/**
 * @brief Creates a `RateLimitMiddleware` instance pre-configured with permissive options.
 * Suitable for development environments or internal services.
 * @tparam SessionType The session type.
 * @param name Optional name for the middleware instance.
 * @return `std::shared_ptr<RateLimitMiddleware<SessionType>>`.
 */
template <typename SessionType>
[[nodiscard]] std::shared_ptr<RateLimitMiddleware<SessionType>>
rate_limit_dev_middleware(const std::string &name = "DevRateLimitMiddleware") {
    return std::make_shared<RateLimitMiddleware<SessionType>>(RateLimitOptions::permissive(), name);
}

/**
 * @brief Creates a `RateLimitMiddleware` instance pre-configured with more secure, restrictive options.
 * Suitable as a baseline for production environments.
 * @tparam SessionType The session type.
 * @param name Optional name for the middleware instance.
 * @return `std::shared_ptr<RateLimitMiddleware<SessionType>>`.
 */
template <typename SessionType>
[[nodiscard]] std::shared_ptr<RateLimitMiddleware<SessionType>>
rate_limit_secure_middleware(const std::string &name = "SecureRateLimitMiddleware") {
    return std::make_shared<RateLimitMiddleware<SessionType>>(RateLimitOptions::secure(), name);
}
} // namespace qb::http
