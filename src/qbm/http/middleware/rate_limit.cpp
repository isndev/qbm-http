/**
 * @file qbm/http/middleware/rate_limit.cpp
 * @brief Out-of-line definitions for the HTTP rate-limiting middleware.
 *
 * Houses the non-template member bodies of `qb::http::RateLimitOptions` whose
 * declarations live in `rate_limit.h`. Templated entities (the
 * `RateLimitMiddleware` class template, the templated extractor accessors, and
 * the factory function templates) remain header-only by design.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include "./rate_limit.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstring>
#include <stdexcept>
#include <string_view>

#include <qb/io/system/sys__socket.h>
#include "../utility.h" // utility::iequals

namespace qb::http {

namespace {

/// The address @p text writes, IPv4 or IPv6; one with no family when it writes none. An IPv6 zone (`fe80::1%en0`) is no part
/// of an address: macOS reads one, and writes the interface's number into the address.
qb::io::endpoint
address_in(std::string_view text) {
    std::array<char, INET6_ADDRSTRLEN> digits; // the longest text of an address, its end included
    qb::io::endpoint                   address;
    if (!text.empty() && text.size() < digits.size() && text.find_first_not_of("0123456789abcdefABCDEF:.") == std::string_view::npos) {
        std::memcpy(digits.data(), text.data(), text.size());
        digits[text.size()] = '\0';
        address.ip(digits.data()); // left as it is by a text that writes no address
    }
    return address;
}

/// @p element of a forwarding header, without the port some proxies add: `192.0.2.1:80`, `[2001:db8::1]:80`.
std::string_view
without_port(std::string_view element) noexcept {
    std::string_view port;
    if (element.starts_with('[')) {
        const auto end = element.find(']');
        if (end == std::string_view::npos)
            return {};
        port    = element.substr(end + 1);
        element = element.substr(1, end - 1);
    } else if (const auto colon = element.find(':'); colon != std::string_view::npos && element.rfind(':') == colon) {
        port    = element.substr(colon); // one colon: no IPv6 address has fewer than two
        element = element.substr(0, colon);
    }
    if (port.empty())
        return element;
    unsigned   number = 0;
    auto const last   = port.data() + port.size();
    if (port.front() != ':' || port.size() == 1)
        return {};
    auto const read = std::from_chars(port.data() + 1, last, number);
    return read.ec == std::errc{} && read.ptr == last && number <= 65535 ? element : std::string_view{};
}

/// The identifier of @p address, IPv6 ones by their first @p prefix bits.
std::string
client_id_of(qb::io::endpoint address, unsigned const prefix) {
    if (address.af() != AF_INET6)
        return address.ip();
    std::array<std::uint8_t, 16> bytes;
    std::memcpy(bytes.data(), &address.in6_.sin6_addr, bytes.size());
    constexpr std::array<std::uint8_t, 12> carried{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff}; // RFC 4291 section 2.5.5.2
    if (std::memcmp(bytes.data(), carried.data(), carried.size()) == 0)
        return address.as_in(AF_INET, bytes.data() + carried.size(), 0).ip();
    if (prefix >= 128)
        return address.ip();
    for (unsigned i = 0; i < bytes.size(); ++i) {
        const unsigned kept = prefix > i * 8 ? prefix - i * 8 : 0; // of this byte's bits on
        if (kept < 8)
            bytes[i] &= static_cast<std::uint8_t>(0xff00u >> kept);
    }
    return address.as_in(AF_INET6, bytes.data(), 0).ip() + "/" + std::to_string(prefix);
}

} // namespace

RateLimitOptions &
RateLimitOptions::forwarded_header(std::string name) {
    if (name.empty())
        throw std::invalid_argument("rate limit: the forwarded header has no name");
    if (utility::iequals(name, "Forwarded"))
        throw std::invalid_argument("rate limit: the values of `Forwarded` (RFC 7239) are not addresses: name the header the proxy "
                                    "writes the client's address in, or set client_id_extractor()");
    _forwarded_header = std::move(name);
    return *this;
}

RateLimitOptions &
RateLimitOptions::trusted_hops(std::size_t const hops) {
    if (hops == 0)
        throw std::invalid_argument("rate limit: the trusted hops start at 1");
    _trusted_hops = hops;
    return *this;
}

RateLimitOptions &
RateLimitOptions::ipv6_prefix(unsigned const bits) {
    if (bits == 0 || bits > 128)
        throw std::invalid_argument("rate limit: an IPv6 prefix has 1 to 128 bits");
    _ipv6_prefix = bits;
    return *this;
}

std::string
RateLimitOptions::client_id_of(std::string address) const {
    if (address.find(':') == std::string::npos)
        return address; // an IPv4 address is its own identifier
    const auto parsed = address_in(address);
    return parsed.af() == AF_INET6 ? http::client_id_of(parsed, _ipv6_prefix) : address;
}

std::string
RateLimitOptions::forwarded_client(qb::http::Request const &request) const {
    const auto lines = request.headers().find(_forwarded_header);
    if (lines == request.headers().end())
        return {};
    // From the right: the last proxy added the last address. An empty element counts for nothing (RFC 9110 section 5.6.1). The
    // lines of a trailer section stand behind the header section's (store_received_trailer()): no proxy wrote them (Huly QB-1436).
    const auto  trailers = detail::received_trailer_lines(request, _forwarded_header, lines->second);
    std::size_t hop      = 0;
    std::size_t line     = lines->second.size();
    while (line-- > 0) {
        if (trailers.hold(line))
            continue;
        std::string_view rest{lines->second[line]};
        while (!rest.empty()) {
            const auto       comma   = rest.rfind(',');
            std::string_view element = comma == std::string_view::npos ? rest : rest.substr(comma + 1);
            rest                     = comma == std::string_view::npos ? std::string_view{} : rest.substr(0, comma);
            const auto first         = element.find_first_not_of(" \t");
            if (first == std::string_view::npos)
                continue;
            if (++hop < _trusted_hops)
                continue;
            element            = element.substr(first, element.find_last_not_of(" \t") - first + 1);
            const auto address = address_in(without_port(element));
            return address.af() == AF_INET || address.af() == AF_INET6 ? http::client_id_of(address, _ipv6_prefix) : std::string{};
        }
    }
    return {};
}

RateLimitOptions
RateLimitOptions::permissive() {
    return RateLimitOptions()
        .max_requests(1000) // Higher limit
        .window(std::chrono::minutes(1))
        .message("You have reached the rate limit. Please try again later.");
}

RateLimitOptions
RateLimitOptions::secure() {
    return RateLimitOptions()
        .max_requests(60) // Stricter limit
        .window(std::chrono::minutes(1))
        .message("Rate limit exceeded. Please try again later.");
}

} // namespace qb::http
