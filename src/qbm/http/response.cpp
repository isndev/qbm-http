/**
 * @file qbm/http/response.cpp
 * @brief Out-of-line definitions for the HTTP Response message class.
 *
 * Provides the non-template member function bodies of `qb::http::Response`
 * (cookie management) and the `qb::allocator::pipe<char>::put<Response>`
 * serialization specialization.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include "./response.h"
#include "./1.1/protocol/base.h" // For protocol_limits - SECURITY FIX: DoS protection
#include "./chunk.h"
#include "./utility.h"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include <qb/utility/branch_hints.h> // QB_NOINLINE, QB_COLD

namespace qb::http {

namespace {
struct client_category_t final : std::error_category {
    [[nodiscard]] const char *
    name() const noexcept override {
        return "qb.http.client";
    }
    [[nodiscard]] std::string
    message(int value) const override {
        switch (static_cast<client_errc>(value)) {
            case client_errc::refused:
                return "request refused by the client";
            case client_errc::unavailable:
                return "request could not be sent";
            case client_errc::timeout:
                return "request timed out";
            case client_errc::body_limit:
                return "response body exceeds the client's limit";
            case client_errc::read_cap:
                return "response exceeds the connection's read buffer cap";
            case client_errc::connection_closed:
                return "connection closed before the response completed";
            case client_errc::protocol:
                return "response refused by the client";
            case client_errc::not_processed:
                return "request not processed by the server";
            case client_errc::stream_reset:
                return "request's stream reset by the server";
            case client_errc::cancelled:
                return "request cancelled";
        }
        return "unknown HTTP client error";
    }
};

/// Holds its category for the life of the process: constant-initialized where `std::error_category`'s constructor is
/// `constexpr`, never destroyed -- the shape of qb-io's own categories (qb/io/tcp/ssl/error.cpp).
union immortal_client_category {
    client_category_t category;

    constexpr immortal_client_category() noexcept
        : category() {}
    ~immortal_client_category() {}
};
} // namespace

std::error_category const &
client_category() noexcept {
    static immortal_client_category instance;
    return instance.category;
}

void
detail::answer_afresh(Response &response, Status const status) noexcept {
    response.status() = status;
    response.body().clear();
    response.remove_header("Content-Type");
    response.remove_header("Content-Length");
    response.remove_header("Transfer-Encoding");
    response.remove_header("Content-Encoding");
    response.remove_header("Content-Range");
    response.remove_header("Content-Language");
    response.remove_header("Content-Location");
    response.remove_header("Content-Disposition");
    response.remove_header("ETag");
    response.remove_header("Last-Modified");
    response.remove_header("Cache-Control");
    response.remove_header("Expires");
}

void
detail::answer_afresh(Response &response, Status const status, std::string_view const text) noexcept {
    answer_afresh(response, status);
    try {
        response.set_header("Content-Type", "text/plain; charset=utf-8");
        response.body() = text;
    } catch (std::exception const &) {
        answer_afresh(response, status); // the status says it alone
    }
}

void
detail::keep_the_head_of(Response &response) {
    if (!response.has_header("Content-Length") && !response.has_header("Transfer-Encoding") && !response.body().empty()) {
        response.set_header("Content-Length", std::to_string(response.body().size()));
    }
    response.body().clear();
}

void
Response::parse_set_cookie_headers() {
    _cookies.clear();
    const auto &set_cookie_iter = this->_headers.find("Set-Cookie");
    if (set_cookie_iter == this->_headers.end()) {
        return;
    }
    for (const std::string &header_value_str : set_cookie_iter->second) {
        if (auto cookie_opt = parse_set_cookie(std::string_view(header_value_str))) {
            _cookies.add(std::move(*cookie_opt));
        }
    }
}

void
Response::remove_cookie(const std::string &name) {
    Cookie removal_cookie(name, "");
    removal_cookie.expires_in(std::chrono::seconds(EXPIRED_COOKIE_OFFSET_SECONDS));
    removal_cookie.max_age(qb::duration::zero());
    add_cookie(std::move(removal_cookie));
}

void
Response::remove_cookie(const std::string &name, const std::string &domain, const std::string &path) {
    Cookie removal_cookie(name, "");
    removal_cookie.expires_in(std::chrono::seconds(EXPIRED_COOKIE_OFFSET_SECONDS));
    removal_cookie.max_age(qb::duration::zero());
    removal_cookie.domain(domain);
    removal_cookie.path(path);
    add_cookie(std::move(removal_cookie));
}

void
Response::update_cookie_header(const std::string &name) {
    Cookie *modified_cookie = _cookies.get(name);
    if (!modified_cookie) {
        return;
    }
    // The new line first: refused its memory, the lines that were there stay.
    this->add_header("Set-Cookie", modified_cookie->to_header());
    auto      &lines    = this->_headers["Set-Cookie"];
    const auto replaced = std::remove_if(lines.begin(), lines.end() - 1, [&](const std::string &header_val) {
        const auto eq_pos = header_val.find('=');
        return eq_pos != std::string::npos && utility::iequals(std::string_view(header_val.data(), eq_pos), modified_cookie->name());
    });
    lines.erase(replaced, lines.end() - 1);
}

void
Response::update_cookie_headers() {
    std::vector<std::string> lines; // beside those that are there, which stay when one of these is refused its memory
    for (const auto &pair : _cookies.all()) {
        lines.push_back(pair.second.to_header());
    }
    if (lines.empty())
        this->_headers.erase("Set-Cookie");
    else
        this->_headers["Set-Cookie"] = std::move(lines);
}

} // namespace qb::http

namespace qb::allocator {
namespace {
/// Throws a serialization refusal. Out of line and cold: the serializer inlines every write of the
/// message, and the refusals' message building kept it larger than its common path needs (Huly QB-1066).
[[noreturn]] QB_NOINLINE QB_COLD void
refuse(const char *why) {
    throw std::length_error(why);
}

/// Throws the refusal of a size over its limit: `<prefix>(<size>) exceeds <limit_name> (<limit>)<suffix>`.
[[noreturn]] QB_NOINLINE QB_COLD void
refuse_size(const char *prefix, const std::size_t size, const char *limit_name, const std::size_t limit, const char *suffix) {
    throw std::length_error(std::string(prefix) + std::to_string(size) + ") exceeds " + limit_name + " (" + std::to_string(limit) + suffix);
}

/// Throws the refusal of a field the serializer cannot write, naming it (qb::http::detail::unsendable_field), as the
/// request serializer does: the same bytes refused, by the same predicates (Huly QB-1246). A field was refused as "header
/// name exceeds MAX_HEADER_NAME_LENGTH" or "header value exceeds MAX_HEADER_VALUE_LENGTH", whatever its fault, by a copy
/// of those predicates of its own.
[[noreturn]] QB_NOINLINE QB_COLD void
refuse_field(const std::string &name, const std::string *value) {
    const std::string_view view = value ? std::string_view(*value) : std::string_view{};
    throw std::length_error("qb::http::Response serialization: "
                            + qb::http::detail::unsendable_field("response header", name, value ? &view : nullptr));
}

struct transfer_encoding_result {
    bool ok      = true;
    bool chunked = false;
};

[[nodiscard]] std::optional<std::uint64_t>
parse_content_length(std::string_view value) noexcept {
    value = qb::http::utility::trim_http_whitespace(value);
    if (value.empty()) {
        return std::nullopt;
    }
    std::uint64_t parsed = 0;
    const auto   *begin  = value.data();
    const auto   *end    = value.data() + value.size();
    const auto [ptr, ec] = std::from_chars(begin, end, parsed);
    if (ec != std::errc{} || ptr != end) {
        return std::nullopt;
    }
    return parsed;
}

template <typename Message>
[[nodiscard]] std::optional<std::uint64_t>
declared_content_length(Message const &msg) {
    auto it = msg.headers().find("Content-Length");
    if (it == msg.headers().end()) {
        return std::nullopt;
    }
    std::optional<std::uint64_t> parsed_length;
    for (const auto &raw : it->second) {
        const auto parsed = parse_content_length(raw);
        if (!parsed || (parsed_length && *parsed_length != *parsed)) {
            refuse("qb::http::Response serialization: invalid or conflicting Content-Length header.");
        }
        parsed_length = *parsed;
    }
    return parsed_length;
}

template <typename Message>
[[nodiscard]] transfer_encoding_result
transfer_encoding(Message const &msg) {
    auto it = msg.headers().find("Transfer-Encoding");
    if (it == msg.headers().end()) {
        return {};
    }

    std::vector<std::string> tokens;
    for (const auto &value : it->second) {
        for (auto token : qb::http::utility::split_string<std::string>(value, ",")) {
            token = std::string(qb::http::utility::trim_http_whitespace(token));
            if (!token.empty()) {
                tokens.emplace_back(std::move(token));
            }
        }
    }

    if (tokens.empty()) {
        return {false, false};
    }

    if (tokens.size() == 1 && qb::http::utility::iequals(tokens.front(), "chunked")) {
        return {true, true};
    }
    return {false, false};
}

[[nodiscard]] bool
response_must_not_carry_body(qb::http::Response const &r) noexcept {
    const auto status = r.status().code();
    return (status >= 100 && status < 200) || status == 204 || status == 304;
}

[[nodiscard]] bool
response_forbids_nonzero_content_length(qb::http::Response const &r) noexcept {
    const auto status = r.status().code();
    return (status >= 100 && status < 200) || status == 204;
}

/**
 * @brief The HTTP/1.1 serialization of a response, with or without its content.
 * @param out Where the bytes go. A refusal writes nothing to it: what the pipe held before is kept.
 * @param r The response.
 * @param content_suppressed True for `MessageHead`: the status line and the header section only,
 *        framing headers included, and nothing after them -- no body, no chunked last-chunk (the
 *        response to a HEAD request, RFC 9110 §9.3.2). The body, if any, is ignored.
 */
void
serialize_response(pipe<char> &out, const qb::http::Response &r, const bool content_suppressed) {
    // SECURITY FIX: Validate body size to prevent DoS
    const std::size_t body_size = content_suppressed ? 0u : r.body().size();
    if (body_size > qb::http::protocol_limits::MAX_BODY_SIZE) {
        refuse_size("qb::http::Response serialization: body size (", body_size, "qb::http::protocol_limits::MAX_BODY_SIZE",
                    qb::http::protocol_limits::MAX_BODY_SIZE, "); refusing to emit a truncated or empty wire representation.");
    }

    const auto length = body_size;
    if (length && response_must_not_carry_body(r)) {
        refuse("qb::http::Response serialization: this status code must not carry a body.");
    }

    const auto transfer = transfer_encoding(r);
    if (!transfer.ok) {
        refuse("qb::http::Response serialization: unsupported or malformed Transfer-Encoding.");
    }
    if (transfer.chunked && response_must_not_carry_body(r)) {
        refuse("qb::http::Response serialization: this status code must not declare Transfer-Encoding.");
    }

    const std::optional<std::uint64_t> content_length = declared_content_length(r);

    if (transfer.chunked && content_length) {
        refuse("qb::http::Response serialization: Content-Length is forbidden with Transfer-Encoding.");
    }
    if (response_forbids_nonzero_content_length(r) && content_length && *content_length != 0u) {
        refuse("qb::http::Response serialization: this status code must not declare a non-zero Content-Length.");
    }
    if (length && !transfer.chunked && content_length && *content_length != length) {
        refuse("qb::http::Response serialization: Content-Length does not match body size.");
    }

    // Performance: Pre-calculate approximate output size to minimize allocations
    std::size_t estimated_size = 32; // Base status line size
    estimated_size += std::to_string(r.status().code()).size();
    estimated_size += 32; // Status text estimate

    // Add headers size
    for (const auto &it : r.headers()) {
        if (!qb::http::detail::sendable_field_name(it.first)) [[unlikely]] {
            refuse_field(it.first, nullptr);
        }
        estimated_size += it.first.size() + 2; // ": "
        for (const auto &value : it.second) {
            if (!qb::http::detail::sendable_field_value(value)) [[unlikely]] {
                refuse_field(it.first, &value);
            }
            estimated_size += value.size() + 2; // CRLF
        }
    }
    estimated_size += 2; // Final CRLF
    estimated_size += body_size;

    // SECURITY FIX: Cap maximum serialized size to prevent overflow
    constexpr std::size_t MAX_SERIALIZED_SIZE = 110 * 1024 * 1024; // 110MB (slightly above MAX_BODY_SIZE + headers)
    if (estimated_size > MAX_SERIALIZED_SIZE) {
        refuse("qb::http::Response serialization: estimated wire size exceeds internal cap (decompression "
               "or header explosion); refusing to allocate.");
    }

    // Reserve space in pipe to reduce allocations
    out.reserve(estimated_size);

    // Every refusal is above: nothing is written before the message is known to be writable, so a
    // refused message leaves the pipe as it found it -- what was queued before it included (it used to
    // clear() it, Huly QB-1066).

    // A complete chunked message with a trailer section -- the fields its `Trailer` header announces,
    // its trailers() -- is asked for here, before a byte is written (a trailers() field that cannot
    // travel refuses it), and written out of line after the status line: the trailer section after its
    // last chunk, as HTTP/2 and HTTP/3 send it (RFC 9112 §7.1.2, Huly QB-1067, QB-1073). A MessageHead
    // writes no trailer section, so it keeps every field. The status line is written once, below, for
    // both: a second writer of it in this translation unit made MSVC stop inlining the status code's
    // `operator<<` into this function and re-allocate the header loop's registers (+4 to +7 %).
    const bool trailed =
        transfer.chunked && !content_suppressed && qb::http::detail::writes_trailer_section(r, "qb::http::Response serialization");

    // HTTP Status Line, in the version of the connection: detail::http1_version() writes HTTP/1.0 for a response set
    // to 1.0 and HTTP/1.1 for any other, one received over HTTP/2 or HTTP/3 and forwarded included.
    out << qb::http::detail::http1_version(r) << qb::http::sep << r.status().code() << qb::http::sep << r.status().str() << qb::http::endl;

    if (trailed) [[unlikely]] {
        qb::http::detail::write_trailed_chunked_message(out, r, r.body().raw(), length);
        return;
    }

    // HTTP Headers
    for (const auto &it : r.headers()) {
        // Every name and value was validated above, with the same predicates: no second pass (it doubled
        // the validation and its refusal could no longer be reached).
        for (const auto &value : it.second) {
            out << it.first << ": " << value << qb::http::endl;
        }
    }

    // Body. A chunked body always ends with its last-chunk, an empty one included: that terminator
    // alone is what delimits it (RFC 9112 §7.1, Huly QB-493) -- unless the content is suppressed,
    // where the header section is the whole message.
    if (transfer.chunked) {
        out << qb::http::endl;
        if (!content_suppressed) {
            if (length)
                out << qb::http::Chunk(r.body().raw().begin(), length);
            out << qb::http::Chunk();
        }
    } else if (length) {
        if (!content_length) {
            out << "content-length: " << length << qb::http::endl;
        }
        out << qb::http::endl << r.body().raw();
    } else {
        // Empty body: still emit "Content-Length: 0" so the message is self-delimiting on a
        // keep-alive connection (RFC 9112 §6.2). Without it, a peer with no Content-Length and no
        // Transfer-Encoding treats the response as close-delimited (read-until-EOF) and blocks on a
        // connection that never closes. Omit it for statuses that must not carry a body (1xx/204/304)
        // and when Content-Length is already declared.
        if (!content_length && !response_must_not_carry_body(r)) {
            out << "content-length: 0" << qb::http::endl;
        }
        out << qb::http::endl;
    }
}
} // namespace

/**
 * @brief Serialize an HTTP Response into a byte stream
 * @param r HTTP Response to serialize
 * @return Reference to this pipe
 *
 * Formats an HTTP response into a properly formatted response string
 * including status line, headers, and body.
 *
 * The format follows the HTTP/1.1 specification with:
 * - Status line: HTTP/VERSION STATUS_CODE STATUS_TEXT
 * - Headers: HEADER: VALUE
 * - Empty line separator
 * - Response body (if present); a chunked body, even an empty one, ends with its last-chunk
 *
 * @security Validation uses qb::http::protocol_limits; oversize messages throw
 *       std::length_error instead of emitting a truncated or empty wire format.
 *
 * @note Performance: Uses reserve() to minimize allocations during serialization.
 *       Estimates output size based on status line, headers, and body size.
 */
template <>
pipe<char> &
pipe<char>::put<qb::http::Response>(const qb::http::Response &r) {
    serialize_response(*this, r, false);
    return *this;
}

/**
 * @brief Serialize the head of an HTTP Response: status line and header section, no content
 * @param r The response, viewed through `qb::http::MessageHead`
 * @return Reference to this pipe
 *
 * The response to a HEAD request (RFC 9110 §9.3.2), or the head of a body streamed by hand.
 * Validation is the full serializer's.
 */
template <>
pipe<char> &
pipe<char>::put<qb::http::MessageHead<qb::http::Response>>(const qb::http::MessageHead<qb::http::Response> &r) {
    serialize_response(*this, r.message, true);
    return *this;
}
} // namespace qb::allocator
