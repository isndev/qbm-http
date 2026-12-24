/**
 * @file qbm/http/cookie.cpp
 * @brief Implements HTTP cookie parsing and serialization utilities.
 *
 * This file provides the definitions for functions and methods declared in
 * `cookie.h`, including parsing `Cookie` and `Set-Cookie` headers, and
 * serializing `Cookie` objects to header strings.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include "./cookie.h"
#include "./date.h"    // For qb::http::date::parse_http_date, format_http_date
#include "./utility.h" // For qb::http::utility::iequals, is_control

#include <algorithm> // For std::find_if_not, std::transform
// PERFORMANCE FIX: Removed <sstream> - no longer using std::ostringstream
#include <stdexcept> // For std::runtime_error

#include <qb/system/parse.h> // For qb::to_number (locale-free, non-throwing string->number)
#include <qb/system/time.h>  // qb::date, qb::unix_seconds, qb::wall_from_unix_seconds
// <chrono>, <string>, <vector> are included via cookie.h or other headers above

namespace qb::http {
namespace {
[[nodiscard]] bool
is_cookie_name_char(unsigned char c) noexcept {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '!' || c == '#' || c == '$' || c == '%'
           || c == '&' || c == '\'' || c == '*' || c == '+' || c == '-' || c == '.' || c == '^' || c == '_' || c == '`' || c == '|' || c == '~';
}

[[nodiscard]] bool
is_set_cookie_value_char(char c) noexcept {
    return c != ';' && !utility::is_control(c);
}

[[nodiscard]] bool
is_set_cookie_attr_value_char(char c) noexcept {
    return c != ';' && !utility::is_control(c);
}

void
validate_cookie_for_serialization(const Cookie &cookie) {
    if (cookie.name().empty() || !std::all_of(cookie.name().begin(), cookie.name().end(), [](char c) {
            return is_cookie_name_char(static_cast<unsigned char>(c));
        })) {
        throw std::runtime_error("Invalid Set-Cookie name.");
    }
    if (!std::all_of(cookie.value().begin(), cookie.value().end(), is_set_cookie_value_char)) {
        throw std::runtime_error("Invalid Set-Cookie value.");
    }
    if (!std::all_of(cookie.domain().begin(), cookie.domain().end(), is_set_cookie_attr_value_char)) {
        throw std::runtime_error("Invalid Set-Cookie Domain attribute.");
    }
    if (!std::all_of(cookie.path().begin(), cookie.path().end(), is_set_cookie_attr_value_char)) {
        throw std::runtime_error("Invalid Set-Cookie Path attribute.");
    }
}
} // namespace

/**
 * @brief (Internal) Checks if a given name string corresponds to a known cookie attribute name.
 *
 * This helper function is used during cookie parsing to differentiate between
 * actual cookie name-value pairs and reserved attribute names like "Path", "Domain",
 * "Expires", etc., as defined in RFC 6265. It also considers legacy "$" prefixed
 * attributes from older RFCs (like RFC 2109), though these are obsolete.
 *
 * @param name The attribute name to check (case-insensitive comparison is used for known attributes).
 * @param set_cookie_header `true` if parsing a `Set-Cookie` header (where attributes are common),
 *                          `false` if parsing a `Cookie` header (where attributes are not expected).
 * @return `true` if `name` is a recognized cookie attribute, `false` otherwise.
 */
inline bool
is_cookie_attribute(std::string_view name, bool set_cookie_header) noexcept {
    if (name.empty() || name[0] == '$') {
        // Legacy RFC 2109 attributes or empty string
        return true;
    }
    if (set_cookie_header) {
        // RFC 6265 attributes. Comparison should be case-insensitive.
        static const char *known_attributes[] = {"Comment", "Domain",  "Max-Age",  "Path",    "Secure",
                                                 "Version", "Expires", "HttpOnly", "SameSite"};
        for (const char *attr : known_attributes) {
            if (utility::iequals(name, attr)) {
                return true;
            }
        }
    }
    return false;
}

namespace {
/// A request `Cookie` header -- `name=value` pairs a browser joins with "; " (RFC 6265 §5.4) -- read as a browser
/// sends it, not as a Set-Cookie: @p emit(name, value) for each pair, in order. The pairs are split on ';' alone (a
/// ',' or a '"' separates nothing, so no value can carry a pair past its own part), the whitespace around a name and
/// a value (SP, HTAB) is removed, and a value wrapped in '"' is read without the two quotes, nothing inside
/// unescaped: RFC 6265 has no quoted-pair, and parse_set_cookie() strips the quotes alone. Every other byte is kept
/// -- a '"', a '[', a space or a UTF-8 byte inside a name or a value: browsers send them, and the exact-name read
/// tells `__Host -x` from `__Host-x`. A pair is DROPPED, the others kept, when it has no '=' (a nameless cookie: a
/// browser sends its value alone), when its name is empty or a '$' legacy attribute, holds a control character other
/// than HTAB (RFC 6265bis §5.6) or is over COOKIE_NAME_MAX, or when its value holds such a character or is over
/// COOKIE_VALUE_MAX. Only a header over max_cookie_header_size is refused.
template <typename Sink>
void
parse_request_cookies_into(std::string_view header, Sink &&emit) {
    const auto is_ows = [](char c) {
        return c == ' ' || c == '\t';
    };
    const auto trim = [&](std::string_view text) {
        while (!text.empty() && is_ows(text.front()))
            text.remove_prefix(1);
        while (!text.empty() && is_ows(text.back()))
            text.remove_suffix(1);
        return text;
    };
    const auto has_control = [](std::string_view text) {
        return std::any_of(text.begin(), text.end(), [](char c) { return c != '\t' && utility::is_control(static_cast<unsigned char>(c)); });
    };
    while (!header.empty()) {
        const auto end   = header.find(';');
        const auto part  = header.substr(0, end); // an empty or blank part has no '=' either
        header           = end == std::string_view::npos ? std::string_view{} : header.substr(end + 1);
        const auto equal = part.find('=');
        if (equal == std::string_view::npos)
            continue; // a nameless cookie, which a browser sends as its value alone (RFC 6265bis): no name to read
        const auto name  = trim(part.substr(0, equal));
        auto       value = trim(part.substr(equal + 1));
        if (name.empty() || name.size() > COOKIE_NAME_MAX || name.front() == '$' || has_control(name))
            continue;
        if (value.size() >= 2 && value.front() == '"' && value.back() == '"')
            value = value.substr(1, value.size() - 2);
        if (value.size() > COOKIE_VALUE_MAX || has_control(value))
            continue;
        emit(std::string(name), std::string(value));
    }
}

/// The Set-Cookie side of parse_cookies() (set_cookie_header = true): it calls @p emit(name, value) for each pair
/// in order, its attributes dropped. Whitespace around a name or an unquoted value is removed, whitespace inside one
/// is part of it (RFC 6265bis §5.6).
template <typename Sink>
void
parse_cookies_into(const char *ptr, const size_t len, bool set_cookie_header, Sink &&emit) {
    // Security: Validate input parameters
    if (!ptr || len == 0) {
        return;
    }

    // Security: Limit maximum cookie header size to prevent DoS (16KB as per RFC 6265 guidance)
    if (len > max_cookie_header_size) {
        throw std::runtime_error("Cookie header exceeds maximum allowed size of 16KB");
    }

    enum class CookieParseState {
        COOKIE_PARSE_NAME,
        COOKIE_PARSE_VALUE,
        COOKIE_PARSE_AFTER_QUOTED_VALUE
    } parse_state = CookieParseState::COOKIE_PARSE_NAME;

    const char *const end = ptr + len;
    std::string       cookie_name;
    std::string       cookie_value;
    char              value_quote_character = '\0'; // '\'' or '"' if parsing a quoted value, else '\0'
    bool              value_escape          = false;
    const auto        trim_end              = [](std::string &text) {
        while (!text.empty() && utility::is_http_whitespace(text.back()))
            text.pop_back();
    };

    while (ptr < end) {
        const char current_char = *ptr;
        switch (parse_state) {
            case CookieParseState::COOKIE_PARSE_NAME:
                if (current_char == '=') {
                    // End of name found. Value might be empty.
                    // Name itself can be empty if previous was like ";=", handled by is_cookie_attribute.
                    trim_end(cookie_name);
                    value_quote_character = '\0'; // Reset for new value
                    cookie_value.clear();
                    parse_state = CookieParseState::COOKIE_PARSE_VALUE;
                } else if (current_char == ';' || (set_cookie_header && current_char == ',')) {
                    // Separator found before '=', means empty value for previous name (if any).
                    // This machine reads Set-Cookie alone (both callers pass true): a request
                    // Cookie header is parse_request_cookies_into()'s, split on ';' only, where ','
                    // is a legal cookie-octet. The `set_cookie_header &&` guard is kept for the
                    // signature's sake.
                    trim_end(cookie_name);
                    if (!cookie_name.empty()) {
                        // If a name was parsed
                        if (!is_cookie_attribute(cookie_name, set_cookie_header)) {
                            emit(cookie_name, std::string{}); // Empty value
                        }
                        cookie_name.clear();
                        // cookie_value is already empty or irrelevant here
                    }
                    // Stay in COOKIE_PARSE_NAME for the next potential cookie
                } else if (!utility::is_http_whitespace(current_char) || !cookie_name.empty()) {
                    // Leading whitespace is skipped; inside a name it is kept (trailing whitespace is trimmed at its end).
                    if ((utility::is_control(current_char) && !utility::is_http_whitespace(current_char))
                        || cookie_name.length() >= COOKIE_NAME_MAX) {
                        throw std::runtime_error("Invalid character or max length exceeded for cookie name.");
                    }
                    cookie_name.push_back(current_char);
                }
                break;

            case CookieParseState::COOKIE_PARSE_VALUE:
                if (value_quote_character == '\0') {
                    // Value is not (yet) quoted
                    if (current_char == ';' || (set_cookie_header && current_char == ',')) {
                        // End of value (unquoted). ',' separates Set-Cookie values in this machine,
                        // which reads Set-Cookie alone; a request Cookie header keeps "a,b" whole
                        // (parse_request_cookies_into, RFC 6265 §4.2.1).
                        trim_end(cookie_value);
                        if (!is_cookie_attribute(cookie_name, set_cookie_header)) {
                            emit(cookie_name, cookie_value); // Value might be empty
                        }
                        cookie_name.clear();
                        cookie_value.clear();
                        parse_state = CookieParseState::COOKIE_PARSE_NAME;
                    } else if ((current_char == '\'' || current_char == '"') && cookie_value.empty()) {
                        // Start of a quoted value, only if value is currently empty
                        value_quote_character = current_char;
                    } else if (!utility::is_http_whitespace(current_char) || !cookie_value.empty()) {
                        // Non-whitespace, or non-leading whitespace for unquoted value
                        if (utility::is_control(current_char) || cookie_value.length() >= COOKIE_VALUE_MAX) {
                            throw std::runtime_error("Invalid character or max length exceeded for cookie value.");
                        }
                        cookie_value.push_back(current_char);
                    }
                } else {
                    // Value is quoted
                    if (value_escape) {
                        if (cookie_value.length() >= COOKIE_VALUE_MAX) {
                            throw std::runtime_error("Max length exceeded for quoted cookie value.");
                        }
                        cookie_value.push_back(current_char);
                        value_escape = false;
                    } else if (current_char == '\\') {
                        value_escape = true;
                    } else if (current_char == value_quote_character) {
                        // End of quoted value
                        if (!is_cookie_attribute(cookie_name, set_cookie_header)) {
                            emit(cookie_name, cookie_value);
                        }
                        cookie_name.clear();
                        cookie_value.clear();
                        value_quote_character = '\0'; // Reset quote char
                        parse_state           = CookieParseState::COOKIE_PARSE_AFTER_QUOTED_VALUE;
                    } else {
                        if (utility::is_control(current_char)) {
                            throw std::runtime_error("Invalid control character in quoted cookie value.");
                        }
                        if (cookie_value.length() >= COOKIE_VALUE_MAX) {
                            // Max length check within quoted value
                            throw std::runtime_error("Max length exceeded for quoted cookie value.");
                        }
                        cookie_value.push_back(current_char);
                    }
                }
                break;

            case CookieParseState::COOKIE_PARSE_AFTER_QUOTED_VALUE:
                // After a quoted value, only optional whitespace may appear before a separator.
                if (current_char == ';' || current_char == ',') {
                    parse_state = CookieParseState::COOKIE_PARSE_NAME;
                } else if (!utility::is_http_whitespace(current_char)) {
                    throw std::runtime_error("Invalid character after quoted cookie value.");
                }
                break;
        }
        ++ptr;
    }

    // Handle the last cookie in the string (if any name was parsed)
    if (parse_state == CookieParseState::COOKIE_PARSE_VALUE && (value_quote_character != '\0' || value_escape)) {
        throw std::runtime_error("Unterminated quoted cookie value.");
    }
    trim_end(cookie_name);
    if (parse_state == CookieParseState::COOKIE_PARSE_VALUE)
        trim_end(cookie_value); // an unquoted value at the end of the header
    if (!cookie_name.empty()) {
        if (!is_cookie_attribute(cookie_name, set_cookie_header)) {
            emit(cookie_name, cookie_value);
        }
    }
}
} // namespace

/**
 * @brief Parse HTTP cookies from raw data
 * @param ptr Pointer to cookie data
 * @param len Length of cookie data
 * @param set_cookie_header Whether parsing a Set-Cookie header (true) or Cookie header
 * (false)
 * @return Map of cookie names to values
 *
 * Parses raw cookie data according to RFC 6265 and returns a case-insensitive map
 * of cookie names to values. Handles both Cookie and Set-Cookie headers based on
 * the set_cookie_header parameter.
 *
 * For Cookie headers (set_cookie_header=false), parses "name1=value1; name2=value2"
 * For Set-Cookie headers (set_cookie_header=true), parses individual cookies while
 * ignoring cookie attributes like Path, Domain, Expires, etc.
 *
 * A request header drops a malformed pair and keeps the others (parse_request_cookies_into).
 *
 * @throws std::runtime_error For a header over max_cookie_header_size, or a malformed Set-Cookie
 */
qb::icase_unordered_map<std::string>
parse_cookies(const char *ptr, const size_t len, bool set_cookie_header) {
    qb::icase_unordered_map<std::string> dict;
    const auto                           keep_first = [&dict](std::string const &name, std::string const &value) {
        dict.emplace(name, value);
    };
    if (set_cookie_header) {
        parse_cookies_into(ptr, len, true, keep_first);
    } else if (ptr && len) {
        if (len > max_cookie_header_size)
            throw std::runtime_error("Cookie header exceeds maximum allowed size of 16KB");
        parse_request_cookies_into(std::string_view(ptr, len), keep_first);
    }
    return dict;
}

std::vector<std::pair<std::string, std::string>>
parse_cookie_pairs(std::string_view header, bool set_cookie_header) {
    std::vector<std::pair<std::string, std::string>> pairs;
    const auto                                       keep_all = [&pairs](std::string const &name, std::string const &value) {
        pairs.emplace_back(name, value);
    };
    if (set_cookie_header) {
        parse_cookies_into(header.data(), header.size(), true, keep_all);
    } else if (!header.empty()) {
        if (header.size() > max_cookie_header_size)
            throw std::runtime_error("Cookie header exceeds maximum allowed size of 16KB");
        parse_request_cookies_into(header, keep_all);
    }
    return pairs;
}

/**
 * @brief Parse HTTP cookies from a string_view
 * @param header Cookie header string_view
 * @param set_cookie_header Whether parsing a Set-Cookie header (true) or Cookie header
 * (false)
 * @return Map of cookie names to values
 *
 * String_view overload that converts to raw pointer and length for processing.
 * More efficient than the string version as it avoids copying.
 *
 * @see parse_cookies(const char*, size_t, bool)
 */
qb::icase_unordered_map<std::string>
parse_cookies(std::string_view header, bool set_cookie_header) {
    return parse_cookies(header.data(), header.size(), set_cookie_header);
}

/**
 * @brief Parse a Set-Cookie header into a Cookie object
 * @param header Set-Cookie header value
 * @return Cookie object with parsed attributes
 */
std::optional<Cookie>
parse_set_cookie(std::string_view header) {
    if (header.empty()) {
        return std::nullopt;
    }

    std::string_view cookie_pair_sv;
    std::string_view attributes_sv;

    size_t first_semi = header.find(';');
    if (first_semi == std::string_view::npos) {
        cookie_pair_sv = header;
        // attributes_sv remains empty
    } else {
        cookie_pair_sv = header.substr(0, first_semi);
        attributes_sv  = header.substr(first_semi + 1);
    }

    cookie_pair_sv = utility::trim_http_whitespace(cookie_pair_sv);
    size_t eq_pos  = cookie_pair_sv.find('=');

    if (eq_pos == std::string_view::npos || eq_pos == 0) {
        // No '=' or starts with '=' (empty name)
        return std::nullopt; // Invalid cookie-pair
    }

    std::string cookie_name(cookie_pair_sv.substr(0, eq_pos));
    std::string cookie_value(cookie_pair_sv.substr(eq_pos + 1));

    // Basic unquoting of value if present (simple quotes, not full RFC spec)
    if (cookie_value.length() >= 2 && cookie_value.front() == '"' && cookie_value.back() == '"') {
        cookie_value = cookie_value.substr(1, cookie_value.length() - 2);
    }

    Cookie result_cookie(std::move(cookie_name), std::move(cookie_value));

    // Parse attributes
    std::string_view remaining_attrs = attributes_sv;
    while (!remaining_attrs.empty()) {
        size_t           next_attr_semi    = remaining_attrs.find(';');
        std::string_view current_attr_pair = utility::trim_http_whitespace(remaining_attrs.substr(0, next_attr_semi));

        if (!current_attr_pair.empty()) {
            std::string_view attr_name_sv;
            std::string_view attr_value_sv;
            size_t           attr_eq_pos = current_attr_pair.find('=');

            if (attr_eq_pos == std::string_view::npos) {
                // Flag attribute (e.g., Secure, HttpOnly)
                attr_name_sv = current_attr_pair;
            } else {
                attr_name_sv  = utility::trim_http_whitespace(current_attr_pair.substr(0, attr_eq_pos));
                attr_value_sv = utility::trim_http_whitespace(current_attr_pair.substr(attr_eq_pos + 1));
                // Simple unquoting for attribute values
                if (attr_value_sv.length() >= 2 && attr_value_sv.front() == '\"' && attr_value_sv.back() == '\"') {
                    attr_value_sv = attr_value_sv.substr(1, attr_value_sv.length() - 2);
                }
            }

            if (utility::iequals(attr_name_sv, "Expires")) {
                if (auto tp = date::parse_http_date(std::string(attr_value_sv))) {
                    result_cookie.expires(*tp);
                }
            } else if (utility::iequals(attr_name_sv, "Max-Age")) {
                // STRICT parse of the whole Max-Age value (untrusted wire input).
                // qb::to_number<int> is locale-free, non-throwing, and rejects any
                // surrounding whitespace, leading '+', trailing data, or overflow,
                // matching the previous from_chars (ec==0 && consumed-all) contract.
                // On any malformed value the optional is empty and we silently skip
                // setting Max-Age (RFC 6265 best-effort: ignore a bad attribute).
                // More digits than an int holds are not malformed: a lifetime that long
                // is the longest the attribute keeps, not a cookie with no lifetime.
                if (auto max_age_value = qb::to_number<int>(attr_value_sv)) {
                    result_cookie.max_age(std::chrono::seconds(*max_age_value));
                } else if (const bool negative = attr_value_sv.starts_with('-');
                           attr_value_sv.size() > (negative ? 1u : 0u)
                           && attr_value_sv.find_first_not_of("0123456789", negative ? 1 : 0) == std::string_view::npos) {
                    result_cookie.max_age(negative ? qb::duration::min() : qb::duration::max());
                }
            } else if (utility::iequals(attr_name_sv, "Domain")) {
                result_cookie.domain(std::string(attr_value_sv));
            } else if (utility::iequals(attr_name_sv, "Path")) {
                result_cookie.path(std::string(attr_value_sv));
            } else if (utility::iequals(attr_name_sv, "Secure")) {
                result_cookie.secure(true);
            } else if (utility::iequals(attr_name_sv, "HttpOnly")) {
                result_cookie.http_only(true);
            } else if (utility::iequals(attr_name_sv, "SameSite")) {
                if (utility::iequals(attr_value_sv, "Strict")) {
                    result_cookie.same_site(SameSite::Strict);
                } else if (utility::iequals(attr_value_sv, "Lax")) {
                    result_cookie.same_site(SameSite::Lax);
                } else if (utility::iequals(attr_value_sv, "None")) {
                    result_cookie.same_site(SameSite::None);
                }
            } // Other attributes like Comment, Version are ignored as per RFC 6265 focus
        }

        if (next_attr_semi == std::string_view::npos) {
            break;
        }
        remaining_attrs = remaining_attrs.substr(next_attr_semi + 1);
    }
    return result_cookie;
}

/**
 * @brief Convert a Cookie to a Set-Cookie header value
 * @return Formatted header value according to RFC 6265
 *
 * @performance PERFORMANCE FIX: Replaced std::ostringstream with direct std::string
 *       construction. This eliminates:
 *       - Dynamic memory allocations from ostringstream internals
 *       - Virtual function calls from stream operations
 *       - Locale overhead from stream formatting
 *       Uses reserve() to pre-allocate capacity and minimize reallocations.
 */
std::string
Cookie::to_header() const {
    validate_cookie_for_serialization(*this);

    // Pre-calculate approximate size to minimize reallocations
    // Base: name=value (name + 1 + value)
    std::size_t estimated_size = _name.size() + 1 + _value.size();

    // Add size for attributes
    if (_expires) {
        // "; Expires=" + formatted date (~29 chars for HTTP date)
        estimated_size += 10 + 29;
    }
    if (_max_age) {
        // "; Max-Age=" + number (max ~11 chars for int32)
        estimated_size += 11 + 11;
    }
    if (!_domain.empty()) {
        estimated_size += 9 + _domain.size(); // "; Domain="
    }
    if (!_path.empty()) {
        estimated_size += 7 + _path.size(); // "; Path="
    }
    if (_secure) {
        estimated_size += 8; // "; Secure"
    }
    if (_http_only) {
        estimated_size += 10; // "; HttpOnly"
    }
    if (_same_site) {
        estimated_size += 12; // "; SameSite=" + longest value ("Strict" = 6)
    }

    std::string result;
    result.reserve(estimated_size);

    // Name and value are assumed to not need special encoding here
    // as per Set-Cookie syntax (they are tokens or quoted-strings).
    // If they could contain delimiters, they must be quoted by the caller or setter.
    result += _name;
    result += '=';
    result += _value;

    if (_expires) {
        // A user agent ignores a year before 1601 (RFC 6265, 5.1.1), and the cookie would live as long as its session: the
        // Unix epoch is as much in the past.
        constexpr std::int64_t year_1601 = qb::date::from_ymd(1601, 1, 1).days_since_epoch() * 86400;
        const bool             ignored   = qb::unix_seconds(*_expires) < year_1601;
        result += "; Expires=";
        result += date::format_http_date(ignored ? qb::wall_from_unix_seconds(0) : *_expires);
    }
    if (_max_age) {
        result += "; Max-Age=";
        result += std::to_string(*_max_age);
    }
    if (!_domain.empty()) {
        result += "; Domain=";
        result += _domain;
    }
    // Path defaults to "/" in constructor, so it's usually present.
    // RFC 6265 says if Path is not specified, it defaults to the path of the request URI.
    // However, when sending Set-Cookie, servers often explicitly set Path=/ for wide applicability.
    if (!_path.empty()) {
        result += "; Path=";
        result += _path;
    }
    if (_secure) {
        result += "; Secure";
    }
    if (_http_only) {
        result += "; HttpOnly";
    }
    if (_same_site) {
        result += "; SameSite=";
        switch (*_same_site) {
            case SameSite::Strict:
                result += "Strict";
                break;
            case SameSite::Lax:
                result += "Lax";
                break;
            case SameSite::None:
                result += "None";
                break;
            case SameSite::NOT_SET:
                break; // Should not happen if _same_site is std::optional and NOT_SET clears it
        }
    }
    return result;
}

std::string
Cookie::serialize() const {
    // Simply name=value, for Cookie header. No attributes.
    // Assumes name and value are already suitable for Cookie header (e.g., no restricted chars unless quoted by original source).
    return _name + "=" + _value;
}

// Constructor definition
Cookie::Cookie(const std::string &name, const std::string &value)
    : _name(name)   // Copy from const lvalue ref
    , _value(value) // Copy from const lvalue ref
    , _path("/")    // Default path
    , _secure(false)
    , _http_only(false)
    , _same_site(std::nullopt) // Default: SameSite attribute not set
{
    // _expires and _max_age default to std::nullopt by their type.
    // _domain defaults to empty string.
}

Cookie::Cookie(std::string &&name, std::string &&value) noexcept
    : _name(std::move(name))
    , _value(std::move(value))
    , _path("/")
    , _secure(false)
    , _http_only(false)
    , _same_site(std::nullopt) {}

Cookie &
CookieJar::add(std::string name, std::string value) {
    Cookie cookie(name, std::move(value));
    auto   it = _cookies.find(name);
    if (it != _cookies.end()) {
        it->second = std::move(cookie);
        return it->second;
    }
    return _cookies.emplace(std::move(name), std::move(cookie)).first->second;
}

void
CookieJar::add_line(std::string_view const line) {
    parse_request_cookies_into(line, [this](std::string name, std::string value) {
        qb::string_to_lower::fold(name.data(), name.data(), name.size()); // the cookie's own name too, not the key alone
        std::string key(name);
        _cookies.try_emplace(std::move(key), std::move(name), std::move(value));
    });
}
} // namespace qb::http
