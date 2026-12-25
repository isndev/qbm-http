/**
 * @file qbm/http/cookie.h
 * @brief Defines classes and functions for HTTP cookie management.
 *
 * This file provides the `Cookie` class to represent individual HTTP cookies with their
 * attributes (name, value, domain, path, expires, etc.), the `CookieJar` class for
 * managing collections of cookies, and utility functions for parsing `Cookie` and
 * `Set-Cookie` headers according to RFC 6265.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#pragma once

#include <chrono>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#include <qb/system/container/unordered_map.h>
#include <qb/system/time.h>
#include "./utility.h"

namespace qb::http {
/**
 * @brief Maximum length for cookie names in bytes
 *
 * Defines the maximum allowed length for cookie names to prevent
 * buffer overflow attacks and ensure efficient memory usage.
 */
constexpr uint32_t COOKIE_NAME_MAX = 1024; // 1 KB

/**
 * @brief Maximum length for cookie values in bytes
 *
 * RFC 6265 expects implementations to support at least ~4096 octets per cookie
 * (name + value + attributes). Capping the value alone keeps memory bounded while
 * remaining interoperable with common user agents.
 */
constexpr uint32_t COOKIE_VALUE_MAX = 4096;

/**
 * @brief Cookie SameSite policy enum
 *
 * Defines the possible values for the SameSite attribute of a cookie
 * according to RFC 6265bis.
 */
enum class SameSite {
    None,   ///< Cookie is sent on all requests (requires the Secure attribute).
    Lax,    ///< Cookie is withheld on cross-site subrequests but sent on top-level navigation.
    Strict, ///< Cookie is sent only on same-site requests.
    NOT_SET ///< Sentinel meaning the SameSite attribute is unset; clears the policy when assigned.
};

/**
 * @brief Individual HTTP cookie with attributes
 *
 * Represents a single HTTP cookie with name, value, and all standard attributes
 * including expiration, path, domain, security flags, and SameSite policy.
 * Fully compliant with RFC 6265bis.
 */
class Cookie {
private:
    std::string                                          _name;
    std::string                                          _value;
    std::optional<std::chrono::system_clock::time_point> _expires;
    std::optional<int>                                   _max_age;
    std::string                                          _domain;
    std::string                                          _path;
    bool                                                 _secure    = false;
    bool                                                 _http_only = false;
    std::optional<SameSite>                              _same_site;

public:
    /**
     * @brief Default constructor. Creates an empty Cookie object.
     * Path defaults to "/", secure and http_only to false, SameSite is not set.
     */
    Cookie() noexcept
        : _path("/")
        , _secure(false)
        , _http_only(false)
        , _same_site(std::nullopt) {}

    /**
     * @brief Constructs a Cookie with a name and value.
     * Other attributes default as per the default constructor (e.g., path="/", secure=false).
     * @param name The name of the cookie. Copied.
     * @param value The value of the cookie. Copied.
     * @note Definition is in `cookie.cpp`.
     */
    Cookie(const std::string &name, const std::string &value);

    /**
     * @brief Constructs a Cookie with a name and value using move semantics.
     * @param name The name of the cookie. Moved.
     * @param value The value of the cookie. Moved.
     */
    Cookie(std::string &&name, std::string &&value) noexcept;

    // Defaulted copy/move constructors and assignment operators
    Cookie(const Cookie &) = default;

    Cookie(Cookie &&) noexcept = default;

    Cookie &operator=(const Cookie &) = default;

    Cookie &operator=(Cookie &&) noexcept = default;

    /**
     * @brief Get the cookie name
     */
    [[nodiscard]] const std::string &
    name() const noexcept {
        return _name;
    }

    /**
     * @brief Get the cookie value
     */
    [[nodiscard]] const std::string &
    value() const noexcept {
        return _value;
    }

    /**
     * @brief Set the cookie value
     */
    Cookie &
    value(std::string value) {
        _value = std::move(value);
        return *this;
    }

    /**
     * @brief Get the expires attribute
     */
    [[nodiscard]] const std::optional<std::chrono::system_clock::time_point> &
    expires() const noexcept {
        return _expires;
    }

    /**
     * @brief Set the expires attribute
     * @param time_point Expiration time point
     */
    Cookie &
    expires(const std::chrono::system_clock::time_point &time_point) {
        _expires = time_point;
        return *this;
    }

    /**
     * @brief Set the expires attribute from a delta from now
     * @param ttl Lifetime from now as a `qb::duration`. One that ends past what the clock holds, `qb::duration::max()` for one,
     *            ends with the clock.
     */
    Cookie &
    expires_in(qb::duration ttl) {
        _expires = qb::detail::wall_after(std::chrono::system_clock::now(), ttl);
        return *this;
    }

    /**
     * @brief Get the max-age attribute
     */
    [[nodiscard]] const std::optional<int> &
    max_age() const noexcept {
        return _max_age;
    }

    /**
     * @brief Set the max-age attribute (serialized as RFC 6265 integer seconds)
     * @param ttl Max age as a `qb::duration`. A longer one than the `int` counts, 68 years, gives the longest; one above zero
     *            and under a second gives 1, since 0 is the order to delete the cookie.
     */
    Cookie &
    max_age(qb::duration ttl) {
        using limits    = std::numeric_limits<int>;
        const auto secs = std::chrono::duration_cast<std::chrono::seconds>(ttl).count();
        if (secs == 0 && ttl > qb::duration::zero())
            _max_age = 1;
        else
            _max_age = secs > limits::max() ? limits::max() : secs < limits::min() ? limits::min() : static_cast<int>(secs);
        return *this;
    }

    /**
     * @brief Get the domain attribute
     */
    [[nodiscard]] const std::string &
    domain() const noexcept {
        return _domain;
    }

    /**
     * @brief Set the domain attribute
     * @param domain Domain value
     */
    Cookie &
    domain(std::string domain) {
        _domain = std::move(domain);
        return *this;
    }

    /**
     * @brief Get the path attribute
     */
    [[nodiscard]] const std::string &
    path() const noexcept {
        return _path;
    }

    /**
     * @brief Set the path attribute
     * @param path Path value
     */
    Cookie &
    path(std::string path) {
        _path = std::move(path);
        return *this;
    }

    /**
     * @brief Check if secure flag is set
     */
    [[nodiscard]] bool
    secure() const noexcept {
        return _secure;
    }

    /**
     * @brief Set the secure flag
     * @param secure Secure flag value
     */
    Cookie &
    secure(bool secure) {
        _secure = secure;
        return *this;
    }

    /**
     * @brief Check if http_only flag is set
     */
    [[nodiscard]] bool
    http_only() const noexcept {
        return _http_only;
    }

    /**
     * @brief Set the http_only flag
     * @param http_only HTTP only flag value
     */
    Cookie &
    http_only(bool http_only) {
        _http_only = http_only;
        return *this;
    }

    /**
     * @brief Get the SameSite policy
     */
    [[nodiscard]] const std::optional<SameSite> &
    same_site() const noexcept {
        return _same_site;
    }

    /**
     * @brief Set the SameSite policy
     * @param same_site SameSite policy
     */
    Cookie &
    same_site(SameSite same_site) {
        if (same_site == SameSite::NOT_SET) {
            _same_site.reset();
        } else {
            _same_site = same_site;
        }
        return *this;
    }

    /**
     * @brief Convert cookie to a Set-Cookie header value (name=value plus attributes).
     * @return The serialized Set-Cookie value, RFC 6265 compliant.
     * @throws std::runtime_error If the name, value, Domain, or Path contains
     *         characters that are invalid for the Set-Cookie syntax.
     * @note Definition is in `cookie.cpp`.
     */
    [[nodiscard]] std::string to_header() const;

    /**
     * @brief Serialize the cookie as a Cookie-header pair (name=value, no attributes).
     * @return The "name=value" string.
     * @note Definition is in `cookie.cpp`.
     */
    [[nodiscard]] std::string serialize() const;
};

class Request; // declared here: cl takes the friend below for qb::Request, a template, where its header is read first

/**
 * @brief Container for managing multiple cookies
 *
 * Provides a convenient interface for storing and accessing multiple cookies,
 * with case-insensitive cookie name lookup.
 */
class CookieJar {
private:
    qb::icase_unordered_map<Cookie> _cookies;

    friend class Request; // its parse_cookie_header() reads the lines
    /// Adds the pairs of one line of a request's `Cookie` header, as parse_cookies() reads them and folds their names. A name the
    /// jar has keeps its value: the first one wins, in a line and over the lines read before it.
    void add_line(std::string_view line);

public:
    /**
     * @brief Default constructor
     */
    CookieJar() = default;

    /**
     * @brief Add or replace a cookie
     * @param cookie Cookie to add
     */
    void
    add(const Cookie &cookie) {
        _cookies[cookie.name()] = cookie;
    }

    /**
     * @brief Add or replace a cookie
     * @param cookie Cookie to add
     */
    void
    add(Cookie &&cookie) {
        _cookies[cookie.name()] = std::move(cookie);
    }

    /**
     * @brief Create and add a new cookie, replacing any existing one with the same name.
     * @param name  Cookie name. Used as the (case-insensitive) jar key.
     * @param value Cookie value.
     * @return Reference to the stored cookie (newly inserted or replaced in place).
     * @note Definition is in `cookie.cpp`.
     */
    Cookie &add(std::string name, std::string value);

    /**
     * @brief Remove a cookie
     * @param name Cookie name
     * @return true if cookie was found and removed
     */
    bool
    remove(const std::string &name) {
        return _cookies.erase(name) > 0;
    }

    /**
     * @brief Clear all cookies
     */
    void
    clear() {
        _cookies.clear();
    }

    /**
     * @brief Get a cookie by name
     * @param name Cookie name
     * @return Pointer to cookie or nullptr if not found
     */
    [[nodiscard]] const Cookie *
    get(const std::string &name) const {
        auto it = _cookies.find(name);
        if (it != _cookies.end()) {
            return &it->second;
        }
        return nullptr;
    }

    /**
     * @brief Get a cookie by name
     * @param name Cookie name
     * @return Pointer to cookie or nullptr if not found
     */
    [[nodiscard]] Cookie *
    get(const std::string &name) {
        auto it = _cookies.find(name);
        if (it != _cookies.end()) {
            return &it->second;
        }
        return nullptr;
    }

    /**
     * @brief Check if cookie exists
     * @param name Cookie name
     * @return true if cookie exists
     */
    [[nodiscard]] bool
    has(const std::string &name) const {
        return _cookies.find(name) != _cookies.end();
    }

    /**
     * @brief Get all cookies
     * @return Map of all cookies
     */
    [[nodiscard]] const qb::icase_unordered_map<Cookie> &
    all() const {
        return _cookies;
    }

    /**
     * @brief Get number of cookies
     */
    [[nodiscard]] size_t
    size() const noexcept {
        return _cookies.size();
    }

    /**
     * @brief Check if jar is empty
     */
    [[nodiscard]] bool
    empty() const noexcept {
        return _cookies.empty();
    }
};

/**
 * @brief Parse cookies from a header
 * @param ptr Header data pointer
 * @param len Header data length
 * @param set_cookie_header true if parsing Set-Cookie header
 * @return Map of cookie names to values
 *
 * Parses HTTP Cookie or Set-Cookie headers according to RFC 6265,
 * extracting cookie names and values while handling quoted values
 * and special characters.
 *
 * For Cookie headers, it parses formats like:
 * "name1=value1; name2=value2"
 *
 * For Set-Cookie headers, it handles formats like:
 * "name=value; Path=/; Domain=example.com; Expires=Wed, 21 Oct 2015 07:28:00 GMT"
 *
 * Cookie attributes (Path, Domain, etc.) are not included in the returned map.
 *
 * A request `Cookie` header (set_cookie_header = false) is read as a browser sends it: split on ';' alone (a ',' or
 * a '"' separates nothing), the whitespace around a name and a value removed, a value wrapped in '"' read without the
 * two quotes (nothing inside unescaped), every other byte kept -- a '"', a '[', a space, a UTF-8 byte. A pair is
 * dropped, the others kept, when it has no '=' (a nameless cookie, which a browser sends as its value alone), when
 * its name is empty or `$`-prefixed, when its name or its value holds a control
 * character other than HTAB, or is over its cap (COOKIE_NAME_MAX, COOKIE_VALUE_MAX): one malformed cookie another
 * host planted costs that cookie. Only a header over `max_cookie_header_size` is refused -- a size several planted
 * cookies near the value cap reach together (a cookie bomb), which then empties the jar.
 *
 * @throws std::runtime_error past `max_cookie_header_size`; for a Set-Cookie header, also on a name or a value over
 *         its cap, a control character, an unterminated quote or anything but whitespace after a quoted value.
 */
[[nodiscard]] qb::icase_unordered_map<std::string> parse_cookies(const char *ptr, size_t len, bool set_cookie_header);

/// The largest `Cookie` header parse_cookies() reads -- 16 KiB, RFC 6265 §6.1 asks for at least 4096 bytes per
/// cookie and 50 cookies -- and the largest a request may carry over all its `Cookie` lines.
inline constexpr std::size_t max_cookie_header_size = 16 * 1024;

/**
 * @brief Parse cookies from a string_view header
 * @param header Header string_view
 * @param set_cookie_header true if parsing Set-Cookie header
 * @return Map of cookie names to values
 *
 * String_view overload of the parse_cookies function, providing a more
 * efficient way to parse cookies without copying the header data.
 */
[[nodiscard]] qb::icase_unordered_map<std::string> parse_cookies(std::string_view header, bool set_cookie_header);

/**
 * @brief The cookies of @p header in the order it lists them, every pair kept (duplicates included) and each name as
 *        it was sent, its case kept.
 * @details parse_cookies() folds them into a case-insensitive map that keeps a name's first value; a reader that
 *          must not take a look-alike for a name -- a `__host-x` for the `__Host-x` a browser protects -- reads these
 *          (`Request::cookie_value_exact()`). Same parser, same drops, same refusals.
 * @throws std::runtime_error As parse_cookies().
 */
[[nodiscard]] std::vector<std::pair<std::string, std::string>> parse_cookie_pairs(std::string_view header, bool set_cookie_header);

/**
 * @brief Parse a Set-Cookie header into a Cookie object
 * @param header Set-Cookie header value
 * @return Cookie object with parsed attributes
 */
[[nodiscard]] std::optional<Cookie> parse_set_cookie(std::string_view header);
} // namespace qb::http
