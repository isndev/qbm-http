/**
 * @file qbm/http/detail/pattern.h
 * @brief The regular expressions a program gives the module, matched against text a peer sent (Huly QB-1284).
 *
 * Internal: behind the validator's `pattern` and `CorsOptions::origin_patterns()`.
 *
 * `std::regex` reads the expression first, so that what a library refuses stays refused with its own words. It does not
 * match: libstdc++ takes some 320 octets of stack for each octet of the text, Microsoft's library gives up where a repeated
 * group nests past a limit of its own, libc++ where a pattern goes back too often, and the three answered differently.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

namespace qb::http::detail {

/// What a pattern says of a text.
enum class pattern_answer : std::uint8_t {
    no,
    yes,
    /// The bound on the work was reached first. A pattern with a back-reference (`\1`) alone can come to that.
    given_up
};

/**
 * @brief An ECMAScript expression, asked whether it matches and nothing more.
 *
 * All the ways through the expression advance together, one octet of the text after the other: the work is at most the
 * length of the text times the size of the expression, and the memory, on the heap past a small expression, depends on
 * the expression alone. Nothing recurses: a match takes under 16 KiB of stack, whatever the text. An expression with a
 * back-reference cannot be read that way; it tries one way after the other, what it goes back to on the heap too, and gives
 * up after a number of steps set by the text's length.
 *
 * The text is octets, as `std::regex` takes it; a class (`\w`, `[:alpha:]`) holds ASCII alone, whatever the locale.
 *
 * Immutable: it may be asked from several threads.
 */
class pattern {
public:
    /**
     * @brief Reads @p source.
     * @throws std::regex_error what `std::regex` throws for it; `error_space` past 100 000 states, libstdc++'s own bound.
     */
    explicit pattern(std::string const &source);

    /// Whether the whole of @p text matches. Throws `std::bad_alloc` alone.
    [[nodiscard]] pattern_answer matches(std::string_view text) const;

    /// Whether some part of @p text matches. Throws `std::bad_alloc` alone.
    [[nodiscard]] pattern_answer found_in(std::string_view text) const;

    struct program;

private:
    std::shared_ptr<program const> _program;
};

} // namespace qb::http::detail
