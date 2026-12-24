/**
 * @file qbm/http/validation/rule.cpp
 * @brief Implementation of the Rule class.
 *
 * This file contains the implementation of the Rule class,
 * which is used to validate HTTP requests according to the rules defined
 * in the RequestValidator.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include "./rule.h"
#include <algorithm>
#include <bit>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <functional>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <qb/system/container/unordered_set.h>
#include <qb/utility/branch_hints.h>
#include "./schema_validator.h"

#if defined(__SSE2__) || defined(_M_X64) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2)
#include <emmintrin.h>
#define QB_HTTP_PATTERN_SEARCH_SSE2 1
#else
#define QB_HTTP_PATTERN_SEARCH_SSE2 0
#endif

namespace qb::http::validation {
namespace {

std::optional<std::size_t>
utf8_code_point_count(std::string_view text) noexcept {
    std::size_t count = 0;
    for (std::size_t i = 0; i < text.size();) {
        const auto first = static_cast<unsigned char>(text[i]);
        if (first < 0x80u) {
            // ASCII blocks count one code point per byte. memcpy permits
            // unaligned loads on every supported architecture without aliasing UB.
            constexpr std::uint64_t kHighBits = 0x8080808080808080ull;
            while (text.size() - i >= 4 * sizeof(std::uint64_t)) {
                std::uint64_t words[4];
                std::memcpy(words, text.data() + i, sizeof(words));
                if (((words[0] | words[1] | words[2] | words[3]) & kHighBits) != 0)
                    break;
                i += sizeof(words);
                count += sizeof(words);
            }
            while (text.size() - i >= sizeof(std::uint64_t)) {
                std::uint64_t bytes;
                std::memcpy(&bytes, text.data() + i, sizeof(bytes));
                if ((bytes & kHighBits) != 0)
                    break;
                i += sizeof(bytes);
                count += sizeof(bytes);
            }
            while (i < text.size() && static_cast<unsigned char>(text[i]) < 0x80u) {
                ++i;
                ++count;
            }
            continue;
        }

        if constexpr (std::endian::native == std::endian::little) {
            if (first >= 0xc2u && first <= 0xdfu) {
                // A word holds four two-byte scalars: C2-DF at even offsets,
                // 80-BF at odd offsets. Test every lead's low bits too, so
                // overlong C0/C1 cannot slip in at a later block boundary.
                const auto invalid_pair_bits = [](std::uint64_t pairs) noexcept {
                    constexpr std::uint64_t kPairMask     = 0xc0e0c0e0c0e0c0e0ull;
                    constexpr std::uint64_t kPairPattern  = 0x80c080c080c080c0ull;
                    constexpr std::uint64_t kLeadLowBits  = 0x001e001e001e001eull;
                    constexpr std::uint64_t kLaneOnes     = 0x0001000100010001ull;
                    constexpr std::uint64_t kLaneHighBits = 0x8000800080008000ull;
                    const auto              low_bits      = pairs & kLeadLowBits;
                    // Each lane is zero (C0/C1) or even >= 2. Subtracting one,
                    // including a borrow from a zero lane, never flags a valid lane.
                    return ((pairs ^ kPairPattern) & kPairMask) | ((low_bits - kLaneOnes) & kLaneHighBits);
                };
                const auto start = i;
                while (text.size() - i >= 4 * sizeof(std::uint64_t)) {
                    std::uint64_t blocks[4];
                    std::memcpy(blocks, text.data() + i, sizeof(blocks));
                    if ((invalid_pair_bits(blocks[0]) | invalid_pair_bits(blocks[1]) | invalid_pair_bits(blocks[2])
                         | invalid_pair_bits(blocks[3]))
                        != 0)
                        break;
                    i += sizeof(blocks);
                    count += 16;
                }
                while (text.size() - i >= sizeof(std::uint64_t)) {
                    std::uint64_t pairs;
                    std::memcpy(&pairs, text.data() + i, sizeof(pairs));
                    if (invalid_pair_bits(pairs) != 0)
                        break;
                    i += sizeof(pairs);
                    count += 4;
                }
                if (i != start)
                    continue;
            }
        }

        std::size_t width = 0;
        if (first >= 0xc2u && first <= 0xdfu)
            width = 2;
        else if (first >= 0xe0u && first <= 0xefu)
            width = 3;
        else if (first >= 0xf0u && first <= 0xf4u)
            width = 4;
        else
            return std::nullopt;
        if (width > text.size() - i)
            return std::nullopt;

        const auto second = static_cast<unsigned char>(text[i + 1]);
        if ((second & 0xc0u) != 0x80u || (first == 0xe0u && second < 0xa0u) || (first == 0xedu && second > 0x9fu)
            || (first == 0xf0u && second < 0x90u) || (first == 0xf4u && second > 0x8fu))
            return std::nullopt;
        for (std::size_t j = 2; j < width; ++j)
            if ((static_cast<unsigned char>(text[i + j]) & 0xc0u) != 0x80u)
                return std::nullopt;
        i += width;
        ++count;
    }
    return count;
}

// Cached schema pairs share the count, while keeping both keyword diagnostics.
class LengthRangeRule final : public IRule {
    std::size_t _min_length;
    std::size_t _max_length;

public:
    LengthRangeRule(std::size_t min_length, std::size_t max_length)
        : _min_length(min_length)
        , _max_length(max_length) {}

    bool
    validate(const qb::json &value, const std::string &field_path, Result &result) const override {
        const bool  is_string = value.is_string();
        std::size_t length;
        if (is_string) {
            const auto count = utf8_code_point_count(value.get_ref<const std::string &>());
            if (!count) [[unlikely]] {
                result.add_error(field_path, "minLength", "String is not valid UTF-8.", std::nullopt);
                result.add_error(field_path, "maxLength", "String is not valid UTF-8.", std::nullopt);
                return false;
            }
            length = *count;
        } else if (value.is_array()) {
            length = value.size();
        } else {
            return true;
        }

        bool valid = true;
        if (length < _min_length) [[unlikely]] {
            result.add_error(field_path, "minLength",
                             (is_string ? "String too short. Minimum length is " : "Array too short. Minimum items is ")
                                 + std::to_string(_min_length) + ".",
                             std::make_optional(value));
            valid = false;
        }
        if (length > _max_length) [[unlikely]] {
            result.add_error(field_path, "maxLength",
                             (is_string ? "String too long. Maximum length is " : "Array too long. Maximum items is ")
                                 + std::to_string(_max_length) + ".",
                             std::make_optional(value));
            valid = false;
        }
        return valid;
    }

    std::string
    rule_name() const override {
        return "lengthRange";
    }
};

template <typename T>
int
compare_same_kind(T lhs, T rhs) noexcept {
    return static_cast<int>(lhs > rhs) - static_cast<int>(lhs < rhs);
}

std::optional<int>
compare_signed_to_double(std::int64_t lhs, double rhs) noexcept {
    if (std::isnan(rhs))
        return std::nullopt;
    constexpr double kTwoTo63 = 0x1p63;
    if (rhs < -kTwoTo63)
        return 1;
    if (rhs >= kTwoTo63)
        return -1;
    const double whole    = std::trunc(rhs);
    const auto   integral = static_cast<std::int64_t>(whole);
    if (lhs != integral)
        return compare_same_kind(lhs, integral);
    return compare_same_kind(whole, rhs);
}

std::optional<int>
compare_unsigned_to_double(std::uint64_t lhs, double rhs) noexcept {
    if (std::isnan(rhs))
        return std::nullopt;
    constexpr double kTwoTo64 = 0x1p64;
    if (rhs < 0.0)
        return 1;
    if (rhs >= kTwoTo64)
        return -1;
    const double whole    = std::trunc(rhs);
    const auto   integral = static_cast<std::uint64_t>(whole);
    if (lhs != integral)
        return compare_same_kind(lhs, integral);
    return compare_same_kind(whole, rhs);
}

// The JSON operand is numeric at every call site. A typed bound removes its
// repeated JSON dispatch and keeps arithmetic getters out of the comparison.
template <typename Number>
std::optional<int>
compare_number_to_bound(const qb::json &value, Number bound) noexcept {
    if (const auto *number = value.get_ptr<const qb::json::number_unsigned_t *>()) {
        if constexpr (std::same_as<Number, qb::json::number_unsigned_t>) {
            return compare_same_kind(*number, bound);
        } else if constexpr (std::same_as<Number, qb::json::number_integer_t>) {
            return bound < 0 ? 1 : compare_same_kind(*number, static_cast<std::uint64_t>(bound));
        } else {
            return compare_unsigned_to_double(*number, bound);
        }
    }
    if (const auto *number = value.get_ptr<const qb::json::number_integer_t *>()) {
        if constexpr (std::same_as<Number, qb::json::number_unsigned_t>) {
            return *number < 0 ? -1 : compare_same_kind(static_cast<std::uint64_t>(*number), bound);
        } else if constexpr (std::same_as<Number, qb::json::number_integer_t>) {
            return compare_same_kind(*number, bound);
        } else {
            return compare_signed_to_double(*number, bound);
        }
    }
    const auto number = *value.get_ptr<const qb::json::number_float_t *>();
    if constexpr (std::same_as<Number, qb::json::number_unsigned_t>) {
        const auto order = compare_unsigned_to_double(bound, number);
        return order ? std::optional<int>(-*order) : std::nullopt;
    } else if constexpr (std::same_as<Number, qb::json::number_integer_t>) {
        const auto order = compare_signed_to_double(bound, number);
        return order ? std::optional<int>(-*order) : std::nullopt;
    } else {
        if (std::isnan(number) || std::isnan(bound))
            return std::nullopt;
        return compare_same_kind(number, bound);
    }
}

std::optional<int>
compare_numbers(const qb::json &lhs, const qb::json &rhs) noexcept {
    if (const auto *number = rhs.get_ptr<const qb::json::number_unsigned_t *>())
        return compare_number_to_bound(lhs, *number);
    if (const auto *number = rhs.get_ptr<const qb::json::number_integer_t *>())
        return compare_number_to_bound(lhs, *number);
    return compare_number_to_bound(lhs, *rhs.get_ptr<const qb::json::number_float_t *>());
}

template <bool Minimum>
bool
numeric_bound_satisfied(std::optional<int> order, bool exclusive) noexcept {
    if (!order)
        return false;
    if constexpr (Minimum)
        return exclusive ? *order > 0 : *order >= 0;
    else
        return exclusive ? *order < 0 : *order <= 0;
}

template <bool Minimum>
const char *
numeric_bound_name(bool exclusive) noexcept {
    if constexpr (Minimum)
        return exclusive ? "exclusiveMinimum" : "minimum";
    else
        return exclusive ? "exclusiveMaximum" : "maximum";
}

QB_NOINLINE QB_COLD bool
report_nonfinite_bound(const std::string &rule_name, const std::string &field_path, Result &result) {
    result.add_error(field_path, rule_name, "Numeric bound must be finite.", std::nullopt);
    return false;
}

template <bool Minimum, typename Bound>
QB_NOINLINE QB_COLD bool
report_numeric_bound_failure(const Bound &bound, bool exclusive, const std::string &rule_name, const qb::json &value,
                             const std::string &field_path, Result &result) {
    const char *relation;
    if constexpr (Minimum)
        relation = exclusive ? "Value must be greater than " : "Value must be greater than or equal to ";
    else
        relation = exclusive ? "Value must be less than " : "Value must be less than or equal to ";
    std::string bound_text;
    if constexpr (std::same_as<Bound, qb::json>)
        bound_text = bound.dump();
    else
        bound_text = qb::json(bound).dump();
    result.add_error(field_path, rule_name, std::string(relation) + bound_text + ".", std::make_optional(value));
    return false;
}

template <typename Number>
bool
numeric_bound_finite(Number bound) noexcept {
    if constexpr (std::floating_point<Number>)
        return std::isfinite(bound);
    else
        return true;
}

// Only the private schema cache owns these specializations. Public numeric
// rules retain their JSON storage and layout, including inline copy/destruction.
template <typename Number, bool Minimum>
class NumericBoundRule final : public IRule {
    const Number _bound;
    const bool   _exclusive;
    const bool   _finite;

public:
    NumericBoundRule(Number bound, bool exclusive)
        : _bound(bound)
        , _exclusive(exclusive)
        , _finite(numeric_bound_finite(bound)) {}

    bool
    validate(const qb::json &value, const std::string &field_path, Result &result) const override {
        if constexpr (std::floating_point<Number>) {
            if (!_finite) [[unlikely]]
                return report_nonfinite_bound(rule_name(), field_path, result);
        }
        if (!value.is_number())
            return true;
        const auto order = compare_number_to_bound(value, _bound);
        if (!numeric_bound_satisfied<Minimum>(order, _exclusive)) [[unlikely]]
            return report_numeric_bound_failure<Minimum>(_bound, _exclusive, rule_name(), value, field_path, result);
        return true;
    }

    std::string
    rule_name() const override {
        return numeric_bound_name<Minimum>(_exclusive);
    }
};

template <typename Number>
std::shared_ptr<IRule>
make_typed_numeric_bound_rule(Number bound, bool exclusive, bool minimum) {
    if (minimum)
        return std::make_shared<NumericBoundRule<Number, true>>(bound, exclusive);
    return std::make_shared<NumericBoundRule<Number, false>>(bound, exclusive);
}

bool
equal_json_values(const qb::json &lhs, const qb::json &rhs) {
    if (lhs.is_number() && rhs.is_number()) {
        const auto order = compare_numbers(lhs, rhs);
        if (order)
            return *order == 0;
        // NaN is outside JSON, but programmatic qb::json values must still
        // give the hash table a reflexive equality relation.
        return lhs.is_number_float() && rhs.is_number_float() && std::isnan(*lhs.get_ptr<const qb::json::number_float_t *>())
               && std::isnan(*rhs.get_ptr<const qb::json::number_float_t *>());
    }
    if (lhs.type() != rhs.type())
        return false;
    if (lhs.is_array()) {
        if (lhs.size() != rhs.size())
            return false;
        for (std::size_t i = 0; i < lhs.size(); ++i)
            if (!equal_json_values(lhs[i], rhs[i]))
                return false;
        return true;
    }
    if (lhs.is_object()) {
        if (lhs.size() != rhs.size())
            return false;
        auto left  = lhs.begin();
        auto right = rhs.begin();
        for (; left != lhs.end(); ++left, ++right)
            if (left.key() != right.key() || !equal_json_values(left.value(), right.value()))
                return false;
        return true;
    }
    return lhs == rhs;
}

std::size_t
combine_hash(std::size_t seed, std::size_t value) noexcept {
    return seed ^ (value + 0x9e3779b9u + (seed << 6u) + (seed >> 2u));
}

std::size_t
hash_number(const qb::json &value) noexcept {
    constexpr std::size_t kNumberTag = 0x4e554d42u;
    if (value.is_number_unsigned())
        return combine_hash(kNumberTag, std::hash<std::uint64_t>{}(*value.get_ptr<const qb::json::number_unsigned_t *>()));
    if (value.is_number_integer()) {
        const auto signed_value = *value.get_ptr<const qb::json::number_integer_t *>();
        if (signed_value >= 0)
            return combine_hash(kNumberTag, std::hash<std::uint64_t>{}(static_cast<std::uint64_t>(signed_value)));
        return combine_hash(kNumberTag, std::hash<std::int64_t>{}(signed_value));
    }
    const auto number = *value.get_ptr<const qb::json::number_float_t *>();
    if (std::isnan(number))
        return combine_hash(kNumberTag ^ 0x464c4f41u, 0x4e414e00u);
    if (number == 0.0)
        return combine_hash(kNumberTag, std::hash<std::uint64_t>{}(0));
    if (std::isfinite(number) && std::trunc(number) == number) {
        if (number >= 0.0 && number < 0x1p64)
            return combine_hash(kNumberTag, std::hash<std::uint64_t>{}(static_cast<std::uint64_t>(number)));
        if (number < 0.0 && number >= -0x1p63)
            return combine_hash(kNumberTag, std::hash<std::int64_t>{}(static_cast<std::int64_t>(number)));
    }
    return combine_hash(kNumberTag ^ 0x464c4f41u, std::hash<double>{}(number));
}

std::size_t
hash_json_value(const qb::json &value) {
    if (value.is_number())
        return hash_number(value);
    std::size_t seed = static_cast<std::size_t>(value.type());
    if (value.is_array()) {
        seed = combine_hash(seed, value.size());
        for (const auto &item : value)
            seed = combine_hash(seed, hash_json_value(item));
    } else if (value.is_object()) {
        seed = combine_hash(seed, value.size());
        for (auto const &[key, item] : value.items()) {
            seed = combine_hash(seed, std::hash<std::string>{}(key));
            seed = combine_hash(seed, hash_json_value(item));
        }
    } else if (value.is_string()) {
        seed = combine_hash(seed, std::hash<std::string>{}(value.get_ref<const std::string &>()));
    } else if (value.is_boolean()) {
        seed = combine_hash(seed, std::hash<bool>{}(value.get<bool>()));
    } else {
        seed = combine_hash(seed, std::hash<qb::json>{}(value));
    }
    return seed;
}

struct JsonPointerHash {
    std::size_t
    operator()(const qb::json *value) const {
        return hash_json_value(*value);
    }
};

struct JsonPointerEqual {
    bool
    operator()(const qb::json *lhs, const qb::json *rhs) const {
        return equal_json_values(*lhs, *rhs);
    }
};

} // namespace

std::shared_ptr<IRule>
SchemaValidator::make_length_range_rule(std::size_t min_length, std::size_t max_length) {
    return std::make_shared<LengthRangeRule>(min_length, max_length);
}

std::shared_ptr<IRule>
SchemaValidator::make_numeric_bound_rule(const qb::json &bound, bool exclusive, bool minimum) {
    if (const auto *number = bound.get_ptr<const qb::json::number_unsigned_t *>())
        return make_typed_numeric_bound_rule(*number, exclusive, minimum);
    if (const auto *number = bound.get_ptr<const qb::json::number_integer_t *>())
        return make_typed_numeric_bound_rule(*number, exclusive, minimum);
    if (const auto *number = bound.get_ptr<const qb::json::number_float_t *>())
        return make_typed_numeric_bound_rule(*number, exclusive, minimum);
    throw std::invalid_argument(minimum ? "MinimumRule requires a numeric bound." : "MaximumRule requires a numeric bound.");
}

std::string
TypeRule::data_type_to_string(DataType dt) noexcept {
    switch (dt) {
        case DataType::STRING:
            return "string";
        case DataType::INTEGER:
            return "integer";
        case DataType::NUMBER:
            return "number";
        case DataType::BOOLEAN:
            return "boolean";
        case DataType::OBJECT:
            return "object";
        case DataType::ARRAY:
            return "array";
        case DataType::NUL:
            return "null";
        case DataType::ANY:
            return "any";
        default:
            return "unknown";
    }
}

TypeRule::TypeRule(DataType expected_type)
    : _expected_type(expected_type) {
    _type_name_str = data_type_to_string(expected_type);
}

bool
TypeRule::validate(const qb::json &value, const std::string &field_path, Result &result) const {
    bool valid = false;
    switch (_expected_type) {
        case DataType::STRING:
            valid = value.is_string();
            break;
        case DataType::INTEGER:
            valid = value.is_number_integer();
            break;
        case DataType::NUMBER:
            valid = value.is_number();
            break;
        case DataType::BOOLEAN:
            valid = value.is_boolean();
            break;
        case DataType::OBJECT:
            valid = value.is_object();
            break;
        case DataType::ARRAY:
            valid = value.is_array();
            break;
        case DataType::NUL:
            valid = value.is_null();
            break;
        case DataType::ANY:
            valid = true;
            break;
    }
    if (!valid) {
        result.add_error(field_path, rule_name(), "Invalid type. Expected " + _type_name_str + ".", std::make_optional(value));
    }
    return valid;
}

bool
RequiredRule::validate(const qb::json &value, const std::string &field_path, Result &result) const {
    (void) value;
    (void) field_path;
    (void) result;
    // This rule's logic is handled by SchemaValidator::validate_required_keyword for schema validation contexts.
    // For ParameterValidator, presence is checked before rule application.
    // Thus, if this validate method is called, the value is considered present for the rule itself to pass.
    return true;
}

bool
MinLengthRule::validate(const qb::json &value, const std::string &field_path, Result &result) const {
    if (value.is_string()) {
        const auto length = utf8_code_point_count(value.get_ref<const std::string &>());
        if (!length) {
            result.add_error(field_path, rule_name(), "String is not valid UTF-8.", std::nullopt);
            return false;
        }
        if (*length < _min_length) {
            result.add_error(field_path, rule_name(), "String too short. Minimum length is " + std::to_string(_min_length) + ".",
                             std::make_optional(value));
            return false;
        }
    } else if (value.is_array()) {
        // Apply to arrays as well (minItems is preferred for arrays by JSON Schema spec)
        if (value.size() < _min_length) {
            result.add_error(field_path, rule_name(), "Array too short. Minimum items is " + std::to_string(_min_length) + ".",
                             std::make_optional(value));
            return false;
        }
    }
    // If not string or array, this rule doesn't apply / passes by default.
    return true;
}

bool
MaxLengthRule::validate(const qb::json &value, const std::string &field_path, Result &result) const {
    if (value.is_string()) {
        const auto length = utf8_code_point_count(value.get_ref<const std::string &>());
        if (!length) {
            result.add_error(field_path, rule_name(), "String is not valid UTF-8.", std::nullopt);
            return false;
        }
        if (*length > _max_length) {
            result.add_error(field_path, rule_name(), "String too long. Maximum length is " + std::to_string(_max_length) + ".",
                             std::make_optional(value));
            return false;
        }
    } else if (value.is_array()) {
        // Apply to arrays as well (maxItems is preferred for arrays by JSON Schema spec)
        if (value.size() > _max_length) {
            result.add_error(field_path, rule_name(), "Array too long. Maximum items is " + std::to_string(_max_length) + ".",
                             std::make_optional(value));
            return false;
        }
    }
    // If not string or array, this rule doesn't apply / passes by default.
    return true;
}

// Security: Maximum string length for regex validation. Two distinct DoS vectors:
//  1. Catastrophic backtracking (classic ReDoS) — bounded by capping the input.
//  2. Stack exhaustion — libstdc++'s std::regex executor is RECURSIVE (it descends one
//     frame per matched character for a repeat like `.*`/`+`), so a long input against
//     an otherwise benign pattern overflows the stack and crashes the process. Measured
//     on libstdc++ (clang-19, aarch64, default 8 MB stack): `^.*$` overflows above ~4 KiB
//     of input under ASan, and a release build crashes well before the old 256 KiB cap —
//     i.e. 256 KiB was never actually safe here. Cap at 2 KiB: comfortably under the
//     measured limit (and below it again for more-recursive patterns / smaller
//     worker-thread stacks), yet far larger than any realistic pattern-validated field
//     (emails, usernames, UUIDs, tokens). macOS libc++ does not recurse this way, which
//     is why the crash only surfaced on Linux.
constexpr std::size_t MAX_REGEX_INPUT_LENGTH = 2 * 1024; // 2 KiB
// Align with cors_security_limits::MAX_REGEX_PATTERN_LENGTH — huge patterns are rarely
// legitimate JSON Schema and are expensive to compile in libstdc++.
constexpr std::size_t MAX_REGEX_PATTERN_LENGTH = 1024;

namespace {

std::regex
compile_pattern(const std::string &pattern) {
    if (pattern.length() > MAX_REGEX_PATTERN_LENGTH) {
        throw std::invalid_argument("JSON Schema pattern exceeds maximum length (" + std::to_string(MAX_REGEX_PATTERN_LENGTH)
                                    + " chars); shorten the pattern or split validation.");
    }
    try {
        return std::regex(pattern, std::regex_constants::ECMAScript | std::regex_constants::optimize);
    } catch (const std::regex_error &e) {
        // It's crucial that schema authors provide valid regex. This throw prevents using an invalid rule.
        throw std::invalid_argument("Invalid regex pattern in schema: '" + pattern + "'. Error: " + e.what());
    }
}

// A whole positive ASCII class, optionally repeated with +, has a boolean
// search match iff one input byte belongs to it. The regex is still compiled
// first; anything outside this small grammar keeps the regex engine. In
// particular, no escapes, negation, nested/collating classes or suffixes are
// interpreted here. compile_pattern enables neither icase nor collate.
class ByteClassSearch {
    std::uint64_t _members[2]{};
    unsigned char _first      = 127;
    unsigned char _last       = 0;
    bool          _enabled    = false;
    bool          _contiguous = false;

    static bool
    plain(unsigned char c) noexcept {
        return c < 128 && c != '[' && c != ']' && c != '\\' && c != '^' && c != '-';
    }

public:
    explicit ByteClassSearch(std::string_view pattern) noexcept {
        if (!pattern.empty() && pattern.back() == '+')
            pattern.remove_suffix(1);
        if (pattern.size() < 3 || pattern.front() != '[' || pattern.back() != ']')
            return;
        const auto end = pattern.size() - 1;
        for (std::size_t i = 1; i < end;) {
            const auto first = static_cast<unsigned char>(pattern[i++]);
            if (!plain(first))
                return;
            auto last = first;
            if (i < end && pattern[i] == '-') {
                if (++i == end)
                    return;
                last = static_cast<unsigned char>(pattern[i++]);
                if (!plain(last) || last < first)
                    return;
            }
            for (unsigned c = first; c <= last; ++c)
                _members[c / 64] |= std::uint64_t{1} << (c % 64);
            _first = std::min(_first, first);
            _last  = std::max(_last, last);
        }
        _contiguous = std::popcount(_members[0]) + std::popcount(_members[1]) == _last - _first + 1;
        _enabled    = true;
    }

    bool
    enabled() const noexcept {
        return _enabled;
    }

    bool
    matches(std::string_view value) const noexcept {
        if (_contiguous) {
            const char *p = value.data();
            std::size_t n = value.size();
#if QB_HTTP_PATTERN_SEARCH_SSE2
            if (n >= 16) {
                const __m128i first    = _mm_set1_epi8(static_cast<char>(_first));
                const __m128i last     = _mm_set1_epi8(static_cast<char>(_last));
                const auto    contains = [&](const char *at) noexcept {
                    const __m128i bytes = _mm_loadu_si128(reinterpret_cast<const __m128i *>(at));
                    const __m128i above = _mm_cmpeq_epi8(_mm_max_epu8(bytes, first), bytes);
                    const __m128i below = _mm_cmpeq_epi8(_mm_min_epu8(bytes, last), bytes);
                    return _mm_movemask_epi8(_mm_and_si128(above, below)) != 0;
                };
                for (; n > 16; p += 16, n -= 16)
                    if (contains(p))
                        return true;
                // Overlap the last block, wholly inside the input; no padding read.
                return contains(p + n - 16);
            }
#endif
            for (std::size_t i = 0; i < n; ++i) {
                const auto c = static_cast<unsigned char>(p[i]);
                if (c >= _first && c <= _last)
                    return true;
            }
            return false;
        }
        for (unsigned char c : value)
            if (c < 128 && (_members[c / 64] & (std::uint64_t{1} << (c % 64))))
                return true;
        return false;
    }
};

template <bool Search>
bool
validate_pattern(const IRule &rule, const std::string &pattern, const std::regex &regex, const qb::json &value, const std::string &field_path,
                 Result &result, std::regex_constants::match_flag_type flags = std::regex_constants::match_default,
                 const ByteClassSearch *byte_search = nullptr) {
    if (!value.is_string()) {
        return true; // Pattern rule only applies to strings.
    }
    const auto &str_val = value.get_ref<const std::string &>();

    // Security: ReDoS protection - limit input size for regex matching
    // Pathological regex patterns can cause exponential time complexity
    if (str_val.length() > MAX_REGEX_INPUT_LENGTH) {
        result.add_error(field_path, rule.rule_name(),
                         "String exceeds maximum length for pattern validation (" + std::to_string(MAX_REGEX_INPUT_LENGTH)
                             + " chars). "
                               "This limit protects against ReDoS attacks.",
                         std::make_optional(value));
        return false;
    }

    // Both regex operations can THROW std::regex_error at match time — on libc++ its
    // catastrophic-backtracking guard throws "complexity exceeded" (libstdc++ has no such
    // guard, but the MAX_REGEX_INPUT_LENGTH cap above bounds its backtracking), and Microsoft's
    // library throws error_stack where a repeated group nests deeper than a limit of its own, a
    // plain pattern on a valid value included. The value is then refused unjudged, and the error
    // says so: told as a mismatch, it would send its author looking for a fault it has not. This is
    // reached from the body-schema path (SchemaValidator::apply_primitive_rules), which has
    // NO try/catch up to ValidationMiddleware and the noexcept I/O boundary — an uncaught
    // regex_error would cross it. Treat an engine failure as a validation failure.
    try {
        const bool matches = [&] {
            if constexpr (Search) {
                if (byte_search && byte_search->enabled())
                    return byte_search->matches(str_val);
                return std::regex_search(str_val, regex, flags);
            } else
                return std::regex_match(str_val, regex);
        }();
        if (!matches) {
            result.add_error(field_path, rule.rule_name(), "String does not match pattern: " + pattern, std::make_optional(value));
            return false;
        }
    } catch (const std::regex_error &e) {
        result.add_error(field_path, rule.rule_name(),
                         e.code() == std::regex_constants::error_stack
                             ? "Pattern could not be evaluated on a value this long (regex recursion limit exceeded)."
                             : "Pattern could not be evaluated (regex complexity limit exceeded).",
                         std::make_optional(value));
        return false;
    }
    return true;
}

// JSON Schema does not implicitly anchor its pattern keyword. Keep this rule
// private to the cached schema rules so PatternRule retains its full-match API.
class PatternSearchRule final : public IRule {
    std::string                           _pattern;
    std::regex                            _regex;
    std::regex_constants::match_flag_type _flags;
    ByteClassSearch                       _byte_search;

public:
    explicit PatternSearchRule(std::string pattern)
        : _pattern(std::move(pattern))
        , _regex(compile_pattern(_pattern))
        // ECMAScript without multiline: a leading ^ requires the original start.
        // Any alternation conservatively keeps the general search: ^a|b can
        // match b elsewhere. Even escaped/class-contained bars take that fallback.
        , _flags(!_pattern.empty() && _pattern.front() == '^' && _pattern.find('|') == std::string::npos
                     ? std::regex_constants::match_continuous
                     : std::regex_constants::match_default)
        , _byte_search(_pattern) {}

    bool
    validate(const qb::json &value, const std::string &field_path, Result &result) const override {
        return validate_pattern<true>(*this, _pattern, _regex, value, field_path, result, _flags, &_byte_search);
    }

    std::string
    rule_name() const override {
        return "pattern";
    }
};

} // namespace

PatternRule::PatternRule(std::string pattern_str)
    : _pattern_str(std::move(pattern_str))
    , _regex(compile_pattern(_pattern_str)) {}

bool
PatternRule::validate(const qb::json &value, const std::string &field_path, Result &result) const {
    return validate_pattern<false>(*this, _pattern_str, _regex, value, field_path, result);
}

std::shared_ptr<IRule>
SchemaValidator::make_pattern_search_rule(std::string pattern) {
    return std::make_shared<PatternSearchRule>(std::move(pattern));
}

MinimumRule::MinimumRule(double min_val, bool exclusive)
    : MinimumRule(qb::json(min_val), exclusive) {}

MinimumRule::MinimumRule(qb::json min_val, bool exclusive)
    : _minimum(std::move(min_val))
    , _exclusive(exclusive) {
    if (!_minimum.is_number())
        throw std::invalid_argument("MinimumRule requires a numeric bound.");
}

bool
MinimumRule::validate(const qb::json &value, const std::string &field_path, Result &result) const {
    if (const auto *number = _minimum.get_ptr<const qb::json::number_float_t *>(); number && !std::isfinite(*number)) [[unlikely]]
        return report_nonfinite_bound(rule_name(), field_path, result);
    if (!value.is_number())
        return true; // Rule only applies to numbers.
    const auto order = compare_numbers(value, _minimum);
    if (!numeric_bound_satisfied<true>(order, _exclusive)) [[unlikely]]
        return report_numeric_bound_failure<true>(_minimum, _exclusive, rule_name(), value, field_path, result);
    return true;
}

MaximumRule::MaximumRule(double max_val, bool exclusive)
    : MaximumRule(qb::json(max_val), exclusive) {}

MaximumRule::MaximumRule(qb::json max_val, bool exclusive)
    : _maximum(std::move(max_val))
    , _exclusive(exclusive) {
    if (!_maximum.is_number())
        throw std::invalid_argument("MaximumRule requires a numeric bound.");
}

bool
MaximumRule::validate(const qb::json &value, const std::string &field_path, Result &result) const {
    if (const auto *number = _maximum.get_ptr<const qb::json::number_float_t *>(); number && !std::isfinite(*number)) [[unlikely]]
        return report_nonfinite_bound(rule_name(), field_path, result);
    if (!value.is_number())
        return true; // Rule only applies to numbers.
    const auto order = compare_numbers(value, _maximum);
    if (!numeric_bound_satisfied<false>(order, _exclusive)) [[unlikely]]
        return report_numeric_bound_failure<false>(_maximum, _exclusive, rule_name(), value, field_path, result);
    return true;
}

EnumRule::EnumRule(qb::json allowed_values)
    : _allowed_values(std::move(allowed_values)) {
    if (!_allowed_values.is_array()) {
        // This is a schema definition error, not a validation error against data.
        throw std::invalid_argument("EnumRule requires an array of allowed values.");
    }
}

bool
EnumRule::validate(const qb::json &value, const std::string &field_path, Result &result) const {
    bool found = false;
    for (const auto &allowed_val : _allowed_values) {
        if (equal_json_values(value, allowed_val)) {
            found = true;
            break;
        }
    }
    if (!found) {
        result.add_error(field_path, rule_name(), "Value is not one of the allowed enumerated values.", std::make_optional(value));
        return false;
    }
    return true;
}

bool
UniqueItemsRule::validate(const qb::json &value, const std::string &field_path, Result &result) const {
    if (!value.is_array())
        return true; // Rule only applies to arrays.

    qb::unordered_flat_set<const qb::json *, JsonPointerHash, JsonPointerEqual> seen_items;
    for (const auto &item : value) {
        if (!seen_items.insert(&item).second) {
            // .second is false if item was already present
            result.add_error(field_path, rule_name(), "Array items must be unique.", std::make_optional(value));
            // Report error on the whole array value
            return false;
        }
    }
    return true;
}

bool
MinItemsRule::validate(const qb::json &value, const std::string &field_path, Result &result) const {
    if (!value.is_array())
        return true; // Rule only applies to arrays.
    if (value.size() < _min_items) {
        result.add_error(field_path, rule_name(), "Array must contain at least " + std::to_string(_min_items) + " items.",
                         std::make_optional(value));
        return false;
    }
    return true;
}

bool
MaxItemsRule::validate(const qb::json &value, const std::string &field_path, Result &result) const {
    if (!value.is_array())
        return true; // Rule only applies to arrays.
    if (value.size() > _max_items) {
        result.add_error(field_path, rule_name(), "Array must contain at most " + std::to_string(_max_items) + " items.",
                         std::make_optional(value));
        return false;
    }
    return true;
}

bool
MinPropertiesRule::validate(const qb::json &value, const std::string &field_path, Result &result) const {
    if (!value.is_object())
        return true; // Rule only applies to objects.
    if (value.size() < _min_properties) {
        result.add_error(field_path, rule_name(), "Object must have at least " + std::to_string(_min_properties) + " properties.",
                         std::make_optional(value));
        return false;
    }
    return true;
}

bool
MaxPropertiesRule::validate(const qb::json &value, const std::string &field_path, Result &result) const {
    if (!value.is_object())
        return true; // Rule only applies to objects.
    if (value.size() > _max_properties) {
        result.add_error(field_path, rule_name(), "Object must have at most " + std::to_string(_max_properties) + " properties.",
                         std::make_optional(value));
        return false;
    }
    return true;
}

PropertyNamesRule::PropertyNamesRule(const qb::json &name_schema_definition)
    : _name_schema_definition_copy(name_schema_definition) {}

bool
PropertyNamesRule::validate(const qb::json &value, const std::string &field_path, Result &result) const {
    if (!value.is_object())
        return true; // Rule only applies to objects.

    bool            all_names_valid = true;
    SchemaValidator name_validator(_name_schema_definition_copy);

    for (auto const &[prop_name, _] : value.items()) {
        qb::json prop_name_json = prop_name; // Convert property name string to qb::json for validation
        Result   name_val_result;            // Temporary result for this specific property name's validation

        std::string name_specific_error_path =
            field_path.empty() ? std::string("<propertyName:" + prop_name + ">") : field_path + ".<propertyName:" + prop_name + ">";

        if (!name_validator.validate(prop_name_json, name_val_result)) {
            for (const auto &err : name_val_result.errors()) {
                // Prepend the specific property name context to the error path from sub-validation.
                std::string reported_path = name_specific_error_path + (err.field_path.empty() ? "" : ("." + err.field_path));
                result.add_error(reported_path, err.rule_violated, "Property name '" + prop_name + "' failed validation: " + err.message,
                                 std::make_optional(prop_name_json));
            }
            all_names_valid = false;
            // It might be desirable to collect all property name errors, so no `break` here.
        }
    }
    return all_names_valid;
}

ItemsRule::ItemsRule(ItemsRuleLogic logic, std::variant<bool, std::shared_ptr<SchemaValidator>> additional_items_policy)
    : _logic(std::move(logic))
    , _additional_items_policy(std::move(additional_items_policy)) {}

bool
ItemsRule::validate(const qb::json &value, const std::string &field_path, Result &result) const {
    // The actual validation logic for "items" and "additionalItems" is complex and handled within
    // SchemaValidator::validate_items_keyword directly. This rule class primarily serves as a data carrier
    // if we were to use it in a purely rule-driven approach, but SchemaValidator adopts a more direct keyword handling.
    // Thus, this validate method is often bypassed or not directly called for schema validation of items.
    (void) value;
    (void) field_path;
    (void) result;
    return true; // Placeholder, actual logic in SchemaValidator.
}
} // namespace qb::http::validation
