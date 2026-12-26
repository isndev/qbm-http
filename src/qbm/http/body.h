/**
 * @file qbm/http/body.h
 * @brief HTTP message body class
 *
 * This file contains the definition of the `Body` class, which represents
 * the body of an HTTP message. It provides methods for manipulating and
 * accessing the body data.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#pragma once

#include <array>
#include <concepts>
#include <cstring>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

#include <qb/json.h>
#include <qb/string.h>
#include <qb/system/allocator/pipe.h>
#include <qb/utility/build_macros.h>
#ifdef QB_HAS_COMPRESSION
#include <qb/io/compression.h>
#endif

#include "./chunk.h"
#include "./form.h"
#include "./multipart.h"

namespace qb::http {
/**
 * @brief HTTP message body class
 *
 * This class represents the body of an HTTP message, providing methods
 * for manipulating and accessing the body data. It serves as a central
 * component for both requests and responses in the HTTP protocol.
 *
 * Key features:
 * - Efficient storage using a pipe allocator for memory management
 * - Support for various content types including text and binary data
 * - Compression/decompression capabilities (with zlib support)
 * - Conversions between different formats (string, string_view, vectors)
 * - Support for multipart content handling
 * - Streaming capabilities for efficient I/O operations
 *
 * The Body class allows for efficient manipulation of HTTP message content
 * with minimal copying, using move semantics where appropriate for performance.
 */
class Body {
    /// The bytes, in a pipe created at the FIRST write (Huly QB-1216). A default-constructed `qb::allocator::pipe`
    /// allocates 4 KiB up front, and a message whose body stays empty -- every GET, every bodiless response -- paid two of
    /// them a request on the HTTP/2 server (8 KiB of the 12 KiB a request asked for) and kept glibc consolidating its fast
    /// bins on every request. A read of an empty body answers from `empty_pipe()`; a write creates the pipe.
    std::optional<qb::allocator::pipe<char>> _data;

    /// The pipe, created now if the body has none yet: every write goes through here.
    [[nodiscard]] qb::allocator::pipe<char> &
    pipe() {
        if (!_data) [[unlikely]]
            _data.emplace();
        return *_data;
    }

    /// What an empty body reads as: one empty pipe a process, never written, made as the program is loaded.
    [[nodiscard]] static qb::allocator::pipe<char> const &empty_pipe() noexcept;

    /// The body becomes the @p size octets at @p data, which may be octets of its own. Refused its memory, it stays what it
    /// was: what the pipe has no room for is written in another one first (Huly QB-1284).
    void
    store(char const *data, std::size_t const size) {
        if (auto *const held = _data ? &*_data : nullptr; held && size <= held->capacity()) [[likely]] { // g++ 13 reads this form
            held->clear();
            if (size)
                std::memmove(held->allocate_back(size), data, size); // there is room: nothing is asked for
        } else if (size)
            store_aside(data, size);
    }

    /// store() for what the pipe has no room for, or for a body without one.
    void store_aside(char const *data, std::size_t size);

    /// The body becomes what @p write puts in a pipe: after its own octets, which go once all is written. Thrown out of,
    /// the body stays what it was (Huly QB-1284).
    template <typename Write>
    void
    rewrite(Write const &write) {
        auto      &p      = pipe();
        const auto before = p.size();
        try {
            write(p);
        } catch (...) {
            p.free_back(p.size() - before);
            throw;
        }
        p.free_front(before);
    }

public:
    Body() = default;

    ~Body() = default;

    Body(Body &&rhs) noexcept = default;

    /**
     * @brief Copy constructor
     * @param rhs Body to copy from
     *
     * Copies the underlying pipe buffer from @p rhs.
     */
    Body(Body const &rhs);

    Body &operator=(Body &&rhs) noexcept = default;

    /**
     * @brief Copy assignment operator
     * @param rhs Body to copy from
     * @return Reference to this body
     *
     * Copies the underlying pipe buffer from @p rhs. Self-assignment safe. A copy refused its memory throws
     * `std::bad_alloc` and leaves the body as it was, as every assignment below does (Huly QB-1284).
     */
    Body &operator=(Body const &rhs);

private:
    /// @brief True when @p T (after reference removal) is a `char[N]` array type.
    template <typename T>
    static constexpr bool _is_char_array = std::is_array_v<std::remove_reference_t<T>>
                                           && std::is_same_v<std::remove_cv_t<std::remove_all_extents_t<std::remove_reference_t<T>>>, char>;

    /// @brief True when @p T (after reference removal) is a `char *` pointer type.
    template <typename T>
    static constexpr bool _is_char_pointer = std::is_pointer_v<std::remove_reference_t<T>>
                                             && std::is_same_v<std::remove_cv_t<std::remove_pointer_t<std::remove_reference_t<T>>>, char>;

public:
    /**
     * @brief Compile-time predicate: can @p T be safely appended to a
     *        HTTP body via `pipe<char>::operator<<`?
     *
     * The predicate rejects arbitrary pointers / nullptr and arbitrary
     * class types that would otherwise drop into the generic
     * `pipe::put(U const&) { return put(std::to_string(rhs)); }`
     * fallback, which does not compile for most types but silently
     * compiles for arithmetic types (producing `Body(42)` &equiv;
     * `Body("42")`, almost always unintended).
     *
     * Accepted categories:
     *  - byte-like arrays / ranges (`char[N]`, `const char *`,
     *    `std::string`, `std::string_view`, `qb::string<N>`,
     *    `std::vector<char>`, `std::array<char, N>`).
     *  - existing `Body` (copy / move).
     *  - `Chunk` / `Multipart` / `qb::json` (each has a matching
     *    `pipe<char>::put<>` serializer, so they genuinely append).
     *  - arithmetic types (explicitly, so the behaviour remains
     *    predictable: they are stringified).
     *
     * `Form` is deliberately NOT appendable: it has no
     * `pipe<char>::put<Form>` serializer, only `operator=<Form>`.
     * Assign a form wholesale (`body = form`); `body << form` is
     * rejected at this concept gate rather than failing deep inside
     * `pipe::put`.
     */
    template <typename T>
    struct is_body_appendable
        : std::disjunction<std::is_same<std::remove_cvref_t<T>, Body>, std::is_same<std::remove_cvref_t<T>, Chunk>,
                           std::is_same<std::remove_cvref_t<T>, Multipart>, std::is_same<std::remove_cvref_t<T>, qb::json>,
                           std::is_same<std::remove_cvref_t<T>, std::string>, std::is_same<std::remove_cvref_t<T>, std::string_view>,
                           std::is_same<std::remove_cvref_t<T>, std::vector<char>>, std::is_arithmetic<std::remove_cvref_t<T>>,
                           std::bool_constant<_is_char_array<T>>, std::bool_constant<_is_char_pointer<T>>> {};

    /// @brief Convenience value alias for `is_body_appendable<T>::value`.
    template <typename T>
    static constexpr bool is_body_appendable_v = is_body_appendable<T>::value;

    /**
     * @brief Constructor with variadic arguments
     * @param args Arguments to add to the body
     *
     * Disabled for the single-argument `Body` case (so that copy/move
     * constructors are picked) and for any argument that does not
     * satisfy `is_body_appendable`. Previously, any type would compile
     * through `pipe::put` fallback &mdash; `Body(nullptr)` or
     * `Body(std::map<int,int>{})` silently produced ill-formed output.
     */
    template <typename... Args>
    requires(sizeof...(Args) > 0 && !(sizeof...(Args) == 1 && (std::is_same_v<std::remove_cvref_t<Args>, Body> && ...))
             && (is_body_appendable_v<Args> && ...))
    Body(Args &&...args) {
        (pipe() << ... << std::forward<Args>(args));
    }

    /**
     * @brief Append data to the body
     * @param args Data to append
     * @return Reference to this body
     *
     * Same appendability constraint as the variadic constructor.
     */
    template <typename... Args>
    requires(sizeof...(Args) > 0 && !(sizeof...(Args) == 1 && (std::is_same_v<std::remove_cvref_t<Args>, Body> && ...))
             && (is_body_appendable_v<Args> && ...))
    Body &
    operator<<(Args &&...args) {
        (pipe() << ... << std::forward<Args>(args));
        return *this;
    }

    /**
     * @brief Assign data to the body
     * @param rhs Data to assign
     * @return Reference to this body
     */
    template <typename T>
    inline Body &
    operator=(T &rhs) {
        return operator=(static_cast<T const &>(rhs));
    }

    /**
     * @brief Assign data to the body (const reference version)
     * @tparam T Type of data to assign
     * @param rhs Data to assign
     * @return Reference to this body
     *
     * Copies the content of the provided data into the body.
     * This generic template handles any type that can be stored in the body.
     */
    template <typename T>
    Body &operator=(T const &);

    /**
     * @brief Assign data to the body (rvalue reference version)
     * @tparam T Type of data to assign
     * @param rhs Data to move
     * @return Reference to this body
     *
     * A pipe is adopted, and nothing can fail. Any other type is copied, or serialized, into the body's own pipe -- a
     * std::string or a vector given away is left empty --, which may ask for memory: refused, the assignment throws
     * `std::bad_alloc` and the body stays as it was (Huly QB-1284). A qb::json that cannot be serialized leaves it empty.
     */
    template <typename T>
    Body &operator=(T &&) noexcept(std::is_same_v<T, qb::allocator::pipe<char>>);

    /**
     * @brief Assign a C string to the body
     * @param str C string to assign
     * @return Reference to this body
     */
    template <std::size_t N>
    Body &
    operator=(const char (&str)[N]) {
        store(str, N - 1);
        return *this;
    }

    /**
     * @brief Add a chunk to the body
     * @param c Chunk to add
     * @return Reference to this body
     */
    Body &
    add_chunk(Chunk const &c) {
        pipe() << c;
        return *this;
    }

    /**
     * @brief Add a final chunk to the body
     * @return Reference to this body
     */
    Body &
    add_final_chunk() {
        pipe() << Chunk{};
        return *this;
    }

#ifdef QB_HAS_COMPRESSION
    /**
     * @brief Get a compressor for the given encoding
     * @param encoding Compression encoding name (e.g., "gzip", "deflate")
     * @return Unique pointer to a compression provider
     *
     * Creates a compressor based on the specified encoding type.
     * Supported encodings include "gzip" and "deflate".
     * Returns nullptr for unsupported or unknown encodings.
     *
     * This method is only available when the library is compiled
     * with zlib support (when QB_HAS_COMPRESSION is defined).
     */
    static std::unique_ptr<qb::compression::compress_provider> get_compressor_from_header(const std::string &encoding);

    /**
     * @brief Compress the body
     * @param encoding Encoding type
     * @return Compressed size
     *
     * Compresses the body content using the specified encoding algorithm.
     * If the body is empty or encoding is empty, returns the original size.
     *
     * The compression process works as follows:
     * 1. A compressor is created for the specified encoding
     * 2. The original content is compressed into a temporary buffer
     * 3. The original data is replaced with the compressed data
     * 4. The size of the compressed data is returned
     *
     * HTTP/1.1 clients call this for encoded outbound requests; optional compression
     * middleware calls it for responses. Response serialization does not call it.
     */
    std::size_t compress(std::string const &encoding);

    /**
     * @brief Get a decompressor for the given encoding
     * @param encoding Encoding type
     * @return Decompressor provider
     *
     * Creates a decompression provider based on the specified encoding type.
     * Supported encodings include "gzip", "deflate", and others depending
     * on the build configuration.
     *
     * This method is used internally by the uncompress() method to handle
     * Content-Encoding requirements from incoming requests or responses.
     *
     * @throws std::runtime_error if an unsupported encoding is specified
     * @throws std::runtime_error if multiple compression algorithms are specified
     */
    static std::unique_ptr<qb::compression::decompress_provider> get_decompressor_from_header(const std::string &encoding);

    /**
     * @brief Decompress the body
     * @param encoding Encoding type
     * @return Decompressed size
     *
     * Decompresses the body content that was compressed with the specified
     * encoding algorithm. If the body is empty or encoding is empty,
     * returns the original size.
     *
     * The decompression process works as follows:
     * 1. A decompressor is created for the specified encoding
     * 2. The compressed content is decompressed into a temporary buffer
     * 3. The compressed data is replaced with the decompressed data
     * 4. The size of the decompressed data is returned
     *
     * HTTP/1.1 clients call this for encoded inbound responses; optional compression
     * middleware calls it for requests. Other paths must call it explicitly.
     *
     * @throws std::runtime_error if decompression fails or the encoding is unsupported
     * @throws std::length_error past `qb::http::protocol_limits::MAX_BODY_SIZE` (100 MiB)
     */
    std::size_t uncompress(const std::string &encoding);
    /**
     * @brief Decompress the body, to at most @p max_size bytes; 0 = none (Huly QB-1284).
     * @details An HTTP/1.1 client passes its own limit, `set_max_body_size()`.
     * @throws std::length_error past @p max_size; the rest as uncompress(encoding)
     */
    std::size_t uncompress(const std::string &encoding, std::size_t max_size);
#endif

    /**
     * @brief Get the raw data buffer
     * @return Raw data buffer: the body's pipe, or an empty pipe shared by every body that has none yet
     */
    [[nodiscard]] inline qb::allocator::pipe<char> const &
    raw() const noexcept {
        return _data ? *_data : empty_pipe();
    }

    /**
     * @brief Get the raw data buffer (non-const)
     * @return Raw data buffer, created now if the body had none: this accessor is a write. Read a body you do
     *         not write through `size()`, `as<>()` or the const overload (`std::as_const(body).raw()`).
     */
    [[nodiscard]] inline qb::allocator::pipe<char> &
    raw() {
        return pipe();
    }

    /**
     * @brief Get iterator to the beginning of the body
     * @return Begin iterator
     */
    [[nodiscard]] inline auto
    begin() const {
        return raw().begin();
    }

    /**
     * @brief Get iterator to the end of the body
     * @return End iterator
     */
    [[nodiscard]] inline auto
    end() const {
        return raw().end();
    }

    /**
     * @brief Get the size of the body
     * @return Body size
     */
    [[nodiscard]] inline std::size_t
    size() const noexcept {
        return _data ? _data->size() : 0u;
    }

    /**
     * @brief Check if the body is empty
     * @return true if body is empty
     */
    [[nodiscard]] inline bool
    empty() const noexcept {
        return !_data || _data->empty();
    }

private:
    template <typename T>
    struct dependent_false : std::false_type {};

public:
    /**
     * @brief Convert the body to a specific type
     * @tparam T Type to convert to
     * @return Converted value
     *
     * Only the explicitly specialised conversions below are supported
     * (`std::string_view`, `std::string`, `qb::json`, `Multipart`,
     * `Form`). Any other instantiation triggers a compile-time error
     * &mdash; the previous `static_assert("...")` was a silent no-op
     * because a non-empty string literal is always truthy.
     */
    template <typename T>
    [[nodiscard]] T
    as() const {
        static_assert(dependent_false<T>::value, "Body::as<T>() is not implemented for this T. "
                                                 "Supported specialisations: std::string_view, std::string, "
                                                 "qb::json, Multipart, Form.");
        return T{};
    }

    /**
     * @brief Variant of `as<T>()` for untrusted input: a malformed body is no exception.
     * @tparam T One of the `as<T>()` specialisations (qb::json / Multipart / Form / std::string[_view]).
     * @return The converted value, or `std::nullopt` if conversion threw (e.g. malformed JSON /
     *         multipart in an untrusted request body). The string conversions never fail.
     * @throws std::bad_alloc when there is no memory for the value: the body was not judged (Huly QB-1284).
     *
     * Prefer this over `as<T>()` when parsing client-supplied bodies so a malformed payload yields
     * a clean `std::nullopt` (→ 400) instead of an exception that must be caught at the call site.
     */
    template <typename T>
    [[nodiscard]] std::optional<T>
    try_as() const {
        try {
            return as<T>();
        } catch (std::bad_alloc const &) {
            throw;
        } catch (...) {
            return std::nullopt;
        }
    }

    /**
     * @brief Clear the body (its buffer, if it has one, is kept for the next write)
     */
    inline void
    clear() noexcept {
        if (_data)
            _data->clear();
    }
};

using body = Body;

// Specializations of templates for Body
template <>
Body &Body::operator= <std::string>(std::string &&str);

template <>
Body &Body::operator= <std::string_view>(std::string_view &&str);

template <>
Body &Body::operator= <std::string>(std::string const &str);

template <>
Body &Body::operator= <std::vector<char>>(std::vector<char> const &str);

template <>
Body &Body::operator= <std::vector<char>>(std::vector<char> &&str);

template <>
Body &Body::operator= <qb::json>(qb::json const &json);

template <>
Body &Body::operator= <qb::json>(qb::json &&json);

template <>
Body &Body::operator= <Multipart>(Multipart const &mp);

template <>
Body &Body::operator= <Form>(Form const &form);

template <>
Body &Body::operator= <Form>(Form &&form);

template <>
Body &Body::operator= <std::string_view>(std::string_view const &str);

template <>
Body &Body::operator= <const char *>(char const *const &str);

/// The body adopts a pipe: what the HTTP/1.1 parser hands over at the end of a message (Huly QB-1216).
template <>
Body &Body::operator= <qb::allocator::pipe<char>>(qb::allocator::pipe<char> &&data) noexcept;

template <>
std::string_view Body::as<std::string_view>() const;

template <>
std::string Body::as<std::string>() const;

template <>
qb::json Body::as<qb::json>() const;

template <>
Multipart Body::as<Multipart>() const;

template <>
Form Body::as<Form>() const;

#ifdef QB_HAS_COMPRESSION
namespace detail {
/// What @p encoding makes of the octets of @p body, which stays as it is; nothing when there is nothing to code -- an empty
/// body, no encoding, `identity` or `chunked` alone. Throws as Body::compress() does, which is this and an assignment: a
/// response whose head must agree with its body keeps both until both are ready (Huly QB-1284).
[[nodiscard]] std::optional<qb::allocator::pipe<char>> coded_form(Body const &body, std::string const &encoding);
} // namespace detail
#endif
} // namespace qb::http
