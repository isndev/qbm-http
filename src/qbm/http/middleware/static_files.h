/**
 * @file qbm/http/middleware/static_files.h
 * @brief Defines the StaticFilesMiddleware class for serving static files.
 *
 * This file contains the definition of the StaticFilesMiddleware class,
 * which is used to serve static files from a given directory.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#pragma once

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <filesystem> // Requires C++17
#include <fstream>
#include <limits>
#include <memory>
#include <new> // For std::bad_alloc
#include <optional>
#include <sstream>
#include <string>
#include <system_error> // For std::error_code
#include <vector>

#include <qb/io/async/listener.h> // qb::io::async::defer (a streamed file gives a turn back, Huly QB-101)
#include <qb/io/system/file.h>    // qb::io::sys::resolve_resource (working-dir-independent root)
#include <qb/system/container/unordered_map.h>
#include <qb/system/time.h> // qb::duration: the stall watch's settings (Huly QB-1212)
#include "../date.h"
#include "../request.h"
#include "../response.h"
#include "../routing/middleware.h"
#include "../types.h"   // For qb::http::status
#include "../utility.h" // For string utilities if needed

namespace qb::http {
/**
 * @brief Configuration options for the StaticFilesMiddleware.
 */
class StaticFilesOptions {
public:
    std::filesystem::path                       root_directory;
    bool                                        serve_index_file  = true;
    std::string                                 index_file_name   = "index.html";
    std::string                                 default_mime_type = "application/octet-stream";
    std::string                                 path_prefix_to_strip; // e.g., "/static"
    qb::unordered_map<std::string, std::string> mime_types;
    bool                                        set_cache_control_header = true;
    std::string                                 cache_control_value      = "public, max-age=3600"; // Default 1 hour
    bool                                        enable_etags             = true;
    bool                                        enable_last_modified     = true;
    bool                                        enable_range_requests    = true; // New option for Range Requests
    bool enable_directory_listing = false; // New option for Directory Listing (default false for security)
    /// Maximum file size (in bytes) eligible for full-body materialisation.
    /// Requests that would allocate more than this are refused with
    /// `413 Payload Too Large`. Defaults to 64 MiB; set to `0` to disable
    /// the cap (not recommended for production). A body that
    /// streams (`stream_threshold`) is not materialised, and this cap
    /// does not apply to it.
    std::size_t max_file_size = 64ULL * 1024 * 1024;
    /// A body (the whole file, or the range asked for) of MORE than this
    /// many bytes is streamed where the session can stream the response
    /// (HTTP/1.1, 2 and 3, Huly QB-101): read and written in pieces of at most
    /// 64 KiB as the connection drains, so a download holds less than the
    /// stream's high watermark (1 MiB by default) and a piece in the
    /// session's output, and a piece of its own, whatever the file's
    /// size. A body of at most this many bytes, and every body on a
    /// session that cannot stream (an HTTP/1.1 connection an HTTP/2
    /// server took through ALPN fallback), is read whole into
    /// the response, as before: `max_file_size` bounds it, and the
    /// `PRE_RESPONSE_SEND` hooks see it -- of a streamed one they see the
    /// head, and its pieces are coded one by one. Defaults to 1 MiB, the default high
    /// watermark; `0` streams every non-empty body, `SIZE_MAX` none.
    std::size_t stream_threshold = default_stream_high_watermark;
    /// The longest a streamed download may go without the socket -- the peer,
    /// on HTTP/2 and HTTP/3 -- accepting a byte of it while bytes wait (Huly
    /// QB-1212): an IDLE deadline between two acceptances, not a total one,
    /// so a slow but steady client finishes however large the file. Past it
    /// the stream is aborted: the file released, the stream reset on HTTP/2
    /// and HTTP/3 (never the connection), the connection closed on HTTP/1.1.
    /// 60 s by default, nginx's `send_timeout`; `qb::duration::zero()`
    /// disables it. Set per stream too, with `ResponseStream::set_idle_deadline()`.
    qb::duration stream_idle_deadline = std::chrono::seconds(60);
    /// A floor under the rate at which the socket accepts a streamed
    /// download, in bytes per second over `stream_min_rate_window` (sliding;
    /// judged once a whole window has passed), for the deployments that
    /// refuse a client reading an octet a minute: under it the download is
    /// aborted as at the deadline. 0, the default, sets none.
    std::size_t stream_min_rate = 0;
    /// The sliding window `stream_min_rate` is read over, sampled at every eighth of it; 10 ms at least.
    qb::duration stream_min_rate_window = std::chrono::seconds(10);
    /// If `true`, requests whose path goes through a link -- a symbolic one,
    /// or a junction on Windows -- are rejected with `403 Forbidden`, even
    /// when it resolves inside the root directory. Matches `O_NOFOLLOW` semantics for
    /// deployments that do not intentionally publish a symlink graph. The
    /// default is `false` to preserve historical behaviour and to align
    /// with mainstream static servers; symlinks that escape the base
    /// directory are rejected unconditionally by path canonicalisation.
    bool reject_symlinks = false;

    /**
     * @brief Constructs options rooted at @p root_dir and pre-populates a
     *        default MIME-type table for common web assets.
     * @param root_dir Filesystem directory from which files are served.
     */
    explicit StaticFilesOptions(std::filesystem::path root_dir);

    StaticFilesOptions &
    with_root_directory(std::filesystem::path root_dir) {
        this->root_directory = std::move(root_dir);
        return *this;
    }

    StaticFilesOptions &
    with_serve_index_file(bool serve) {
        this->serve_index_file = serve;
        return *this;
    }

    StaticFilesOptions &
    with_index_file_name(std::string name) {
        this->index_file_name = std::move(name);
        return *this;
    }

    StaticFilesOptions &
    with_default_mime_type(std::string type) {
        this->default_mime_type = std::move(type);
        return *this;
    }

    StaticFilesOptions &
    with_path_prefix_to_strip(std::string prefix) {
        this->path_prefix_to_strip = std::move(prefix);
        return *this;
    }

    StaticFilesOptions &
    add_mime_type(const std::string &extension, const std::string &mime_type_value) {
        mime_types[extension] = mime_type_value;
        return *this;
    }

    StaticFilesOptions &
    with_cache_control(bool enabled, std::string value = "public, max-age=3600") {
        set_cache_control_header = enabled;
        if (enabled) {
            cache_control_value = std::move(value);
        }
        return *this;
    }

    StaticFilesOptions &
    with_etags(bool enabled) {
        enable_etags = enabled;
        return *this;
    }

    StaticFilesOptions &
    with_last_modified(bool enabled) {
        enable_last_modified = enabled;
        return *this;
    }

    StaticFilesOptions &
    with_range_requests(bool enabled) {
        enable_range_requests = enabled;
        return *this;
    }

    StaticFilesOptions &
    with_directory_listing(bool enabled) {
        enable_directory_listing = enabled;
        return *this;
    }

    /// Fluent setter for `max_file_size`. See the member for semantics.
    StaticFilesOptions &
    with_max_file_size(std::size_t bytes) noexcept {
        max_file_size = bytes;
        return *this;
    }

    /// Fluent setter for `stream_threshold`. See the member for semantics.
    StaticFilesOptions &
    with_stream_threshold(std::size_t bytes) noexcept {
        stream_threshold = bytes;
        return *this;
    }

    /// Fluent setter for `reject_symlinks`. See the member for semantics.
    StaticFilesOptions &
    with_reject_symlinks(bool reject) noexcept {
        reject_symlinks = reject;
        return *this;
    }

    /// Fluent setter for `stream_idle_deadline`. See the member for semantics; zero disables.
    StaticFilesOptions &
    with_stream_idle_deadline(qb::duration deadline) noexcept {
        stream_idle_deadline = deadline;
        return *this;
    }

    /// Fluent setter for `stream_min_rate` and its window. See the members for semantics; 0 sets no floor.
    StaticFilesOptions &
    with_stream_min_rate(std::size_t bytes_per_second, qb::duration window = std::chrono::seconds(10)) noexcept {
        stream_min_rate        = bytes_per_second;
        stream_min_rate_window = window;
        return *this;
    }
};

namespace internal {
// Decimal bounds include the full unsigned size and signed seconds count.
// They also bound base 16; five bytes cover W/, both quotes and the separator.
using StaticFileETagBuffer =
    std::array<char, 5 + std::numeric_limits<std::uintmax_t>::digits10 + 1 + std::numeric_limits<std::chrono::seconds::rep>::digits10 + 1
                         + std::numeric_limits<std::chrono::seconds::rep>::is_signed>;

template <int Base>
[[nodiscard]] std::string_view
format_static_file_etag(StaticFileETagBuffer &buffer, std::uintmax_t size, std::chrono::seconds::rep modified) noexcept {
    static_assert(Base == 10 || Base == 16);
    auto *next = buffer.data();
    auto *end  = buffer.data() + buffer.size() - 1; // reserve the closing quote
    if constexpr (Base == 16) {
        *next++ = 'W';
        *next++ = '/';
    }
    *next++ = '"';
    // The type-derived bound makes both conversions fit, including signed min.
    // Reserve a separator byte for the first conversion; no negation or narrowing.
    next    = std::to_chars(next, end - 1, size, Base).ptr;
    *next++ = Base == 16 ? ':' : '-';
    next    = std::to_chars(next, end, modified, Base).ptr;
    *next++ = '"';
    return {buffer.data(), static_cast<std::size_t>(next - buffer.data())};
}

/**
 * @brief The path @p octets name: a URL's are UTF-8 whatever the machine, and a `std::filesystem::path` made of a narrow
 *        string is read in the ANSI code page on Windows, where `caf%C3%A9.txt` named no file (Huly QB-1284). Nothing
 *        where no file bears such a name: octets that are not UTF-8, on Windows. Elsewhere a name is its octets.
 */
[[nodiscard]] std::optional<std::filesystem::path> path_from_utf8(std::string_view octets);

/**
 * @brief The octets a URL names @p path by, the way back of path_from_utf8(). Nothing for a name with none -- unpaired
 *        surrogates, on Windows -- where `path::string()` throws, for that name and for each the code page lacks.
 */
[[nodiscard]] std::optional<std::string> utf8_from_path(const std::filesystem::path &path);

/**
 * @brief Whether @p path is itself a link, whatever it leads to; false where that cannot be read, as for a name nothing
 *        bears. On Windows a junction is one: `std::filesystem::is_symlink()` says no of it, and any user may make one,
 *        where a symbolic link takes a privilege (Huly QB-1284).
 */
[[nodiscard]] bool is_link(const std::filesystem::path &path) noexcept;

/**
 * @brief The second a file's time falls in, on the system clock: converted with no reading of a clock, so that a file left
 *        alone keeps its validators for the life of the process and after a restart (Huly QB-1284).
 *
 * `modified - file_clock::now() + system_clock::now()` adds what passes between the two readings: a time that close to
 * the next second was told as its own by some answers and as the next by others, and a 200 went where a 304 was due.
 */
[[nodiscard]] std::chrono::sys_seconds file_time_to_second(std::filesystem::file_time_type modified) noexcept;

/**
 * @brief The `Last-Modified` of a file modified at @p modified, or empty where no date tells it: an HTTP date has a year
 *        of four digits, and the system clock an end (2262 where it counts nanoseconds).
 */
[[nodiscard]] std::string last_modified_date(std::chrono::sys_seconds modified);

[[nodiscard]] inline bool
path_prefix_matches(std::string_view path, std::string_view prefix) noexcept {
    if (prefix.empty()) {
        return true;
    }
    if (!path.starts_with(prefix)) {
        return false;
    }
    if (path.size() == prefix.size()) {
        return true;
    }
    return prefix.back() == '/' || path[prefix.size()] == '/';
}

/// `path` with its leading slashes collapsed to one, as the router reads it: it drops empty segments, so
/// `//static/a.txt` is routed where `/static/a.txt` is (Huly QB-1177). A view of `path`: nothing is copied.
[[nodiscard]] inline std::string_view
collapse_leading_slashes(std::string_view path) noexcept {
    const auto first   = path.find_first_not_of('/');
    const auto slashes = first == std::string_view::npos ? path.size() : first;
    if (slashes > 1)
        path.remove_prefix(slashes - 1);
    return path;
}

[[nodiscard]] inline std::string_view
trim_optional_whitespace(std::string_view value) noexcept {
    const auto begin = value.find_first_not_of(" \t");
    if (begin == std::string_view::npos) {
        return {};
    }
    const auto end = value.find_last_not_of(" \t");
    return value.substr(begin, end - begin + 1);
}

/**
 * @brief Tests whether an `If-None-Match` header value matches @p current_etag.
 *
 * Implements the RFC 7232 weak-comparison rules used for conditional GETs:
 * the wildcard `*` always matches, the comma-separated candidate list is
 * scanned in order, and a leading weak-validator marker (`W/`) is stripped
 * from both sides before comparison.
 *
 * @param if_none_match Raw `If-None-Match` header value.
 * @param current_etag  The entity tag computed for the requested resource.
 * @return `true` if any candidate matches (i.e. a `304` may be returned).
 */
[[nodiscard]] bool if_none_match_contains(std::string_view if_none_match, std::string_view current_etag) noexcept;

/**
 * @brief Sanitises a request URI path and resolves it against a
 *        canonical base directory, returning an empty path if the
 *        input is unsafe or escapes the base.
 *
 * The function is defence-in-depth: each security check is intentional
 * and independent so that a regression in one stage is still caught by
 * the next.
 *   1. URL-decode the segment so that percent-encoded traversal
 *      sequences (`%2e%2e%2f`) collapse to the literal `../` and are
 *      caught by the canonicalisation step.
 *   2. Reject embedded NUL bytes that would be silently truncated by
 *      C-string filesystem APIs on some platforms.
 *   3. Refuse absolute inputs on POSIX/Windows to avoid bypassing the
 *      base directory via an absolute path.
 *   4. Normalise and run `weakly_canonical` so symlinks, `.` and `..`
 *      are resolved before the prefix check.
 *   5. Enforce the prefix check with a separator boundary to avoid
 *      `/srv/www_backup` being accepted because `/srv/www` is a prefix.
 *
 * @param base_path                  Canonical base directory (assumed already
 *                                   canonicalised by the middleware).
 * @param original_relative_path_sv  The (still percent-encoded) request URI
 *                                   path to resolve against @p base_path --
 *                                   `%5B`, `%5D` and `%7C` already decoded
 *                                   when a prefix was stripped (Huly QB-1187).
 * @return The fully-resolved, in-base path, or an empty path if the input is
 *         unsafe or escapes the base directory.
 * @throws std::bad_alloc when there is no memory to resolve it, the system's
 *         own included: that says nothing of where the path leads.
 */
std::filesystem::path sanitize_and_resolve_path(const std::filesystem::path &base_path, std::string_view original_relative_path_sv);

/**
 * @brief Looks up the MIME type for @p file_path from the options table.
 *
 * The file extension is lowercased using locale-independent ASCII rules
 * (file extensions are ASCII by contract, so `std::tolower` is avoided as
 * its behaviour varies with the current C locale).
 *
 * @param file_path The file whose extension is inspected.
 * @param opts      Options carrying the extension-to-MIME table and the
 *                  default MIME type used when no entry matches.
 * @return The configured MIME type, or `opts.default_mime_type` if unknown.
 */
std::string get_mime_type_for_file(const std::filesystem::path &file_path, const StaticFilesOptions &opts);

/**
 * @brief Parses a single-range `Range: bytes=...` header.
 *
 * Supported forms:
 *   - `bytes=start-end`
 *   - `bytes=start-`
 *   - `bytes=-suffixLength`
 *
 * Multi-range specs (comma-separated) and any numeric token with a
 * leading sign or whitespace are rejected &mdash; per RFC 7233 a valid
 * byte-range spec consists solely of ASCII digits.
 *
 * @return `{start_offset, length_to_read}` on success, `std::nullopt`
 *         for malformed, unsupported or unsatisfiable inputs.
 */
[[nodiscard]] std::optional<std::pair<long long, long long>> parse_byte_range(std::string_view range_header_value,
                                                                              long long        total_file_size) noexcept;

/**
 * @brief Evaluates If-Range with strong entity-tag comparison.
 * Weak tags and dates cannot authorise a range: filesystem metadata does not
 * establish that the representation changed at most once within a second.
 */
[[nodiscard]] bool if_range_matches(std::string_view validator, std::string_view current_etag) noexcept;

/**
 * @brief Renders an HTML directory listing for @p directory_path.
 *
 * Entry names are HTML-escaped and URI-encoded for safe link construction;
 * sizes and last-modified timestamps are included on a best-effort basis
 * (unreadable entries fall back to `-`).
 *
 * @param directory_path  Absolute filesystem directory to enumerate.
 * @param request_uri_path Original request URI path, used as the base for
 *                         relative entry links.
 * @param opts            Options providing the configured root directory.
 * @return A complete HTML document for the directory index.
 */
std::string generate_directory_listing_html(const std::filesystem::path &directory_path, std::string_view request_uri_path,
                                            const StaticFilesOptions &opts);

/// The largest piece a streamed file is read and written in (Huly QB-101).
inline constexpr std::size_t static_file_stream_piece = std::size_t{64} * 1024;

/**
 * @brief The file a response body is read from: qb-io's descriptor (`qb::io::sys::file`), opened read-only, binary.
 *
 * A streamed download holds it open until its last byte is read, for as long as the client takes (Huly QB-101). On
 * Windows qb-io opens a file sharing read, write AND delete (Huly QB-320), as POSIX lets any open file be: while a
 * download reads it, the file can be renamed away and its name removed, the new one put in its place, and the
 * download reads the old bytes to its end. A rename OVER the open file is still refused there. `std::ifstream`, which
 * this replaces, shares no delete on Windows: every rename and removal of the file was refused until the download
 * ended.
 */
class StaticFileSource {
public:
    /// Opens `path` for reading, positioned at its first byte; false when it cannot be opened.
    [[nodiscard]] bool open(std::filesystem::path const &path) noexcept;

    [[nodiscard]] bool is_open() const noexcept;

    /// The size of the open file, read from its descriptor; -1 when it cannot be read.
    [[nodiscard]] long long size() const noexcept;

    /// Moves to `offset` bytes from the start; false when the file cannot.
    [[nodiscard]] bool seek(std::uintmax_t offset) noexcept;

    /// Reads exactly `size` bytes into `data`; false when the file fails or ends first.
    [[nodiscard]] bool read(char *data, std::size_t size) noexcept;

private:
    qb::io::sys::file _file;
};

/**
 * @brief Feeds a file's bytes to a streamed response, a piece at a time, as the session's output drains (Huly QB-101).
 *
 * It owns the stream and the open file, positioned at the first byte to send. While it waits it is owned by the
 * `on_drain()` callback it registered, which the stream runs or releases on every way out: drained, ended,
 * cancelled, its session destroyed. A piece is read only while the output is under the high watermark, so a
 * download holds less than the watermark and a piece in the session's output (and the piece's chunk framing, when
 * a hook made the body chunked), and one piece of its own, whatever the file's size; a piece is at most half the
 * mark, so it always fits a drained output, chunked or not. The head
 * left at `begin_stream()`: a file that fails or comes up short under the read can no longer be answered, and the
 * stream is aborted -- the connection closes rather than deliver a short body under its Content-Length.
 *
 * One turn writes at most the pieces that take a drained output to the mark, and one more: a session that takes
 * pieces without queuing them -- it is disconnecting, its io drops what it is given until it is disposed -- would
 * otherwise have the whole file read in one turn, and the request end as if delivered. The producer then gives the
 * turn back (`qb::io::async::defer`, after the turn's I/O events), so the disconnection reaches the stream first.
 */
template <typename SessionType>
class StaticFileStreamer : public std::enable_shared_from_this<StaticFileStreamer<SessionType>> {
public:
    using stream_type = ResponseStream<SessionType>;

    StaticFileStreamer(std::shared_ptr<stream_type> stream, StaticFileSource file, std::uintmax_t length)
        : _stream(std::move(stream))
        , _file(std::move(file))
        , _left(length)
        , _piece_size(static_cast<std::size_t>(
              std::min<std::uintmax_t>(length, std::min(static_file_stream_piece, std::max<std::size_t>(1, _stream->high_watermark() / 2)))))
        , _turn_budget((_stream->high_watermark() + _piece_size - 1) / _piece_size + 1)
        , _piece(new char[_piece_size]) {}

    /// Write what the output has room for; end the stream after the last byte, or wait for a drain.
    void
    run() {
        std::size_t taken = 0;
        while (!_stream->cancelled() && !_stream->ended()) {
            if (_held == 0) {
                if (_left == 0) {
                    _stream->end();
                    return;
                }
                if (_stream->needs_drain()) {
                    wait_for_drain();
                    return;
                }
                if (taken == _turn_budget) { // the output did not fill: the session is not queuing what it takes
                    qb::io::async::defer([self = this->shared_from_this()] { self->run(); });
                    return;
                }
                const auto n = static_cast<std::size_t>(std::min<std::uintmax_t>(_left, _piece_size));
                if (!_file.read(_piece.get(), n)) {
                    _stream->abort();
                    return;
                }
                _held = n;
                _left -= n;
            }
            switch (_stream->write(_piece.get(), _held)) {
                case stream_type::write_result::taken:
                    _held = 0;
                    ++taken;
                    break;
                case stream_type::write_result::wait:
                    wait_for_drain(); // the piece stays held: after a drain it always fits
                    return;
                case stream_type::write_result::too_large: // a piece of half the mark fits a drained output: never
                    _stream->abort();
                    return;
                case stream_type::write_result::closed: // the peer, the context or the stream is over
                    return;
            }
        }
    }

private:
    void
    wait_for_drain() {
        if (!_stream->on_drain([self = this->shared_from_this()] { self->run(); }))
            _stream->abort();
    }

    std::shared_ptr<stream_type> _stream;
    StaticFileSource             _file;
    std::uintmax_t               _left; ///< bytes still to read from the file
    std::size_t                  _piece_size;
    std::size_t                  _turn_budget; ///< pieces one turn may write: a drained output's fill to the mark, and one
    std::unique_ptr<char[]>      _piece;
    std::size_t                  _held = 0; ///< bytes read and not yet taken by the stream
};
} // namespace internal

/**
 * @brief Middleware for serving static files from the filesystem.
 *
 * @tparam SessionType The type of the session object.
 */
template <typename SessionType>
class StaticFilesMiddleware final : public IMiddleware<SessionType> {
public:
    using ContextPtr = std::shared_ptr<Context<SessionType>>;

    explicit StaticFilesMiddleware(StaticFilesOptions options, std::string name = "StaticFilesMiddleware")
        : _options(std::move(options))
        , _name(std::move(name)) {
        if (_options.root_directory.empty()) {
            throw std::invalid_argument("StaticFilesOptions::root_directory cannot be empty.");
        }
        // Anchor a relative root so the server finds its assets regardless of the working
        // directory: resolved against the cwd first (historical behaviour), then against the
        // executable's own directory (a binary shipped next to its assets is self-contained).
        // Absolute roots are returned unchanged.
        _options.root_directory = qb::io::sys::resolve_resource(_options.root_directory);
        std::error_code ec;
        if (!std::filesystem::exists(_options.root_directory, ec) || !std::filesystem::is_directory(_options.root_directory, ec)) {
            if (ec) {
                throw std::runtime_error("Error checking StaticFilesOptions::root_directory: " + root_text() + " - " + ec.message());
            } else {
                throw std::runtime_error("StaticFilesOptions::root_directory does not exist or is not a directory: " + root_text());
            }
        }
        // Normalize AND canonicalize root_directory to ensure consistent path comparisons and operations.
        _options.root_directory = std::filesystem::canonical(_options.root_directory, ec);
        if (ec) {
            throw std::runtime_error("Failed to get canonical path for root_directory: " + root_text() + " - " + ec.message());
        }
        // The prefix is compared with `[`, `]` and `|` as themselves, as the request path is (Huly QB-1187).
        if (std::string decoded; utility::decode_raw_path_octets(_options.path_prefix_to_strip, decoded))
            _options.path_prefix_to_strip = std::move(decoded);
    }

    void
    process(ContextPtr ctx) override {
        const auto request_method = ctx->request().method();
        if (request_method != qb::http::method::GET && request_method != qb::http::method::HEAD) {
            ctx->complete(AsyncTaskResult::CONTINUE);
            return;
        }

        std::string_view      request_path_sv = ctx->request().uri().path();
        std::filesystem::path target_file_abs;

        // Optimization: Handle HEAD requests early if possible, or ensure body is not sent.
        bool is_head_request = request_method == qb::http::method::HEAD;

        std::string_view effective_request_path_sv = request_path_sv;
        std::string      decoded_request_path; // `[`, `]` and `|` as themselves, as the prefix holds them (Huly QB-1187)

        if (!_options.path_prefix_to_strip.empty()) {
            if (utility::decode_raw_path_octets(request_path_sv, decoded_request_path))
                effective_request_path_sv = decoded_request_path;
            if (internal::path_prefix_matches(effective_request_path_sv, _options.path_prefix_to_strip)) {
                effective_request_path_sv.remove_prefix(_options.path_prefix_to_strip.length());
            } else if (const auto collapsed = internal::collapse_leading_slashes(effective_request_path_sv);
                       collapsed.size() != effective_request_path_sv.size()
                       && internal::path_prefix_matches(collapsed, _options.path_prefix_to_strip)) {
                // `//static/a.txt`, which the router sends where `/static/a.txt` goes (Huly QB-1177): the prefix is
                // compared as the router reads the path, and what is left -- what names the file, and what every check
                // below sees -- is what `/static/a.txt` leaves. A path that matches as it is is not touched.
                effective_request_path_sv = collapsed.substr(_options.path_prefix_to_strip.length());
            } else {
                ctx->complete(AsyncTaskResult::CONTINUE); // Let other handlers try
                return;
            }
        }

        target_file_abs = internal::sanitize_and_resolve_path(_options.root_directory, effective_request_path_sv);

        if (target_file_abs.empty()) {
            // Path traversal or invalid path detected by sanitize_and_resolve_path
            send_error_response(ctx, qb::http::status::FORBIDDEN, "Forbidden");
            return;
        }
        std::optional<std::filesystem::path> index_mime_path;

        // Defence in depth: `target_file_abs` is already the real,
        // canonicalised path, so `is_symlink(target_file_abs)` would
        // always be `false`. To implement `O_NOFOLLOW`-like semantics we
        // walk the *requested* path against the real filesystem, stopping
        // at the first symlink we encounter.
        if (_options.reject_symlinks) {
            const std::string decoded_req = qb::http::utility::decode_path_component(effective_request_path_sv);
            std::string_view  rel_view{decoded_req};
            if (const auto first = rel_view.find_first_not_of('/'); first != std::string_view::npos) {
                rel_view.remove_prefix(first);
            } else {
                rel_view = {};
            }

            std::filesystem::path walker       = _options.root_directory;
            bool                  symlink_seen = false;
            if (!rel_view.empty()) {
                // The octets named a path above, or the request was refused there.
                const std::filesystem::path rel_path = internal::path_from_utf8(rel_view).value_or(std::filesystem::path{});
                for (const auto &segment : rel_path) {
                    if (segment.empty() || segment == std::filesystem::path("."))
                        continue;
                    walker /= segment;
                    if (internal::is_link(walker)) {
                        symlink_seen = true;
                        break;
                    }
                }
            }
            if (symlink_seen) {
                send_error_response(ctx, qb::http::status::FORBIDDEN, "Symlinks are not served");
                return;
            }
        }

        // Check existence and type
        std::error_code ec_exists, ec_is_dir, ec_is_reg, ec_idx_exists, ec_idx_is_reg;

        bool path_exists = std::filesystem::exists(target_file_abs, ec_exists);

        if (ec_exists) {
            // Error during exists check
            send_error_response(ctx, qb::http::status::INTERNAL_SERVER_ERROR, "Error accessing file system.");
            return;
        }
        if (!path_exists) {
            // File or directory does not exist
            send_error_response(ctx, qb::http::status::NOT_FOUND, "File not found");
            return;
        }

        bool is_dir = std::filesystem::is_directory(target_file_abs, ec_is_dir);

        if (ec_is_dir) {
            // Error during is_directory check
            send_error_response(ctx, qb::http::status::INTERNAL_SERVER_ERROR, "Error accessing file system attributes.");
            return;
        }

        bool is_regular = false;
        if (!is_dir) {
            // Only check is_regular_file if not a directory
            is_regular = std::filesystem::is_regular_file(target_file_abs, ec_is_reg);
            if (ec_is_reg) {
                send_error_response(ctx, qb::http::status::INTERNAL_SERVER_ERROR, "Error accessing file system attributes.");
                return;
            }
        }

        if (is_dir) {
            // Explicitly a directory, try to serve index or list
            if (_options.serve_index_file && !_options.index_file_name.empty()) {
                const std::filesystem::path index_name{_options.index_file_name};
                const std::filesystem::path index_file_path = target_file_abs / index_name;
                std::error_code             index_canonical_ec;
                const auto                  canonical_index = std::filesystem::weakly_canonical(index_file_path, index_canonical_ec);
                if (index_canonical_ec == std::errc::not_enough_memory)
                    throw std::bad_alloc(); // as sanitize_and_resolve_path(): no reason to refuse the index

                // The configured index name is a filesystem path, not a URI: keep
                // literal '%' bytes, but require the resulting file to remain below
                // the canonical static root. Compare components so a sibling with
                // the same string prefix cannot pass the check.
                bool index_in_root = !index_canonical_ec && !index_name.has_root_path();
                if (index_in_root) {
                    auto root_part  = _options.root_directory.begin();
                    auto index_part = canonical_index.begin();
                    for (; root_part != _options.root_directory.end(); ++root_part, ++index_part) {
                        if (index_part == canonical_index.end() || *root_part != *index_part) {
                            index_in_root = false;
                            break;
                        }
                    }
                }
                if (!index_in_root) {
                    send_error_response(ctx, qb::http::status::FORBIDDEN, "Forbidden");
                    return;
                }

                // Canonicalisation removes symlink components. Check the original
                // appended path before using its canonical target when links are
                // disallowed, including links in a nested configured index name.
                if (_options.reject_symlinks) {
                    std::filesystem::path walker = target_file_abs;
                    for (const auto &part : index_name) {
                        if (part.empty() || part == std::filesystem::path("."))
                            continue;
                        walker /= part;
                        if (internal::is_link(walker)) {
                            send_error_response(ctx, qb::http::status::FORBIDDEN, "Symlinks are not served");
                            return;
                        }
                    }
                }

                bool index_exists = std::filesystem::exists(canonical_index, ec_idx_exists);

                bool index_is_reg = false;
                if (!ec_idx_exists && index_exists) {
                    index_is_reg = std::filesystem::is_regular_file(canonical_index, ec_idx_is_reg);
                }

                if (!ec_idx_exists && index_exists && !ec_idx_is_reg && index_is_reg) {
                    target_file_abs = canonical_index; // Now target the checked index file
                    index_mime_path = index_file_path; // MIME follows the configured index name, even when it is a link
                    is_dir          = false;           // Treat as if we're serving a file now
                    is_regular      = true;            // The index file is regular
                }
            }

            if (is_dir) {
                // Still a directory (index not found/served or not enabled)
                if (_options.enable_directory_listing) {
                    std::string listing_html = internal::generate_directory_listing_html(target_file_abs, request_path_sv, _options);
                    ctx->response().status() = qb::http::status::OK;
                    ctx->response().set_header("Content-Type", "text/html; charset=utf-8");
                    ctx->response().set_header("Content-Length", std::to_string(listing_html.length()));
                    if (_options.set_cache_control_header) {
                        // Apply cache control for directory listing too
                        ctx->response().set_header("Cache-Control", _options.cache_control_value);
                        // Or a different policy for listings?
                    }
                    if (is_head_request) {
                        ctx->response().body().clear();
                    } else {
                        ctx->response().body() = listing_html;
                    }
                    ctx->complete(AsyncTaskResult::COMPLETE);
                    return;
                } else if (is_dir) {
                    // serve_index_file was false or index not found, AND directory listing disabled
                    send_error_response(ctx, qb::http::status::FORBIDDEN, "Directory listing not allowed.");
                    return;
                }
            }
        }

        // At this point, target_file_abs refers to a regular file (either originally, or an index file)
        // and is_dir is false.
        if (!is_regular) {
            // Should not happen if logic above is correct and it's not a dir
            send_error_response(ctx, qb::http::status::NOT_FOUND, "Requested resource is not a regular file.");
            return;
        }

        // ETag and Last-Modified handling
        if (_options.enable_etags || _options.enable_last_modified) {
            // One map lookup distinguishes an absent validator from a present
            // empty one; either present value takes precedence over the date.
            const auto     &request_headers   = ctx->request().headers();
            const auto      if_none_match_it  = request_headers.find("If-None-Match");
            const bool      has_if_none_match = if_none_match_it != request_headers.cend();
            std::error_code file_stat_ec;
            auto            file_size_for_cond = std::filesystem::file_size(target_file_abs, file_stat_ec);
            if (file_stat_ec) {
                send_error_response(ctx, qb::http::status::INTERNAL_SERVER_ERROR, "Error getting file metadata for cache headers");
                return;
            }
            const auto file_time = std::filesystem::last_write_time(target_file_abs, file_stat_ec);
            // A time the library cannot hold (past 2262 with libstdc++) is no fault of the file: it is served with
            // neither validator, which would tell another time.
            const bool time_known = file_stat_ec != std::errc::value_too_large;
            if (file_stat_ec && time_known) {
                send_error_response(ctx, qb::http::status::INTERNAL_SERVER_ERROR, "Error getting file last write time for cache headers");
                return;
            }

            // One value for the tag, the date and the comparison below: the three cannot disagree.
            const auto last_modified = time_known ? internal::file_time_to_second(file_time) : std::chrono::sys_seconds{};

            if (_options.enable_etags && time_known) {
                // Metadata can collide for different bytes, so this validator is weak.
                const auto                     last_modified_epoch_sec = last_modified.time_since_epoch().count();
                internal::StaticFileETagBuffer etag_storage;
                const auto etag_value = internal::format_static_file_etag<16>(etag_storage, file_size_for_cond, last_modified_epoch_sec);
                ctx->response().set_header("ETag", etag_value); // owns a copy; the view stays within etag_storage's lifetime

                if (has_if_none_match && !if_none_match_it->second.empty()) {
                    const auto &condition = if_none_match_it->second.front();
                    bool        matches   = internal::if_none_match_contains(condition, etag_value);
                    if (!matches) {
                        // ':' keeps the new encoding disjoint from previously issued decimal tags.
                        // Only a miss needs the legacy opaque value; neither buffer allocates.
                        internal::StaticFileETagBuffer legacy_storage;
                        const auto legacy = internal::format_static_file_etag<10>(legacy_storage, file_size_for_cond, last_modified_epoch_sec);
                        matches           = internal::if_none_match_contains(condition, legacy);
                    }
                    if (matches) {
                        send_not_modified_response(ctx);
                        return;
                    }
                }
            }

            const std::string last_modified_str =
                _options.enable_last_modified && time_known ? internal::last_modified_date(last_modified) : std::string{};
            if (!last_modified_str.empty()) {
                ctx->response().set_header("Last-Modified", last_modified_str);

                if (!has_if_none_match) {
                    std::string_view if_modified_since_sv = ctx->request().header("If-Modified-Since");
                    if (!if_modified_since_sv.empty()) {
                        auto if_modified_since_tp_opt = qb::http::date::parse_http_date(if_modified_since_sv);
                        if (if_modified_since_tp_opt) {
                            auto if_modified_since_sec_precision =
                                std::chrono::time_point_cast<std::chrono::seconds>(*if_modified_since_tp_opt);

                            if (last_modified <= if_modified_since_sec_precision) {
                                send_not_modified_response(ctx);
                                return;
                            }
                        }
                    }
                }
            }
        }

        if (_options.enable_range_requests) {
            ctx->response().set_header("Accept-Ranges", "bytes");
        }

        // SECURITY FIX: TOCTOU (Time-of-Check-Time-of-Use) protection
        // The file was previously checked for existence and size earlier in this function,
        // but an attacker could replace it with a different file (e.g., symlink to /etc/passwd)
        // between the check and the open operation.
        //
        // Mitigation: Verify the file is a regular file (not a symlink) before opening,
        // and check again immediately after opening. On POSIX systems, O_NOFOLLOW would be
        // ideal, but for portable C++ we use is_regular_file checks.
        {
            std::error_code symlink_ec;
            bool            is_reg = std::filesystem::is_regular_file(target_file_abs, symlink_ec);
            if (symlink_ec || !is_reg) {
                LOG_HTTP_WARN("StaticFilesMiddleware: File is not a regular file or access denied: " << target_file_abs);
                send_error_response(ctx, qb::http::status::FORBIDDEN, "Access denied");
                return;
            }
        }

        // qb-io's descriptor: on Windows it shares delete, so a download in flight does not lock the file against a
        // rename or a removal (Huly QB-101).
        internal::StaticFileSource file_stream;
        if (!file_stream.open(target_file_abs)) {
            send_error_response(ctx, qb::http::status::INTERNAL_SERVER_ERROR, "Could not open file");
            return;
        }

        // Secondary TOCTOU check: Verify it's still a regular file after opening
        // This catches race conditions where file is replaced between is_regular_file check and open
        {
            std::error_code verify_ec;
            bool            still_reg = std::filesystem::is_regular_file(target_file_abs, verify_ec);
            if (verify_ec || !still_reg) {
                LOG_HTTP_WARN("StaticFilesMiddleware: File changed during access attempt (possible race condition): " << target_file_abs);
                send_error_response(ctx, qb::http::status::FORBIDDEN, "Access denied");
                return;
            }
        }

        const long long full_file_size = file_stream.size(); // the file opened, not the name: it is read from its descriptor
        if (full_file_size < 0) {
            send_error_response(ctx, qb::http::status::INTERNAL_SERVER_ERROR, "Could not open file");
            return;
        }

        // A body of more than stream_threshold bytes streams where the session can stream it (Huly QB-101): it is
        // never materialised, so max_file_size does not bound it. HEAD reads the same verdict as the GET it mirrors.
        // The session is asked only for a body over the threshold: a small one costs a comparison.
        const auto streams = [&](long long length) {
            return length >= 0 && static_cast<unsigned long long>(length) > _options.stream_threshold && session_can_stream(*ctx);
        };

        // DoS guard: refuse full-body materialisation above the
        // configured budget. Zero means "unlimited" and is opt-in.
        if (_options.max_file_size != 0 && full_file_size >= 0 && static_cast<unsigned long long>(full_file_size) > _options.max_file_size
            && !streams(full_file_size)) {
            send_error_response(ctx, qb::http::status::PAYLOAD_TOO_LARGE, "File exceeds configured max_file_size");
            return;
        }

        long long offset           = 0;
        long long length_to_read   = full_file_size;
        bool      is_range_request = false;
        bool      should_send_416  = false;

        std::string_view range_header_sv = ctx->request().header("Range");

        if (_options.enable_range_requests && !is_head_request && !range_header_sv.empty()) {
            const auto &headers  = ctx->request().headers();
            const auto  if_range = headers.find("If-Range");
            if (if_range != headers.end()
                && (if_range->second.size() != 1 || !internal::if_range_matches(if_range->second.front(), ctx->response().header("ETag")))) {
                // RFC 9110 13.1.5: a false condition ignores Range entirely,
                // including an unsatisfiable range. Existing preconditions ran first.
                range_header_sv = {};
            }
        }

        if (_options.enable_range_requests) {
            // Range requests ARE enabled
            ctx->response().set_header("Accept-Ranges", "bytes");
            if (!range_header_sv.empty() && !is_head_request) {
                auto parsed_range_opt = internal::parse_byte_range(range_header_sv, full_file_size);
                if (parsed_range_opt) {
                    offset         = parsed_range_opt->first;
                    length_to_read = parsed_range_opt->second;
                    // DoS guard: even for ranges, bound the single
                    // allocation under `max_file_size`.
                    if (_options.max_file_size != 0 && length_to_read >= 0
                        && static_cast<unsigned long long>(length_to_read) > _options.max_file_size && !streams(length_to_read)) {
                        send_error_response(ctx, qb::http::status::PAYLOAD_TOO_LARGE, "Range exceeds configured max_file_size");
                        return;
                    }
                    is_range_request              = true;
                    ctx->response().status()      = qb::http::status::PARTIAL_CONTENT;
                    std::string content_range_val = "bytes " + std::to_string(offset) + "-" + std::to_string(offset + length_to_read - 1) + "/"
                                                    + std::to_string(full_file_size);
                    ctx->response().set_header("Content-Range", content_range_val);
                } else {
                    // Range header present and unparseable/unsatisfiable
                    should_send_416 = true;
                }
            } // else (no range header or HEAD request) -> is_range_request remains false, serve full file.
        } else {
            // Range requests are DISABLED.
            // Ensure is_range_request is false, and no range-specific headers are set.
            is_range_request = false; // Explicitly ensure it's false
            should_send_416  = false; // No 416 if ranges are disabled
            ctx->response().headers().erase("Accept-Ranges");
            ctx->response().headers().erase("Content-Range");
        }

        if (should_send_416) {
            // This implies range requests were enabled and an issue occurred
            send_range_not_satisfiable_response(ctx, full_file_size);
            return;
        }

        // If it's not a (successful) range request, serve the full file with 200 OK.
        if (!is_range_request) {
            offset                   = 0;
            length_to_read           = full_file_size;
            ctx->response().status() = qb::http::status::OK;
        }

        std::string mime_type = internal::get_mime_type_for_file(index_mime_path ? *index_mime_path : target_file_abs, _options);

        if (!is_range_request) {
            // For full requests or if range processing was skipped/failed to become a range request
            ctx->response().status() = qb::http::status::OK;
        }
        // Content-Type is always needed, for 200 or 206
        ctx->response().set_header("Content-Type", mime_type);
        ctx->response().set_header("Content-Length", std::to_string(length_to_read));
        // Length of actual data being sent

        if (_options.set_cache_control_header && !_options.cache_control_value.empty()) {
            ctx->response().set_header("Cache-Control", _options.cache_control_value);
        }

        // Only set Accept-Ranges if range requests are enabled.
        if (_options.enable_range_requests) {
            ctx->response().set_header("Accept-Ranges", "bytes");
        }

        if (is_head_request) {
            ctx->response().body().clear(); // Ensure body is empty for HEAD
            ctx->complete(AsyncTaskResult::COMPLETE);
            return;
        }

        // Seek to the correct offset if it's a range request
        if (is_range_request) {
            if (!file_stream.seek(static_cast<std::uintmax_t>(offset))) {
                // The head is set: its length and range would describe a body this answer does not carry.
                replace_body_with_error(ctx->response(), qb::http::status::INTERNAL_SERVER_ERROR, "Error seeking in file for range request");
                ctx->complete(AsyncTaskResult::COMPLETE);
                return;
            }
        }

        if (streams(length_to_read)) {
            serve_streamed(ctx, std::move(file_stream), static_cast<std::uintmax_t>(length_to_read));
            return;
        }

        // Efficiently read file to response body's underlying pipe
        if (!read_into_body(ctx->response(), file_stream, length_to_read)) {
            // The file failed or came up short under the read (it shrank since it was measured): the head is set, and
            // its length and range would describe a body this answer does not carry.
            replace_body_with_error(ctx->response(), qb::http::status::INTERNAL_SERVER_ERROR, "Error reading file content for range/full");
            ctx->complete(AsyncTaskResult::COMPLETE);
            return;
        }

        ctx->complete(AsyncTaskResult::COMPLETE);
    }

    std::string
    name() const override {
        return _name;
    }

    void
    cancel() override {
        // Nothing to stop here: a body read whole is read synchronously, and a streamed one stops at its stream, which
        // the context's cancellation reaches (Huly QB-101).
    }

private:
    StaticFilesOptions _options;
    std::string        _name;

    /// The root as the text of an error says it: `path::string()` would throw in its place for a name the code page lacks.
    [[nodiscard]] std::string
    root_text() const {
        return internal::utf8_from_path(_options.root_directory).value_or("?");
    }

    /// Whether the session could stream the response to `ctx` now (Huly QB-101): it offers the streaming hooks
    /// (HTTP/1.1) and answers this context. The same question `begin_stream()` asks first.
    [[nodiscard]] static bool
    session_can_stream([[maybe_unused]] Context<SessionType> &ctx) {
        if constexpr (streaming_session<SessionType>) {
            const auto session = ctx.session();
            return session && session->stream_can_answer(ctx);
        } else {
            return false;
        }
    }

    /**
     * @brief Serve a body of `length` bytes from `file` (positioned at its first byte) through a stream (Huly QB-101).
     * @details The head leaves at `begin_stream()`, the file follows as the connection drains. The head may be one a
     *          stream cannot carry -- a `PRE_RESPONSE_SEND` hook set a status without a body, dropped the length of
     *          an HTTP/1.0 answer, added a framing header; an earlier middleware set a `Transfer-Encoding`: the stream
     *          is then buffered, and the body is read whole after all (`read_whole_under_cap()`).
     */
    void
    serve_streamed([[maybe_unused]] ContextPtr const &ctx, [[maybe_unused]] internal::StaticFileSource file,
                   [[maybe_unused]] std::uintmax_t length) {
        if constexpr (streaming_session<SessionType>) {
            ctx->response().body().clear(); // the file is the body: one an earlier middleware left would lead the stream
            auto stream = ctx->begin_stream();
            if (!stream) {
                // Refused. A hook ended the request, or an earlier middleware completed it and still called next(): a
                // live request whose answer no other stream owns is read whole, as it was before streaming.
                if (!ctx->is_cancelled() && !ctx->is_completed() && !ctx->stream()) {
                    read_whole_under_cap(ctx->response(), file, length);
                    ctx->complete(AsyncTaskResult::COMPLETE);
                }
                return;
            }
            if (stream->framing() == stream_framing::buffered) {
                read_whole_under_cap(ctx->response(), file, length);
                stream->end(); // buffered: the response leaves whole, through the ordinary completion
                return;
            }
            // The stall watch (Huly QB-1212): a client that stops taking bytes frees the file and the stream at the
            // idle deadline; a rate floor, when one is set, cuts one that takes too few. A stream's own setting, made
            // by an earlier middleware once its next() returns (nothing runs behind this one for a streamed file),
            // replaces these: armed already, the watch takes a change at once.
            stream->set_idle_deadline(_options.stream_idle_deadline);
            if (stream->ended())
                return;
            if (_options.stream_min_rate != 0) {
                stream->set_min_rate(_options.stream_min_rate, _options.stream_min_rate_window);
                if (stream->ended())
                    return;
            }
            std::make_shared<internal::StaticFileStreamer<SessionType>>(std::move(stream), std::move(file), length)->run();
        }
    }

    /// The body of an answer the session sends whole although it was meant to stream -- a hook made the stream
    /// buffered, or `begin_stream()` refused it: read whole, under the bound of every body read whole. For a status a
    /// hook made bodiless it is not read, and the file's length, type and range go with it, as the middleware's own
    /// 304 drops them -- a later cancellation would otherwise answer 503 under the file's length.
    void
    read_whole_under_cap(Response &response, internal::StaticFileSource &file, std::uintmax_t length) const {
        if (detail::status_carries_no_body(static_cast<int>(response.status().code()))) {
            response.remove_header("Content-Length");
            response.remove_header("Content-Type");
            response.remove_header("Content-Range");
            return;
        }
        if (_options.max_file_size != 0 && length > _options.max_file_size)
            replace_body_with_error(response, qb::http::status::PAYLOAD_TOO_LARGE, "File exceeds configured max_file_size");
        else if (!read_into_body(response, file, static_cast<long long>(length)))
            replace_body_with_error(response, qb::http::status::INTERNAL_SERVER_ERROR, "Error reading file content for range/full");
    }

    /// Read `length` bytes of `file` into the response body; `false`, the body cleared, when the file cannot give them.
    [[nodiscard]] static bool
    read_into_body(Response &response, internal::StaticFileSource &file, long long length) {
        auto &pipe = response.body().raw();
        pipe.clear();
        if (length > 0) {
            pipe.allocate_back(static_cast<size_t>(length));
            if (!file.read(pipe.begin(), static_cast<std::size_t>(length))) {
                pipe.clear();
                return false;
            }
        }
        return true;
    }

    /// An error answer in place of a body whose head was already set: the headers set after the size checks -- the
    /// framing, the range, the caching policy -- and a framing or coding a hook added are dropped, so the answer is
    /// the one those checks give.
    static void
    replace_body_with_error(Response &response, qb::http::status status, std::string_view message) {
        response.status() = status;
        response.remove_header("Content-Length");
        response.remove_header("Transfer-Encoding");
        response.remove_header("Content-Encoding");
        response.remove_header("Content-Range");
        response.remove_header("Cache-Control");
        response.set_header("Content-Type", "text/plain; charset=utf-8");
        response.body() = std::string(message);
    }

    void
    send_error_response(ContextPtr ctx, qb::http::status status, const std::string &message) {
        ctx->response().status() = status;
        ctx->response().set_header("Content-Type", "text/plain; charset=utf-8");
        // For HEAD requests with errors, body should still be set for consistency,
        // but it won't be sent by the underlying transport.
        // Or, one might choose to clear it if is_head_request.
        // The current qb::http::Server logic likely handles not sending body for HEAD.
        ctx->response().body() = message;
        ctx->complete(AsyncTaskResult::COMPLETE);
    }

    void
    send_not_modified_response(ContextPtr ctx) {
        ctx->response().status() = qb::http::status::NOT_MODIFIED;
        // Key headers for 304: Date, ETag (if used), Cache-Control, Expires, Vary.
        // Content-* headers should be omitted.
        // The ETag and Last-Modified headers would have already been set by the calling logic.
        // Cache-Control would also have been set if applicable.
        // Ensure Content-Type, Content-Length, etc. are cleared or not sent for 304.
        // The qb::http::Response class or server layer should handle this distinction.
        // For safety, we can clear them here from the perspective of the middleware's responsibility.
        // remove_header, not a raw erase: the typed content_type() a previous read cached follows the
        // raw map only through the typed mutators (Huly QB-1068).
        ctx->response().remove_header("Content-Type");
        ctx->response().headers().erase("Content-Length");
        // Add other headers that should be removed for 304?
        // Transfer-Encoding, Content-Encoding?
        // For now, these two are the most critical.
        ctx->response().body().clear();
        ctx->complete(AsyncTaskResult::COMPLETE);
    }

    void
    send_range_not_satisfiable_response(ContextPtr ctx, long long total_file_size) {
        ctx->response().status() = qb::http::status::RANGE_NOT_SATISFIABLE;
        ctx->response().set_header("Content-Range", "bytes */" + std::to_string(total_file_size));
        // According to RFC 7231, a 416 response SHOULD NOT include other representation metadata.
        // Content-Type is often omitted or kept minimal.
        ctx->response().remove_header("Content-Type"); // Remove if previously set; the typed mutator (Huly QB-1068)
        ctx->response().headers().erase("ETag");
        ctx->response().headers().erase("Last-Modified");
        ctx->response().body().clear();
        ctx->complete(AsyncTaskResult::COMPLETE);
    }
};

/**
 * @brief Factory function to create a StaticFilesMiddleware instance.
 * @tparam SessionType The session type.
 * @param options Configuration options for serving static files.
 * @param name Optional name for the middleware.
 * @return A shared pointer to the created StaticFilesMiddleware.
 */
template <typename SessionType>
std::shared_ptr<StaticFilesMiddleware<SessionType>>
static_files_middleware(StaticFilesOptions options, const std::string &name = "StaticFilesMiddleware") {
    return std::make_shared<StaticFilesMiddleware<SessionType>>(std::move(options), name);
}
} // namespace qb::http
