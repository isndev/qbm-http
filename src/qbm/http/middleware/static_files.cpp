/**
 * @file qbm/http/middleware/static_files.cpp
 * @brief Out-of-line definitions for the static-file serving middleware.
 *
 * Houses the non-template helper bodies declared in `static_files.h`: the
 * `StaticFilesOptions` constructor and the `qb::http::internal` filesystem,
 * MIME, ETag, range-parsing and directory-listing helpers. The
 * `StaticFilesMiddleware` class template and the `static_files_middleware`
 * factory template remain header-only by design.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include "./static_files.h"

#include <cstdio> // SEEK_SET
#include <fcntl.h>
#include <limits>
#include <ratio>
#include <sys/stat.h>
#include <sys/types.h>
#include <type_traits>
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <io.h> // _lseeki64, _fstat64 on the descriptor qb-io wraps its HANDLE in
#include <windows.h>
#else
#include <cerrno>
#include <dirent.h> // the entries of a listing: each_entry()
#include <memory>
#include <unistd.h> // lseek
#endif

namespace qb::http {

StaticFilesOptions::StaticFilesOptions(std::filesystem::path root_dir)
    : root_directory(std::move(root_dir)) {
    // Pre-populate with common MIME types
    mime_types[".html"]  = "text/html; charset=utf-8";
    mime_types[".htm"]   = "text/html; charset=utf-8";
    mime_types[".css"]   = "text/css; charset=utf-8";
    mime_types[".js"]    = "application/javascript; charset=utf-8";
    mime_types[".json"]  = "application/json; charset=utf-8";
    mime_types[".xml"]   = "application/xml; charset=utf-8";
    mime_types[".txt"]   = "text/plain; charset=utf-8";
    mime_types[".jpg"]   = "image/jpeg";
    mime_types[".jpeg"]  = "image/jpeg";
    mime_types[".png"]   = "image/png";
    mime_types[".gif"]   = "image/gif";
    mime_types[".svg"]   = "image/svg+xml";
    mime_types[".ico"]   = "image/x-icon";
    mime_types[".woff"]  = "font/woff";
    mime_types[".woff2"] = "font/woff2";
    mime_types[".ttf"]   = "font/ttf";
    mime_types[".eot"]   = "application/vnd.ms-fontobject";
    mime_types[".otf"]   = "font/otf";
    mime_types[".pdf"]   = "application/pdf";
    mime_types[".zip"]   = "application/zip";
    mime_types[".gz"]    = "application/gzip";
    mime_types[".tar"]   = "application/x-tar";
    mime_types[".mp4"]   = "video/mp4";
    mime_types[".webm"]  = "video/webm";
    mime_types[".mp3"]   = "audio/mpeg";
    mime_types[".ogg"]   = "audio/ogg";
    mime_types[".wav"]   = "audio/wav";
}

namespace internal {

std::optional<std::filesystem::path>
path_from_utf8(std::string_view octets) {
#ifdef _WIN32
    try {
        return std::filesystem::path{std::u8string_view{reinterpret_cast<const char8_t *>(octets.data()), octets.size()}};
    } catch (const std::system_error &) { // not UTF-8
        return std::nullopt;
    }
#else
    return std::filesystem::path{octets};
#endif
}

std::optional<std::string>
utf8_from_path(const std::filesystem::path &path) {
#ifdef _WIN32
    try {
        const std::u8string octets = path.u8string();
        return std::string{reinterpret_cast<const char *>(octets.data()), octets.size()};
    } catch (const std::system_error &) { // UTF-16 only Windows takes: an unpaired surrogate
        return std::nullopt;
    }
#else
    return path.string();
#endif
}

bool
is_link(const std::filesystem::path &path) noexcept {
#ifdef _WIN32
    const DWORD attributes = ::GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0)
        return false;
    // A reparse point is a link where its tag says that it stands for another name: a symbolic link, a junction. The
    // others are the file itself, which a filter reads from elsewhere -- deduplicated, compressed, kept in a cloud.
    const HANDLE entry = ::CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                       OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (entry == INVALID_HANDLE_VALUE)
        return true; // which of the two cannot be read, and what asks refuses links
    FILE_ATTRIBUTE_TAG_INFO info{};
    const bool              told = ::GetFileInformationByHandleEx(entry, FileAttributeTagInfo, &info, sizeof(info)) != 0;
    ::CloseHandle(entry);
    return !told || IsReparseTagNameSurrogate(info.ReparseTag);
#else
    std::error_code ec;
    const auto      status = std::filesystem::symlink_status(path, ec);
    return !ec && std::filesystem::is_symlink(status);
#endif
}

namespace {
/// @p modified on the system clock, by arithmetic. libc++ and libstdc++ give their file_clock a to_sys(); `clock_cast`
/// would name all three, but libc++ has none. Microsoft's library has to_utc() alone, and what goes through utc_clock
/// reads the table of leap seconds, from the system's time zone database, which a system may not have: its file clock is
/// the FILETIME, 100 ns ticks since 1601-01-01, a fixed number of days before system_clock's 1970-01-01.
template <typename FileClock>
[[nodiscard]] std::chrono::sys_seconds
to_system_second(std::chrono::time_point<FileClock, std::chrono::seconds> modified) noexcept {
    if constexpr (requires { FileClock::to_sys(modified); }) {
        return FileClock::to_sys(modified);
    } else {
        static_assert(std::is_same_v<typename FileClock::period, std::ratio<1, 10'000'000>>, "this file clock is no FILETIME");
        return std::chrono::sys_seconds{
            modified.time_since_epoch() + std::chrono::seconds{qb::date::from_ymd(1601, 1, 1).days_since_epoch() * 86400}
        };
    }
}
} // namespace

std::chrono::sys_seconds
file_time_to_second(std::filesystem::file_time_type modified) noexcept {
    // Cut to the second first: the seconds of any file clock are in the range of the system clock's, its ticks are not.
    return to_system_second(std::chrono::floor<std::chrono::seconds>(modified));
}

std::string
last_modified_date(std::chrono::sys_seconds modified) {
    using clock           = std::chrono::system_clock;
    constexpr auto second = [](std::int64_t year) {
        return std::chrono::sys_seconds{std::chrono::seconds{qb::date::from_ymd(year, 1, 1).days_since_epoch() * 86400}};
    };
    if (modified < second(1) || modified >= second(10000) || modified < std::chrono::ceil<std::chrono::seconds>(clock::time_point::min())
        || modified > std::chrono::floor<std::chrono::seconds>(clock::time_point::max()))
        return {};
    return qb::http::date::to_string(clock::time_point{modified});
}

bool
if_range_matches(std::string_view validator, std::string_view current_etag) noexcept {
    validator    = trim_optional_whitespace(validator);
    current_etag = trim_optional_whitespace(current_etag);
    // Equality alone would accept two weak validators (or two dates). A strong
    // entity-tag is one quoted opaque value; quoted lists are not a single tag.
    if (validator.size() < 2 || validator.front() != '"' || validator.back() != '"' || validator != current_etag)
        return false;
    for (const unsigned char c : validator.substr(1, validator.size() - 2)) {
        if (c == '"' || c < 0x21 || c == 0x7f)
            return false;
    }
    return true;
}

bool
if_none_match_contains(std::string_view if_none_match, std::string_view current_etag) noexcept {
    if_none_match = trim_optional_whitespace(if_none_match);
    if (if_none_match == "*") {
        return true;
    }

    current_etag = trim_optional_whitespace(current_etag);
    if (current_etag.size() > 2 && current_etag.substr(0, 2) == "W/") {
        current_etag.remove_prefix(2);
    }

    while (!if_none_match.empty()) {
        const auto comma_pos = if_none_match.find(',');
        auto candidate = trim_optional_whitespace(comma_pos == std::string_view::npos ? if_none_match : if_none_match.substr(0, comma_pos));

        if (candidate == "*") {
            return true;
        }

        if (candidate.size() > 2 && candidate.substr(0, 2) == "W/") {
            candidate.remove_prefix(2);
        }

        if (candidate == current_etag) {
            return true;
        }

        if (comma_pos == std::string_view::npos) {
            break;
        }
        if_none_match.remove_prefix(comma_pos + 1);
    }

    return false;
}

std::filesystem::path
sanitize_and_resolve_path(const std::filesystem::path &base_path, std::string_view original_relative_path_sv) {
    // base_path is assumed to be canonical already from StaticFilesMiddleware constructor
    const std::filesystem::path &canonical_base_path = base_path;

    // (1) URL-decode path bytes. A literal '+' is valid in a URI path
    // and must not be interpreted as a space.
    std::string decoded = qb::http::utility::decode_path_component(original_relative_path_sv);

    // (2) A NUL byte inside a path is never legitimate for static-file
    // serving. Reject immediately rather than relying on OS-specific
    // APIs to notice the truncation.
    if (decoded.find('\0') != std::string::npos) {
        return {};
    }

    std::string_view decoded_view{decoded};

    const size_t     first_char_pos    = decoded_view.find_first_not_of('/');
    std::string_view path_to_append_sv = (first_char_pos == std::string_view::npos) ? std::string_view{} : decoded_view.substr(first_char_pos);

    const auto named = path_from_utf8(path_to_append_sv);
    if (!named) {
        return {};
    }
    const std::filesystem::path &relative_candidate = *named;

    // (3) After stripping the leading slashes the path must be relative.
    // If the platform interprets the remainder as absolute (e.g. a
    // Windows drive letter sneaked in via encoding) we refuse.
    if (relative_candidate.is_absolute()) {
        return {};
    }

    std::filesystem::path relative_part = relative_candidate.lexically_normal();

    std::filesystem::path combined_path;
    if (relative_part.empty() || relative_part == std::filesystem::path(".")) {
        combined_path = canonical_base_path; // Accessing the root itself
    } else {
        combined_path = canonical_base_path / relative_part;
    }

    // (4) Resolve symlinks, `.` and `..` against the real filesystem.
    std::error_code       ec_canonical;
    std::filesystem::path fully_resolved_path = std::filesystem::weakly_canonical(combined_path, ec_canonical);

    if (ec_canonical == std::errc::not_enough_memory)
        throw std::bad_alloc(); // no path outside the base: a request answered 500, not 403 (Huly QB-1284)
    if (ec_canonical) {
        return {};
    }

    // (5) Prefix check with separator boundary. A base that already ends with a separator -- a
    //     filesystem root, "/" or "C:\" -- carries the boundary itself: the character after it
    //     starts the child's name, and demanding another separator there refused every file
    //     below a root (Huly QB-542).
    //     Compared as the system holds them: a name its code page lacks has no narrow string on Windows.
    const auto &resolved_str = fully_resolved_path.native();
    const auto &base_str     = canonical_base_path.native();
    const auto  is_separator = [](std::filesystem::path::value_type c) noexcept {
        return c == '/' || c == std::filesystem::path::preferred_separator;
    };

    if (resolved_str.starts_with(base_str)) {
        if (resolved_str.length() == base_str.length()) {
            return fully_resolved_path; // base itself
        }
        if (is_separator(base_str.back()) || is_separator(resolved_str[base_str.length()])) {
            return fully_resolved_path;
        }
    }

    return {}; // Path escapes the base directory.
}

std::string
get_mime_type_for_file(const std::filesystem::path &file_path, const StaticFilesOptions &opts) {
    std::string ext = utf8_from_path(file_path.extension()).value_or(std::string{});
    if (!ext.empty()) {
        // Locale-independent ASCII lowercasing: file extensions are
        // ASCII by contract, we explicitly avoid std::tolower whose
        // behaviour varies with the current C locale.
        for (char &c : ext) {
            const unsigned char uc = static_cast<unsigned char>(c);
            if (uc >= 'A' && uc <= 'Z') {
                c = static_cast<char>(uc | 0x20);
            }
        }
        auto it = opts.mime_types.find(ext);
        if (it != opts.mime_types.end()) {
            return it->second;
        }
    }
    return opts.default_mime_type;
}

std::optional<std::pair<long long, long long>>
parse_byte_range(std::string_view range_header_value, long long total_file_size) noexcept {
    if (total_file_size <= 0) {
        return std::nullopt;
    }

    constexpr std::string_view prefix = "bytes=";
    if (!range_header_value.starts_with(prefix)) {
        return std::nullopt;
    }
    const std::string_view range_spec = range_header_value.substr(prefix.size());
    if (range_spec.empty()) {
        return std::nullopt;
    }

    // Multi-range is not supported and must be rejected, not silently
    // interpreted as the first range only.
    if (range_spec.find(',') != std::string_view::npos) {
        return std::nullopt;
    }

    const auto dash_pos = range_spec.find('-');
    if (dash_pos == std::string_view::npos) {
        return std::nullopt;
    }

    // Strictly parse a non-negative decimal integer (digits only, no
    // sign, no whitespace, no leading zeroes tolerated).
    const auto parse_u64 = [](std::string_view token) -> std::optional<long long> {
        if (token.empty()) {
            return std::nullopt;
        }
        long long value = 0;
        for (char c : token) {
            if (c < '0' || c > '9') {
                return std::nullopt;
            }
            const long long digit = c - '0';
            // Overflow guard: LLONG_MAX / 10 - 1 to leave headroom.
            if (value > (std::numeric_limits<long long>::max() - digit) / 10) {
                return std::nullopt;
            }
            value = value * 10 + digit;
        }
        return value;
    };

    const std::string_view start_tok = range_spec.substr(0, dash_pos);
    const std::string_view end_tok   = range_spec.substr(dash_pos + 1);

    if (!start_tok.empty() && !end_tok.empty()) {
        const auto start_opt = parse_u64(start_tok);
        const auto end_opt   = parse_u64(end_tok);
        if (!start_opt || !end_opt)
            return std::nullopt;
        long long start = *start_opt;
        long long end   = *end_opt;
        if (start > end || start >= total_file_size)
            return std::nullopt;
        end = std::min(end, total_file_size - 1);
        return std::make_pair(start, (end - start) + 1);
    }

    if (!start_tok.empty()) {
        const auto start_opt = parse_u64(start_tok);
        if (!start_opt)
            return std::nullopt;
        long long start = *start_opt;
        if (start >= total_file_size)
            return std::nullopt;
        return std::make_pair(start, total_file_size - start);
    }

    const auto suffix_opt = parse_u64(end_tok);
    if (!suffix_opt)
        return std::nullopt;

    const long long suffix = *suffix_opt;
    if (suffix <= 0)
        return std::nullopt;
    if (suffix >= total_file_size) {
        return std::make_pair(0LL, total_file_size);
    }
    return std::make_pair(total_file_size - suffix, suffix);
}

namespace {
/// What a listing tells of one entry.
struct ListedEntry {
    std::string                             name; ///< in UTF-8
    bool                                    is_directory = false;
    std::optional<std::uintmax_t>           size;     ///< of a regular file
    std::optional<std::chrono::sys_seconds> modified; ///< the second it falls in
};

/// Calls @p told with each entry of @p directory, in the file system's order. One whose name no URL reaches, or that cannot be
/// read, is passed over: its error is its own (Huly QB-1284). The answer is what stopped the reading of the directory itself.
template <typename Told>
[[nodiscard]] std::error_code
each_entry(const std::filesystem::path &directory, Told const &told) {
#ifdef _WIN32
    std::error_code ec;
    for (std::filesystem::directory_iterator entries(directory, ec); !ec && entries != std::filesystem::directory_iterator{};
         entries.increment(ec)) {
        const auto &entry = *entries;
        auto        name  = utf8_from_path(entry.path().filename());
        if (!name)
            continue;
        ListedEntry listed;
        listed.name = std::move(*name);
        std::error_code entry_ec;
        listed.is_directory = entry.is_directory(entry_ec);
        if (entry_ec)
            continue;
        if (entry.is_regular_file(entry_ec)) {
            if (const auto size = std::filesystem::file_size(entry, entry_ec); !entry_ec)
                listed.size = size;
        }
        if (const auto modified = std::filesystem::last_write_time(entry, entry_ec); !entry_ec)
            listed.modified = file_time_to_second(modified);
        told(listed);
    }
    return ec;
#else
    // Not std::filesystem::directory_iterator: libstdc++ makes the path of each entry in a function it declares noexcept, and
    // ends the program when there is no memory for one (Huly QB-1284).
    struct Closes {
        void
        operator()(DIR *opened) const noexcept {
            ::closedir(opened);
        }
    };
    const std::unique_ptr<DIR, Closes> opened{::opendir(directory.c_str())};
    if (!opened)
        return {errno, std::generic_category()};
    for (;;) {
        errno                   = 0;
        const auto *const entry = ::readdir(opened.get());
        if (entry == nullptr)
            return {errno, std::generic_category()}; // 0 at the end
        const std::string_view name{entry->d_name};
        if (name == "." || name == "..")
            continue;
        struct stat st{};
        const bool  read = ::fstatat(::dirfd(opened.get()), entry->d_name, &st, 0) == 0; // through a link, to what it names
        if (!read && (entry->d_type == DT_UNKNOWN || entry->d_type == DT_LNK))
            continue;
        ListedEntry listed;
        listed.name         = name;
        listed.is_directory = read ? S_ISDIR(st.st_mode) : entry->d_type == DT_DIR;
        if (read && S_ISREG(st.st_mode))
            listed.size = static_cast<std::uintmax_t>(st.st_size);
        if (read)
            listed.modified = std::chrono::sys_seconds{std::chrono::seconds{st.st_mtime}};
        told(listed);
    }
#endif
}
} // namespace

std::string
generate_directory_listing_html(const std::filesystem::path &directory_path,
                                std::string_view             request_uri_path, // The original URI path for link construction
                                const StaticFilesOptions    &opts) {
    // Not a stream: refused its memory, one drops what it is given and goes on, and a page cut short left as if whole (Huly
    // QB-1284).
    std::string html;
    const auto  add = [&html](auto const &...parts) {
        (html.append(parts), ...);
    };

    const auto last_name = [](const std::filesystem::path &path) {
        return utf8_from_path(path.filename()).value_or("?");
    };
    std::string dir_display_name_str = last_name(directory_path);
    // If filename is empty (e.g. path was "/foo/") or "." (e.g. path was "/foo/."), try parent's filename.
    if ((dir_display_name_str.empty() || dir_display_name_str == ".") && directory_path.has_parent_path()) {
        // For a path like "/base/subdir/." or "/base/subdir/", parent_path is "/base/subdir", filename is "subdir"
        // For a path like "/base/.", parent_path is "/base", filename is "base"
        // For root like "/.", parent_path is "/", filename is "" or "/" depending on system.
        // We need to be careful if directory_path itself is the root_directory.
        std::filesystem::path parent_of_current_dir = directory_path.parent_path();
        if (directory_path.lexically_normal() == opts.root_directory.lexically_normal()
            || (parent_of_current_dir.empty() || parent_of_current_dir == directory_path)) {
            // at root
            // If it's the root directory of the static files, display a generic name or root indicator
            dir_display_name_str = last_name(opts.root_directory); // or simply "/" or "Root"
            if (dir_display_name_str.empty() || dir_display_name_str == ".")
                dir_display_name_str = "/";
        } else {
            dir_display_name_str = last_name(parent_of_current_dir);
        }
    }
    if (dir_display_name_str.empty() && request_uri_path.length() > 1) {
        // Fallback for root if path was "/"
        dir_display_name_str = "/";
    }

    add("<!DOCTYPE html>\n<html>\n<head>\n<meta charset=\"utf-8\">\n", "<title>Index of ", utility::escape_html(dir_display_name_str),
        "</title>\n",
        "<style>body{font-family: sans-serif;} table{border-collapse: collapse; width:80%; margin: 20px auto;} th,td{border:1px solid "
        "#ddd; padding:8px; text-align:left;} th{background-color:#f2f2f2;} a{text-decoration:none; color:#007bff;} "
        "a:hover{text-decoration:underline;}</style>\n",
        "</head>\n<body>\n", "<h1>Index of ", utility::escape_html(dir_display_name_str), "</h1>\n",
        "<table>\n<tr><th>Name</th><th>Size</th><th>Last Modified</th></tr>\n");

    // Normalize request_uri_path: ensure it ends with a slash for correct relative links. The
    // path is the request's own (already percent-encoded) bytes and may legally hold '&': it is
    // escaped for the attribute it is written into, '%' untouched, so `&copy;` stays a path and
    // never becomes a character reference (Huly QB-543).
    std::string base_link_path = std::string(request_uri_path);
    // A link that begins with `//` is a network-path reference: the browser leaves for the host its first
    // segment names. A request path may begin so -- `//` is an origin-form path (Huly QB-1177) -- and one
    // slash leads every link.
    if (const auto first = base_link_path.find_first_not_of('/'); first == std::string::npos) {
        base_link_path = "/";
    } else if (first > 1) {
        base_link_path.erase(0, first - 1);
    }
    if (base_link_path.empty() || base_link_path.back() != '/') {
        base_link_path += '/';
    }
    base_link_path = utility::escape_html(base_link_path);

    // Parent directory link, if not at the root_directory of the options
    if (directory_path != opts.root_directory && directory_path.has_parent_path()) {
        add("<tr><td><a href=\"../\">../</a></td><td>-</td><td>-</td></tr>\n");
    }

    const auto stopped = each_entry(directory_path, [&](ListedEntry const &entry) {
        const std::string_view slash = entry.is_directory ? "/" : "";
        const std::string      date  = entry.modified ? last_modified_date(*entry.modified) : std::string{};
        add("<tr><td><a href=\"", base_link_path, utility::uri_encode_component(entry.name), slash, "\">", utility::escape_html(entry.name),
            slash, "</a></td><td>", entry.size ? std::to_string(*entry.size) : std::string("-"), "</td><td>",
            date.empty() ? std::string_view{"-"} : std::string_view{date}, "</td></tr>\n");
    });
    if (stopped) {
        // Error during iteration itself
        add("<tr><td colspan=\"3\">Error reading directory contents.</td></tr>\n");
    }

    add("</table>\n</body>\n</html>");
    return html;
}

// The file a body is read from (Huly QB-101): qb-io's descriptor, so that on Windows it is opened sharing delete (Huly
// QB-320) -- a download in flight no longer locks it against a rename or a removal. Binary on Windows, where a CRT
// descriptor opened without a mode would read in the process's default one (_fmode), text if it was set so.
bool
StaticFileSource::open(std::filesystem::path const &path) noexcept {
#ifdef _WIN32
    _file.open(path, _O_RDONLY | _O_BINARY);
#else
    _file.open(path, O_RDONLY);
#endif
    return _file.is_open();
}

bool
StaticFileSource::is_open() const noexcept {
    return _file.is_open();
}

long long
StaticFileSource::size() const noexcept {
    if (!_file.is_open())
        return -1;
#ifdef _WIN32
    struct _stat64 st{};
    if (::_fstat64(_file.native_handle(), &st) != 0)
        return -1;
#else
    struct stat st{};
    if (::fstat(_file.native_handle(), &st) != 0)
        return -1;
#endif
    return static_cast<long long>(st.st_size);
}

bool
StaticFileSource::seek(std::uintmax_t offset) noexcept {
    if (!_file.is_open() || offset > static_cast<std::uintmax_t>(std::numeric_limits<long long>::max()))
        return false;
#ifdef _WIN32
    return ::_lseeki64(_file.native_handle(), static_cast<__int64>(offset), SEEK_SET) == static_cast<__int64>(offset);
#else
    return ::lseek(_file.native_handle(), static_cast<off_t>(offset), SEEK_SET) == static_cast<off_t>(offset);
#endif
}

bool
StaticFileSource::read(char *data, std::size_t size) noexcept {
    // qb-io's read() returns what one system call gave: a regular file may give less than asked, and 0 at its end.
    while (size > 0) {
        const int n = _file.read(data, size);
        if (n <= 0)
            return false;
        data += n;
        size -= static_cast<std::size_t>(n);
    }
    return true;
}

} // namespace internal
} // namespace qb::http
