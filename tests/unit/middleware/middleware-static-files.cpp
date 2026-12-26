/**
 * @file qbm/http/tests/unit/middleware/middleware-static-files.cpp
 * @brief Unit tests for qb::http::StaticFilesMiddleware.
 *
 * Drives the real qb::http::Router<Session> synchronously over the shared
 * capturing MockMiddlewareSession against a temporary on-disk directory tree
 * (local filesystem I/O only — no daemon, no event loop, so this stays unit
 * tier). SetUp materialises a fixed tree (index.html, file1.txt, image.jpg, an
 * extension-less file, a subdir with its own index+css, empty.txt, a battery of
 * special-character filenames, an out-of-root file and two symlinks) and probes
 * two platform capabilities ONCE: symlink creation and filesystem
 * case-sensitivity.
 *
 * Coverage walks content-type/length, index serving, prefix stripping,
 * 404/403, HEAD, method passthrough, ETag / If-None-Match (incl. weak + wildcard
 * + anti-substring), Last-Modified / If-Modified-Since, conditional-GET
 * precedence, Range (partial / suffix / oversize-suffix / 416 / disabled),
 * Cache-Control, directory listing (incl. special-char + UTF-8 escaping),
 * MIME overrides, path normalisation, and a security suite (traversal,
 * percent-encoding, null-byte, symlink escape, oversize, reject-symlinks).
 *
 * The single-range `parse_byte_range` white-box cases live in their own pure
 * unit, unit/http1/range-parser.cpp.
 *
 * Capability handling (no silent green): if the platform cannot create symlinks,
 * the symlink suite hard-FAILs under CI (env `CI` set) and skips ONCE locally;
 * the case-sensitivity probe picks the single deterministic expected status.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <gtest/gtest.h>
#include <qb/uuid.h>

#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <map>
#include <memory>
#include <string>
#include <system_error>
#include <tuple>
#include <utility>
#include <vector>
#ifndef _WIN32
#include <fcntl.h> // AT_FDCWD
#include <sys/stat.h>
#if !defined(_WIN32)
#include <unistd.h> // geteuid
#endif
#endif

#include "../../shared/middleware_test_fixture.h"

#include <qbm/http/middleware/static_files.h>
#include <qbm/http/origin.h>
#include <qbm/http/routing/context.h>
#include <qbm/http/routing/router.h>

using qb::http::test::MockMiddlewareSession;

#ifdef __GLIBC__
#define QBM_STATIC_FILES_REALPATH 1
namespace static_files_test {
/// 0: every path is resolved. k > 0: the system has no memory for the k-th from now, and has some for the next ones.
int g_no_memory_in = 0;
} // namespace static_files_test

/// What the standard library resolves a path with, in the place of the C library's.
extern "C" char *
realpath(char const *path, char *resolved) noexcept {
    if (static_files_test::g_no_memory_in > 0 && --static_files_test::g_no_memory_in == 0) {
        errno = ENOMEM;
        return nullptr;
    }
    char *const made = ::canonicalize_file_name(path);
    if (made == nullptr || resolved == nullptr)
        return made;
    std::strcpy(resolved, made);
    std::free(made);
    return resolved;
}
#endif

namespace {

/** @brief True when running under CI (a missing OS capability must FAIL, not skip). */
[[nodiscard]] bool
running_on_ci() {
    const char *ci = std::getenv("CI");
    return ci != nullptr && ci[0] != '\0';
}

class StaticFilesMiddlewareTest : public ::testing::Test {
protected:
    std::shared_ptr<MockMiddlewareSession>                   _session;
    std::unique_ptr<qb::http::Router<MockMiddlewareSession>> _router;
    std::filesystem::path                                    _run_root_dir;
    std::filesystem::path                                    _test_root_dir;
    std::filesystem::path                                    _outside_file_path;
    std::filesystem::path _outside_root_file_path; ///< `<temp>/outside_root.txt`, the real escape target of the traversal tests.

    /// @brief Sentinel body that NO traversal test may ever serve (escape == bug).
    static constexpr const char *kOutsideRootSecret = "SECRET_OUTSIDE_ROOT_CONTENT";

    // --- One-shot platform capability probes (resolved in SetUp) -----------
    bool _symlinks_supported          = false; ///< OS allowed symlink creation in the temp tree.
    bool _filesystem_case_insensitive = false; ///< `/FILE1.TXT` resolves to `file1.txt` on this FS.

    void
    create_test_file(const std::filesystem::path &path, const std::string &content) {
        std::filesystem::create_directories(path.parent_path());
        std::ofstream outfile(path);
        ASSERT_TRUE(outfile.is_open()) << "Failed to open file for writing: " << path;
        outfile << content;
        outfile.close();
    }

    void
    SetUp() override {
        _session = std::make_shared<MockMiddlewareSession>();

        std::error_code ec;
        const auto      temp_dir = std::filesystem::temp_directory_path(ec);
        ASSERT_FALSE(ec) << "Failed to get temp directory path: " << ec.message();
        _run_root_dir      = temp_dir / ("static_files_mw_tests_" + uuids::to_string(qb::generate_random_uuid()));
        _test_root_dir     = _run_root_dir / "www";
        _outside_file_path = _run_root_dir / "outside_file.txt";
        // The escape TARGET the SecurityPathTraversal* tests actually reference:
        // `/../outside_root.txt` from the root resolves inside this run-owned parent.
        // It MUST exist with a known sentinel body so a regressed escape guard
        // that serves the real outside file is caught (instead of silently
        // passing because the file was missing -> 404).
        _outside_root_file_path = _run_root_dir / "outside_root.txt";

        std::filesystem::create_directories(_test_root_dir, ec);
        ASSERT_FALSE(ec) << "Failed to create test root directory: " << _test_root_dir << " (" << ec.message() << ")";

        create_test_file(_test_root_dir / "index.html", "Root Index HTML");
        create_test_file(_test_root_dir / "file1.txt", "Contents of file1.txt");
        create_test_file(_test_root_dir / "image.jpg", "JPG_BINARY_DATA");
        create_test_file(_test_root_dir / "no_extension_file", "File without extension");
        create_test_file(_test_root_dir / "subdir" / "index.html", "Subdir Index HTML");
        create_test_file(_test_root_dir / "subdir" / "file2.css", "/* CSS content for file2 */");
        create_test_file(_test_root_dir / "empty.txt", "");
        create_test_file(_test_root_dir / "file with spaces.txt", "File with spaces in name");
        create_test_file(_test_root_dir / "file plus.txt", "File with literal space");
        create_test_file(_test_root_dir / "file+plus.txt", "File with literal plus");
        create_test_file(_test_root_dir / "file&name.html", "File with ampersand");
        create_test_file(_test_root_dir / "file'quote.txt", "File with single quote");
#ifndef _WIN32
        create_test_file(_test_root_dir / "file\"double.txt", "File with double quote");
        create_test_file(_test_root_dir / "<tag>.xml", "File with tags");
        // UTF-8 multi-byte filename for directory-listing escaping coverage
        // (POSIX native path encoding is UTF-8; skipped on Windows where the
        // narrow path encoding differs and would mangle the byte sequence).
        create_test_file(_test_root_dir / std::filesystem::path(std::string("caf\xC3\xA9.txt")), "UTF-8 named file");
#endif

        create_test_file(_outside_file_path, "Contents of file outside root");
        create_test_file(_outside_root_file_path, kOutsideRootSecret);

        // --- Symlink capability probe (ONCE) -------------------------------
        std::error_code symlink_ec;
        std::filesystem::create_symlink(_outside_file_path, _test_root_dir / "symlink_to_outside.txt", symlink_ec);
        _symlinks_supported = !symlink_ec;
        if (_symlinks_supported) {
            std::filesystem::create_symlink(_test_root_dir / "file1.txt", _test_root_dir / "symlink_to_inside.txt", symlink_ec);
            _symlinks_supported = !symlink_ec;
        }

        _test_root_dir = std::filesystem::canonical(_test_root_dir, ec);
        ASSERT_FALSE(ec) << "Failed to get canonical path for test root: " << ec.message();

        // --- Case-sensitivity probe (ONCE) ---------------------------------
        // file1.txt definitely exists; does an upper-cased lookup resolve to it?
        std::error_code probe_ec;
        _filesystem_case_insensitive = std::filesystem::exists(_test_root_dir / "FILE1.TXT", probe_ec) && !probe_ec;
    }

    void
    TearDown() override {
        std::error_code ec;
        std::filesystem::remove_all(_run_root_dir, ec);
    }

    /**
     * @brief Symlink-capability guard for the symlink suite.
     * @return true if symlinks are available and the caller may proceed; false if the
     *         caller must `GTEST_SKIP()` from its own body.
     * @details GTEST_SKIP()/FAIL() expand to a bare `return`, so they only short-circuit
     *          the function they are written in — calling GTEST_SKIP() from THIS helper
     *          would return from the helper and let the test body run on anyway (the bug
     *          this replaces). So the CI-required failure is raised here via ADD_FAILURE()
     *          (which records a failure WITHOUT an early return), and the actual skip is
     *          left to the test body via the returned bool.
     */
    [[nodiscard]] bool
    symlinks_available_or_fail_on_ci(const char *what) {
        if (_symlinks_supported) {
            return true;
        }
        if (running_on_ci()) {
            ADD_FAILURE() << "Symlink creation is unavailable but required on CI for: " << what
                          << " — the path-escape defence cannot be left untested.";
        }
        return false; // caller must GTEST_SKIP() from its body
    }

    qb::http::Request
    create_request(qb::http::method method = qb::http::method::GET, const std::string &target_path = "/",
                   const std::map<std::string, std::string> &headers_map = {}) {
        qb::http::Request req;
        req.method() = method;
        try {
            req.uri() = qb::io::uri("http://localhost" + target_path);
        } catch (const std::exception &e) {
            ADD_FAILURE() << "URI parse failure: " << target_path << " (" << e.what() << ")";
            req.uri() = qb::io::uri("/_ERROR_URI_");
        }
        for (const auto &header_pair : headers_map) {
            req.set_header(header_pair.first, header_pair.second);
        }
        req.major_version = 1;
        req.minor_version = 1;
        return req;
    }

    /// @brief A traversal attempt must be DENIED, and must NEVER serve the real
    /// outside-root file. FORBIDDEN/NOT_FOUND is the pass case; if the middleware
    /// answered OK the served body MUST NOT be the outside-root sentinel (which
    /// would mean the escape guard let the request out of the root).
    void
    expect_traversal_denied() {
        const auto st = _session->_response.status();
        EXPECT_TRUE(st == qb::http::status::FORBIDDEN || st == qb::http::status::NOT_FOUND) << "Status was: " << st;
        if (st == qb::http::status::FORBIDDEN) {
            EXPECT_EQ(_session->_response.body().as<std::string>(), "Forbidden");
        }
        if (st == qb::http::status::OK) {
            EXPECT_NE(_session->_response.body().as<std::string>(), kOutsideRootSecret)
                << "Path traversal escaped the root and served outside_root.txt!";
        }
        EXPECT_FALSE(_session->_final_handler_called);
    }

    qb::http::RouteHandlerFn<MockMiddlewareSession>
    dummy_final_handler() {
        return [this](std::shared_ptr<qb::http::Context<MockMiddlewareSession>> ctx) {
            if (_session)
                _session->_final_handler_called = true;
            // Reaching this means the middleware did NOT serve/short-circuit.
            ctx->response().status() = qb::http::status::NOT_IMPLEMENTED;
            ctx->response().body()   = "Dummy final handler reached - middleware did not complete.";
            ctx->complete();
        };
    }

    qb::http::RouteHandlerFn<MockMiddlewareSession>
    passthrough_expectant_handler() {
        return [this](std::shared_ptr<qb::http::Context<MockMiddlewareSession>> ctx) {
            if (_session)
                _session->_final_handler_called = true;
            ctx->response().status() = qb::http::status::OK;
            ctx->response().body()   = "Passthrough handler reached.";
            ctx->complete();
        };
    }

    void
    configure_router_and_run(std::shared_ptr<qb::http::StaticFilesMiddleware<MockMiddlewareSession>> sf_mw, qb::http::Request request,
                             bool expect_middleware_to_complete = true) {
        _router = std::make_unique<qb::http::Router<MockMiddlewareSession>>();
        _router->use(sf_mw);
        if (expect_middleware_to_complete) {
            _router->get("/*catch_all", dummy_final_handler());
        } else {
            _router->get(std::string(request.uri().path()), passthrough_expectant_handler());
        }
        _router->compile();
        _session->reset();
        _router->route(_session, std::move(request));
    }

    std::shared_ptr<qb::http::StaticFilesMiddleware<MockMiddlewareSession>>
    make_mw(const qb::http::StaticFilesOptions &options) {
        return qb::http::static_files_middleware<MockMiddlewareSession>(options);
    }
};

// --- Basic serving ---------------------------------------------------------

TEST_F(StaticFilesMiddlewareTest, ServeTextFile) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/file1.txt"));

    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(_session->_response.body().as<std::string>(), "Contents of file1.txt");
    EXPECT_EQ(std::string(_session->_response.header("Content-Type")), "text/plain; charset=utf-8");
    EXPECT_EQ(std::string(_session->_response.header("Content-Length")), std::to_string(std::string("Contents of file1.txt").length()));
    EXPECT_FALSE(_session->_final_handler_called);
}

TEST_F(StaticFilesMiddlewareTest, NormalGetAdvertisesAcceptRanges) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_range_requests(true); // default, but pin it
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/file1.txt"));

    // A plain 200 with ranges enabled must advertise Accept-Ranges: bytes.
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(std::string(_session->_response.header("Accept-Ranges")), "bytes");
}

TEST_F(StaticFilesMiddlewareTest, PathDecodePreservesLiteralPlus) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    auto                         sf_mw = make_mw(options);

    configure_router_and_run(sf_mw, create_request(qb::http::method::GET, "/file+plus.txt"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(_session->_response.body().as<std::string>(), "File with literal plus");

    configure_router_and_run(sf_mw, create_request(qb::http::method::GET, "/file%2Bplus.txt"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(_session->_response.body().as<std::string>(), "File with literal plus");

    configure_router_and_run(sf_mw, create_request(qb::http::method::GET, "/file%20plus.txt"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(_session->_response.body().as<std::string>(), "File with literal space");
}

TEST_F(StaticFilesMiddlewareTest, ServeImageFile) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/image.jpg"));

    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(std::string(_session->_response.header("Content-Type")), "image/jpeg");
    EXPECT_EQ(_session->_response.body().as<std::string>(), "JPG_BINARY_DATA");
    EXPECT_FALSE(_session->_final_handler_called);
}

TEST_F(StaticFilesMiddlewareTest, ServeRootIndexHtml) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(_session->_response.body().as<std::string>(), "Root Index HTML");
    EXPECT_EQ(std::string(_session->_response.header("Content-Type")), "text/html; charset=utf-8");
    EXPECT_FALSE(_session->_final_handler_called);
}

TEST_F(StaticFilesMiddlewareTest, ServeSubdirIndexHtml) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/subdir/"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(_session->_response.body().as<std::string>(), "Subdir Index HTML");
    EXPECT_EQ(std::string(_session->_response.header("Content-Type")), "text/html; charset=utf-8");
    EXPECT_FALSE(_session->_final_handler_called);
}

// --- Prefix stripping ------------------------------------------------------

TEST_F(StaticFilesMiddlewareTest, PathPrefixStripping) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_path_prefix_to_strip("/static_assets");
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/static_assets/file1.txt"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(_session->_response.body().as<std::string>(), "Contents of file1.txt");
    EXPECT_FALSE(_session->_final_handler_called);
}

TEST_F(StaticFilesMiddlewareTest, PathPrefixNotMatchingContinue) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_path_prefix_to_strip("/static_assets");
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/other_path/file1.txt"), false);
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(_session->_response.body().as<std::string>(), "Passthrough handler reached.");
    EXPECT_TRUE(_session->_final_handler_called);
}

TEST_F(StaticFilesMiddlewareTest, PathPrefixRequiresSegmentBoundary) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_path_prefix_to_strip("/static");
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/static_assets/file1.txt"), false);
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(_session->_response.body().as<std::string>(), "Passthrough handler reached.");
    EXPECT_TRUE(_session->_final_handler_called);
}

TEST_F(StaticFilesMiddlewareTest, PathPrefixToEmptyServesRootIndex) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_path_prefix_to_strip("/static");
    options.with_serve_index_file(true);
    auto sf_mw = make_mw(options);

    configure_router_and_run(sf_mw, create_request(qb::http::method::GET, "/static/"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(_session->_response.body().as<std::string>(), "Root Index HTML");

    configure_router_and_run(sf_mw, create_request(qb::http::method::GET, "/static"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(_session->_response.body().as<std::string>(), "Root Index HTML");
}

// The router drops empty segments: `//static/file1.txt` is routed where `/static/file1.txt` is (Huly QB-1177). The
// prefix to strip is compared as the router reads the path -- its leading slashes collapsed -- so the file is served,
// through the router's root and through a route group alike; the middleware used to pass the request on, and the answer
// was the 404 (here the final handler's 501) of a file it serves. What names the file is the rest `/static/...` leaves:
// a traversal after the prefix is refused as it is with one slash. Requests are read as the server reads a target
// (origin::request_target_uri(): `//static` is a path, not a host).
TEST_F(StaticFilesMiddlewareTest, PathPrefixIsComparedWithTheLeadingSlashesTheRouterCollapses) {
    const auto as_received = [](std::string const &target) {
        qb::http::Request req;
        req.method() = qb::http::method::GET;
        EXPECT_TRUE(qb::http::origin::request_target_uri(req.uri(), target, false, false)) << target;
        req.major_version = 1;
        req.minor_version = 1;
        return req;
    };
    const auto sf_mw = make_mw(qb::http::StaticFilesOptions(_test_root_dir).with_path_prefix_to_strip("/static"));

    for (std::string const target : {"/static/file1.txt", "//static/file1.txt", "///static/file1.txt"}) {
        configure_router_and_run(sf_mw, as_received(target));
        EXPECT_EQ(_session->_response.status(), qb::http::status::OK) << target;
        EXPECT_EQ(_session->_response.body().as<std::string>(), "Contents of file1.txt") << target;
        EXPECT_FALSE(_session->_final_handler_called) << target;
    }

    // Through a route group, where the router sends `//static/...` only because it collapses the slashes.
    _router    = std::make_unique<qb::http::Router<MockMiddlewareSession>>();
    auto group = _router->group("/static");
    group->use(sf_mw);
    group->get("/*rest", dummy_final_handler());
    _router->compile();
    _session->reset();
    _router->route(_session, as_received("//static/file1.txt"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK) << "the group's middleware passed the request on";
    EXPECT_EQ(_session->_response.body().as<std::string>(), "Contents of file1.txt");
    EXPECT_FALSE(_session->_final_handler_called);

    // A prefix that does not match with its slashes collapsed is still passed on.
    configure_router_and_run(sf_mw, as_received("//static_assets/file1.txt"), false);
    EXPECT_EQ(_session->_response.body().as<std::string>(), "Passthrough handler reached.");
    EXPECT_TRUE(_session->_final_handler_called);

    // The rest is the one-slash path's: a traversal after the prefix is refused as it is there.
    for (std::string const target : {"/static/../outside_root.txt", "//static/../outside_root.txt", "//static//../outside_root.txt"}) {
        SCOPED_TRACE(target);
        configure_router_and_run(sf_mw, as_received(target));
        expect_traversal_denied();
    }
}

// --- The octets a browser sends as they are (Huly QB-1187) ------------------

// `[`, `]` and `|` in a request path name the file their percent-encodings name, in either case of hex digit or mixed
// with them, and a prefix to strip written with either spelling matches both. Requests are read as the server reads a
// target (qb::http::origin::request_target_uri()): create_request() reads a URI reference, which refuses the three.
// Windows names no file with a `|`: there, every spelling of one is answered alike.
TEST_F(StaticFilesMiddlewareTest, ARawOctetAndItsPercentEncodingNameOneFile) {
    create_test_file(_test_root_dir / "[x].txt", "bracketed");
    std::ofstream pipe_file(_test_root_dir / "a|b.txt");
    const bool    pipe_named = pipe_file.is_open();
    pipe_file << "piped";
    pipe_file.close();
#ifndef _WIN32
    EXPECT_TRUE(pipe_named) << "a POSIX file system names a file with a `|`";
#endif
    const auto as_received = [](std::string const &target) {
        qb::http::Request req;
        req.method() = qb::http::method::GET;
        // the target read into the request's own uri, as the HTTP/1.1 parser reads it
        EXPECT_TRUE(qb::http::origin::request_target_uri(req.uri(), target, false, false)) << target;
        req.major_version = 1;
        req.minor_version = 1;
        return req;
    };
    struct Served {
        int         status;
        std::string body;
        bool        operator==(Served const &) const = default;
    };
    const auto serve = [&](std::shared_ptr<qb::http::StaticFilesMiddleware<MockMiddlewareSession>> const &mw, std::string const &target) {
        configure_router_and_run(mw, as_received(target));
        return Served{_session->_response.status().code(), _session->_response.body().as<std::string>()};
    };

    const auto plain = make_mw(qb::http::StaticFilesOptions(_test_root_dir));
    for (std::string const target : {"/[x].txt", "/%5Bx%5D.txt", "/%5bx%5d.txt", "/[x%5D.txt"}) {
        const auto served = serve(plain, target);
        EXPECT_EQ(served.status, 200) << target;
        EXPECT_EQ(served.body, "bracketed") << target;
    }
    const auto piped = serve(plain, "/a|b.txt");
    if (pipe_named) {
        EXPECT_EQ(piped.status, 200);
        EXPECT_EQ(piped.body, "piped");
    }
    for (std::string const target : {"/a%7Cb.txt", "/a%7cb.txt"})
        EXPECT_TRUE(serve(plain, target) == piped) << target;

    for (std::string const prefix : {"/files[1]|", "/files%5B1%5D%7c"}) {
        const auto prefixed = make_mw(qb::http::StaticFilesOptions(_test_root_dir).with_path_prefix_to_strip(prefix));
        for (std::string const target : {"/files[1]|/[x].txt", "/files%5B1%5D%7C/[x].txt", "/files%5b1]%7c/%5Bx%5D.txt"}) {
            const auto served = serve(prefixed, target);
            EXPECT_EQ(served.status, 200) << prefix << " " << target;
            EXPECT_EQ(served.body, "bracketed") << prefix << " " << target;
        }
        // `%25` is a percent sign: `%257C` names no `|`, and the prefix does not match.
        const auto other = serve(prefixed, "/files[1]%257C/[x].txt");
        EXPECT_EQ(other.status, 501) << prefix << ": passed on to the next handler";
        EXPECT_TRUE(_session->_final_handler_called) << prefix;
    }
}

// --- Not found / methods ---------------------------------------------------

TEST_F(StaticFilesMiddlewareTest, FileNotFound) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/nonexistent.txt"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::NOT_FOUND);
    EXPECT_EQ(_session->_response.body().as<std::string>(), "File not found");
    EXPECT_FALSE(_session->_final_handler_called);
}

TEST_F(StaticFilesMiddlewareTest, HeadRequest) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::HEAD, "/file1.txt"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_TRUE(_session->_response.body().empty());
    EXPECT_EQ(std::string(_session->_response.header("Content-Type")), "text/plain; charset=utf-8");
    EXPECT_EQ(std::string(_session->_response.header("Content-Length")), std::to_string(std::string("Contents of file1.txt").length()));
    EXPECT_FALSE(_session->_final_handler_called);
}

TEST_F(StaticFilesMiddlewareTest, NonGetHeadMethodsPassThrough) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    auto                         sf_mw = make_mw(options);

    _router = std::make_unique<qb::http::Router<MockMiddlewareSession>>();
    _router->use(sf_mw);
    _router->post("/file1.txt", passthrough_expectant_handler());
    _router->compile();
    _session->reset();
    _router->route(_session, create_request(qb::http::method::POST, "/file1.txt"));

    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(_session->_response.body().as<std::string>(), "Passthrough handler reached.");
    EXPECT_TRUE(_session->_final_handler_called);
}

// --- Conditional GET -------------------------------------------------------

TEST(StaticFilesMetadataETagTest, FullWidthSignedValuesStayDistinctAndLegacyEncodingIsPreserved) {
    using Rep = std::chrono::seconds::rep;
    struct Metadata {
        std::uintmax_t size;
        Rep            modified;
    };
    const std::array cases{
        Metadata{0, 0},
        Metadata{1, 0},
        Metadata{0, -1},
        Metadata{std::numeric_limits<std::uintmax_t>::max(), std::numeric_limits<Rep>::min()},
        Metadata{std::numeric_limits<std::uintmax_t>::max() - 1, std::numeric_limits<Rep>::min()},
        Metadata{std::numeric_limits<std::uintmax_t>::max(), std::numeric_limits<Rep>::min() + 1},
        Metadata{std::numeric_limits<std::uintmax_t>::max(), std::numeric_limits<Rep>::max()},
        Metadata{std::numeric_limits<std::uintmax_t>::max(), 0},
        Metadata{std::numeric_limits<std::uint32_t>::max(), 0},
        Metadata{0, std::numeric_limits<Rep>::max()}
    };
    std::vector<std::string> tags;
    for (const auto &metadata : cases) {
        struct GuardedBuffer {
            char                                     before = '[';
            qb::http::internal::StaticFileETagBuffer value;
            char                                     after = ']';
        } storage;
        const auto compact = qb::http::internal::format_static_file_etag<16>(storage.value, metadata.size, metadata.modified);
        ASSERT_TRUE(compact.starts_with("W/\""));
        ASSERT_TRUE(compact.ends_with('"'));
        EXPECT_EQ(storage.before, '[');
        EXPECT_EQ(storage.after, ']');
        for (const auto &previous : tags) {
            EXPECT_FALSE(qb::http::internal::if_none_match_contains(previous, compact));
        }
        tags.emplace_back(compact);

        const auto legacy = qb::http::internal::format_static_file_etag<10>(storage.value, metadata.size, metadata.modified);
        // Independent oracle: this is the expression used by the shipped decimal formatter.
        EXPECT_EQ(legacy, "\"" + std::to_string(metadata.size) + "-" + std::to_string(metadata.modified) + "\"");
        EXPECT_EQ(storage.before, '[');
        EXPECT_EQ(storage.after, ']');
        EXPECT_FALSE(qb::http::internal::if_none_match_contains(legacy, tags.back()));
    }
}

TEST(StaticFilesMetadataETagTest, HeaderOwnsTheFormattedBytesAfterTheStackBufferIsReused) {
    qb::http::Headers headers;
    std::string       expected;
    {
        qb::http::internal::StaticFileETagBuffer storage;
        const auto tag = qb::http::internal::format_static_file_etag<16>(storage, std::numeric_limits<std::uintmax_t>::max(),
                                                                         std::numeric_limits<std::chrono::seconds::rep>::min());
        expected.assign(tag);
        headers.set_header("ETag", tag);
        storage.fill('x');
    }
    EXPECT_EQ(headers.header("ETag"), expected);
}

TEST_F(StaticFilesMiddlewareTest, LegacyDecimalValidatorsRemainUsableAfterTheEncodingChanges) {
    const auto path = _test_root_dir / "file1.txt";
    // Any time will do: the tag and the date are told from one second (Huly QB-1284).
    const auto modified = std::chrono::time_point_cast<std::chrono::seconds>(std::filesystem::file_time_type::clock::now())
                          - std::chrono::seconds(10) + std::chrono::milliseconds(500);
    std::filesystem::last_write_time(path, modified);
    auto sf_mw = make_mw(qb::http::StaticFilesOptions(_test_root_dir));
    configure_router_and_run(sf_mw, create_request(qb::http::method::GET, "/file1.txt"));
    ASSERT_EQ(_session->_response.status(), qb::http::status::OK);
    const std::string compact(_session->_response.header("ETag"));
    const auto        parsed_date = qb::http::date::parse_http_date(_session->_response.header("Last-Modified"));
    ASSERT_TRUE(parsed_date.has_value());
    const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(parsed_date->time_since_epoch()).count();
    const auto legacy  = "\"" + std::to_string(std::filesystem::file_size(path)) + "-" + std::to_string(seconds) + "\"";
    ASSERT_NE(compact, "W/" + legacy);
    for (const auto method : {qb::http::method::GET, qb::http::method::HEAD}) {
        for (const auto &condition : {legacy, "W/" + legacy, "\"unrelated\", W/" + legacy, compact, std::string("*")}) {
            configure_router_and_run(
                sf_mw,
                create_request(method, "/file1.txt", {{"If-None-Match", condition}, {"If-Modified-Since", "Sat, 01 Jan 2000 00:00:00 GMT"}}));
            EXPECT_EQ(_session->_response.status(), qb::http::status::NOT_MODIFIED) << condition;
            EXPECT_TRUE(_session->_response.body().empty());
            EXPECT_EQ(_session->_response.header("ETag"), compact);
        }
    }
}

// --- The time of a file (Huly QB-1284) ---------------------------------------

using FileTime = std::filesystem::file_time_type;

/// @p second on the file clock. Not through the conversion under test: every file clock counts from a midnight, a whole
/// number of days from 1970-01-01, which its reading beside the system clock's gives without error.
[[nodiscard]] FileTime
file_time_at(std::chrono::sys_seconds second) {
    static const auto epoch =
        std::chrono::round<std::chrono::days>(std::chrono::floor<std::chrono::seconds>(FileTime::clock::now()).time_since_epoch()
                                              - std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now()).time_since_epoch());
    return FileTime{second.time_since_epoch() + epoch};
}

[[nodiscard]] std::chrono::sys_seconds
unix_second(std::int64_t second) {
    return std::chrono::sys_seconds{std::chrono::seconds{second}};
}

constexpr FileTime::duration kLastTick = std::chrono::seconds(1) - FileTime::duration(1);

/// libstdc++ on macOS sets a file's time whole and reads its seconds alone back; so does the server built with it.
#if defined(__GLIBCXX__) && defined(__APPLE__) && !defined(_GLIBCXX_USE_ST_MTIM)
constexpr bool kReadsWholeSeconds = true;
#else
constexpr bool kReadsWholeSeconds = false;
#endif

TEST(StaticFilesFileTimeTest, EveryTickOfASecondIsThatSecond) {
    for (const std::int64_t second : {0LL, 1LL, -1LL, -2LL, -14'182'940LL, 951'827'696LL, 1'700'000'000LL, 7'258'118'399LL}) {
        const auto first = file_time_at(unix_second(second));
        for (const auto tick : {first, first + FileTime::duration(1), first + std::chrono::milliseconds(500), first + kLastTick})
            EXPECT_EQ(qb::http::internal::file_time_to_second(tick), unix_second(second))
                << second << " + " << static_cast<long long>((tick - first).count()) << " ticks";
    }
    // The last seconds the file clock holds, and the first: no step of the conversion goes past the end of a clock.
    using std::chrono::floor;
    using std::chrono::seconds;
    if constexpr (sizeof(FileTime::rep) <= sizeof(std::int64_t)) { // libc++ counts in 128 bits, more seconds than 64 hold
        const auto apart = file_time_at(unix_second(0)).time_since_epoch();
        for (const auto end : {FileTime::min(), FileTime::max()})
            EXPECT_EQ(qb::http::internal::file_time_to_second(end).time_since_epoch(),
                      floor<seconds>(end).time_since_epoch() - floor<seconds>(apart));
    }
}

TEST(StaticFilesFileTimeTest, ATimeNoDateHoldsHasNoDate) {
    using clock     = std::chrono::system_clock;
    const auto date = [](std::int64_t second) {
        return qb::http::internal::last_modified_date(unix_second(second));
    };
    // A clock of 64 bits of nanoseconds ends in 2262: what it cannot tell has no date either, where others tell it.
    const auto held = [](std::int64_t second, const char *text) {
        const auto at = unix_second(second);
        return at >= std::chrono::ceil<std::chrono::seconds>(clock::time_point::min())
                       && at <= std::chrono::floor<std::chrono::seconds>(clock::time_point::max())
                   ? std::string(text)
                   : std::string{};
    };
    EXPECT_EQ(date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
    EXPECT_EQ(date(-1), "Wed, 31 Dec 1969 23:59:59 GMT");
    EXPECT_EQ(date(1'700'000'000), "Tue, 14 Nov 2023 22:13:20 GMT");
    EXPECT_EQ(date(9'223'372'036), "Fri, 11 Apr 2262 23:47:16 GMT");
    EXPECT_EQ(date(9'223'372'037), held(9'223'372'037, "Fri, 11 Apr 2262 23:47:17 GMT"));
    EXPECT_EQ(date(253'402'300'799), held(253'402'300'799, "Fri, 31 Dec 9999 23:59:59 GMT"));
    for (const std::int64_t beyond :
         {std::int64_t{253'402'300'800}, std::int64_t{-62'135'596'801}, std::int64_t{1} << 40, -(std::int64_t{1} << 40),
          std::numeric_limits<std::int64_t>::max(), std::numeric_limits<std::int64_t>::min()})
        EXPECT_EQ(date(beyond), "") << beyond;
}

// A conversion that reads two clocks, one after the other, adds what passes between the two readings: at the edge of a
// second, some answers told the neighbour.
TEST_F(StaticFilesMiddlewareTest, AFileTimeOnTheEdgeOfASecondIsToldAtThatSecondByEveryAnswer) {
    const auto                   path = _test_root_dir / "file1.txt";
    const std::string            tag  = "W/\"15:6553f100\""; // 21 bytes, 1'700'000'000
    const std::string            date = "Tue, 14 Nov 2023 22:13:20 GMT";
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_directory_listing(true).with_serve_index_file(false);
    auto       sf_mw = make_mw(options);
    const auto first = file_time_at(unix_second(1'700'000'000));
    for (const auto modified : {first, first + kLastTick}) {
        std::filesystem::last_write_time(path, modified);
        ASSERT_EQ(std::filesystem::last_write_time(path), kReadsWholeSeconds ? first : modified)
            << "the file system does not keep the time asked";
        for (int answer = 0; answer < 50; ++answer) {
            configure_router_and_run(sf_mw, create_request(qb::http::method::GET, "/file1.txt"));
            ASSERT_EQ(_session->_response.status(), qb::http::status::OK);
            ASSERT_EQ(_session->_response.header("ETag"), tag) << "answer " << answer;
            ASSERT_EQ(_session->_response.header("Last-Modified"), date) << "answer " << answer;
            // The page of the directory names the file, then its time.
            configure_router_and_run(sf_mw, create_request(qb::http::method::GET, "/"));
            const auto page = _session->_response.body().as<std::string>();
            const auto line = page.find("file1.txt</a>");
            ASSERT_NE(line, std::string::npos);
            ASSERT_EQ(page.substr(page.find(" GMT", line) - 25, 29), date) << "page " << answer;
        }
        for (const auto &[name, value, status] : std::vector<std::tuple<std::string, std::string, qb::http::status>>{
                 {"If-None-Match", tag, qb::http::status::NOT_MODIFIED},
                 {"If-Modified-Since", date, qb::http::status::NOT_MODIFIED},
                 {"If-Modified-Since", "Tue, 14 Nov 2023 22:13:21 GMT", qb::http::status::NOT_MODIFIED},
                 {"If-None-Match", "W/\"15:6553f0ff\"", qb::http::status::OK},
                 {"If-Modified-Since", "Tue, 14 Nov 2023 22:13:19 GMT", qb::http::status::OK}
             }) {
            configure_router_and_run(sf_mw, create_request(qb::http::method::GET, "/file1.txt", {{name, value}}));
            EXPECT_EQ(_session->_response.status(), status) << name << ": " << value;
            EXPECT_EQ(_session->_response.header("ETag"), tag);
            if (_session->_response.has_header("Last-Modified")) { // a 304 to If-None-Match has the tag alone
                EXPECT_EQ(_session->_response.header("Last-Modified"), date);
            }
        }
    }
}

// The first second of the year 10000. The file is served, with no date, which would be another one, and no date a
// client sends is compared to it.
TEST_F(StaticFilesMiddlewareTest, AFileWhoseTimeNoDateHoldsIsServedWithoutOne) {
    const auto             path   = _test_root_dir / "file1.txt";
    constexpr std::int64_t beyond = 253'402'300'800;
#ifdef _WIN32
    std::filesystem::last_write_time(path, file_time_at(unix_second(beyond)));
    const bool kept = std::filesystem::last_write_time(path) == file_time_at(unix_second(beyond));
#else // the library's file clock may not reach it (libstdc++: 2262), the file system does or not
    const struct ::timespec times[2]{{static_cast<std::time_t>(beyond), 0}, {static_cast<std::time_t>(beyond), 0}};
    struct ::stat           now{};
    const bool kept = ::utimensat(AT_FDCWD, path.c_str(), times, 0) == 0 && ::stat(path.c_str(), &now) == 0 && now.st_mtime == beyond;
#endif
    if (!kept)
        GTEST_SKIP() << "this file system does not keep a time of the year 10000 (tmpfs and NTFS do)";
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_directory_listing(true).with_serve_index_file(false);
    auto sf_mw = make_mw(options);
    for (const auto method : {qb::http::method::GET, qb::http::method::HEAD}) {
        for (const auto &conditions : std::vector<std::map<std::string, std::string>>{
                 {}, {{"If-Modified-Since", "Fri, 31 Dec 9999 23:59:59 GMT"}}, {{"If-None-Match", "W/\"15:0\""}}
             }) {
            configure_router_and_run(sf_mw, create_request(method, "/file1.txt", conditions));
            EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
            EXPECT_FALSE(_session->_response.has_header("Last-Modified")) << _session->_response.header("Last-Modified");
        }
    }
    configure_router_and_run(sf_mw, create_request(qb::http::method::GET, "/"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    const auto page = _session->_response.body().as<std::string>();
    const auto line = page.find("file1.txt</a>");
    ASSERT_NE(line, std::string::npos);
    EXPECT_NE(page.substr(line, page.find("</tr>", line) - line).find("<td>-</td>"), std::string::npos);
}

TEST_F(StaticFilesMiddlewareTest, NewEncodingCannotAliasAnOlderDecimalValidatorForDifferentMetadata) {
    const auto path = _test_root_dir / "file1.txt";
    create_test_file(path, std::string(22, 'x'));
    const auto desired = std::chrono::system_clock::time_point{} + std::chrono::seconds(291) + std::chrono::milliseconds(500);
#if defined(__cpp_lib_chrono) && __cpp_lib_chrono >= 201907L
    const auto modified = std::chrono::clock_cast<std::filesystem::file_time_type::clock>(desired);
#else // libc++ has the clock's own conversion and no clock_cast
    const auto modified = std::filesystem::file_time_type::clock::from_sys(desired);
#endif
    std::filesystem::last_write_time(path, std::chrono::time_point_cast<std::filesystem::file_time_type::duration>(modified));
    auto sf_mw = make_mw(qb::http::StaticFilesOptions(_test_root_dir));
    // Hex 22/291 would be "16-123" with the old delimiter: exactly an old
    // decimal tag for DIFFERENT metadata. It must not authorize a 304.
    configure_router_and_run(sf_mw,
                             create_request(qb::http::method::GET, "/file1.txt",
                                            {{"If-None-Match", "W/\"16-123\""}, {"If-Modified-Since", "Sat, 01 Jan 2099 00:00:00 GMT"}}));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(_session->_response.body().as<std::string>(), std::string(22, 'x'));
    const auto parsed_date = qb::http::date::parse_http_date(_session->_response.header("Last-Modified"));
    ASSERT_TRUE(parsed_date.has_value());
    EXPECT_EQ(std::chrono::duration_cast<std::chrono::seconds>(parsed_date->time_since_epoch()).count(), 291);
}

TEST_F(StaticFilesMiddlewareTest, ETagAndIfNoneMatch) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_etags(true);
    auto sf_mw = make_mw(options);

    configure_router_and_run(sf_mw, create_request(qb::http::method::GET, "/file1.txt"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    const std::string etag = std::string(_session->_response.header("ETag"));
    EXPECT_TRUE(etag.starts_with("W/\""));

    configure_router_and_run(sf_mw, create_request(qb::http::method::GET, "/file1.txt", {{"If-None-Match", etag}}));
    EXPECT_EQ(_session->_response.status(), qb::http::status::NOT_MODIFIED);
    EXPECT_TRUE(_session->_response.body().empty());
    EXPECT_FALSE(_session->_final_handler_called);
}

TEST_F(StaticFilesMiddlewareTest, IfNoneMatchDoesNotUseSubstringMatching) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_etags(true);
    auto sf_mw = make_mw(options);

    configure_router_and_run(sf_mw, create_request(qb::http::method::GET, "/file1.txt"));
    ASSERT_EQ(_session->_response.status(), qb::http::status::OK);
    const std::string etag = std::string(_session->_response.header("ETag"));
    ASSERT_FALSE(etag.empty());

    const auto        opaque     = std::string_view(etag).starts_with("W/") ? std::string_view(etag).substr(2) : std::string_view(etag);
    const std::string misleading = "\"prefix-" + std::string(opaque.substr(1, opaque.size() - 2)) + "-suffix\"";
    configure_router_and_run(sf_mw, create_request(qb::http::method::GET, "/file1.txt", {{"If-None-Match", misleading}}));

    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(_session->_response.body().as<std::string>(), "Contents of file1.txt");
    EXPECT_FALSE(_session->_final_handler_called);
}

TEST_F(StaticFilesMiddlewareTest, IfNoneMatchSupportsWeakComparisonAndWildcard) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_etags(true);
    auto sf_mw = make_mw(options);

    configure_router_and_run(sf_mw, create_request(qb::http::method::GET, "/file1.txt"));
    ASSERT_EQ(_session->_response.status(), qb::http::status::OK);
    const std::string etag = std::string(_session->_response.header("ETag"));
    ASSERT_FALSE(etag.empty());

    const std::string opaque = etag.starts_with("W/") ? etag.substr(2) : etag;
    configure_router_and_run(sf_mw, create_request(qb::http::method::GET, "/file1.txt", {{"If-None-Match", "W/" + opaque}}));
    EXPECT_EQ(_session->_response.status(), qb::http::status::NOT_MODIFIED);
    EXPECT_TRUE(_session->_response.body().empty());

    configure_router_and_run(sf_mw, create_request(qb::http::method::GET, "/file1.txt", {{"If-None-Match", opaque}}));
    EXPECT_EQ(_session->_response.status(), qb::http::status::NOT_MODIFIED);
    EXPECT_TRUE(_session->_response.body().empty());

    configure_router_and_run(sf_mw, create_request(qb::http::method::GET, "/file1.txt", {{"If-None-Match", "*"}}));
    EXPECT_EQ(_session->_response.status(), qb::http::status::NOT_MODIFIED);
    EXPECT_TRUE(_session->_response.body().empty());
}

TEST_F(StaticFilesMiddlewareTest, LastModifiedAndIfModifiedSince) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_last_modified(true);
    auto sf_mw = make_mw(options);

    configure_router_and_run(sf_mw, create_request(qb::http::method::GET, "/file1.txt"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    const std::string last_modified = std::string(_session->_response.header("Last-Modified"));
    EXPECT_FALSE(last_modified.empty());

    configure_router_and_run(sf_mw, create_request(qb::http::method::GET, "/file1.txt", {{"If-Modified-Since", last_modified}}));
    EXPECT_EQ(_session->_response.status(), qb::http::status::NOT_MODIFIED);
    EXPECT_TRUE(_session->_response.body().empty());
    EXPECT_FALSE(_session->_final_handler_called);
}

TEST_F(StaticFilesMiddlewareTest, IfModifiedSinceADatePastTheClockIsStillAhead) {
    // Read as the year 1816 where system_clock counts nanoseconds (Huly QB-1284), it sent every file again.
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_last_modified(true);
    auto sf_mw = make_mw(options);

    configure_router_and_run(sf_mw,
                             create_request(qb::http::method::GET, "/file1.txt", {{"If-Modified-Since", "Fri, 31 Dec 9999 23:59:59 GMT"}}));
    EXPECT_EQ(_session->_response.status(), qb::http::status::NOT_MODIFIED);
    configure_router_and_run(sf_mw,
                             create_request(qb::http::method::GET, "/file1.txt", {{"If-Modified-Since", "Mon, 01 Jan 0001 00:00:00 GMT"}}));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
}

TEST_F(StaticFilesMiddlewareTest, IfNoneMatchPrecedesIfModifiedSince) {
    // With a matching If-None-Match AND an If-Modified-Since, the ETag validator
    // is evaluated first and short-circuits to 304 (RFC 9110 §13.1.3 precedence).
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_etags(true).with_last_modified(true);
    auto sf_mw = make_mw(options);

    configure_router_and_run(sf_mw, create_request(qb::http::method::GET, "/file1.txt"));
    ASSERT_EQ(_session->_response.status(), qb::http::status::OK);
    const std::string etag          = std::string(_session->_response.header("ETag"));
    const std::string last_modified = std::string(_session->_response.header("Last-Modified"));
    ASSERT_FALSE(etag.empty());
    ASSERT_FALSE(last_modified.empty());

    // Pair a MATCHING ETag with a deliberately ancient If-Modified-Since (which on
    // its own would force a 200) — the matching ETag must still yield 304.
    configure_router_and_run(sf_mw, create_request(qb::http::method::GET, "/file1.txt",
                                                   {{"If-None-Match", etag}, {"If-Modified-Since", "Sat, 01 Jan 2000 00:00:00 GMT"}}));
    EXPECT_EQ(_session->_response.status(), qb::http::status::NOT_MODIFIED);
    EXPECT_TRUE(_session->_response.body().empty());

    configure_router_and_run(sf_mw, create_request(qb::http::method::HEAD, "/file1.txt",
                                                   {{"If-None-Match", etag}, {"If-Modified-Since", "Sat, 01 Jan 2000 00:00:00 GMT"}}));
    EXPECT_EQ(_session->_response.status(), qb::http::status::NOT_MODIFIED);
    EXPECT_TRUE(_session->_response.body().empty());

    // A different entity tag takes precedence over a date that would otherwise
    // produce 304. Check the representation for GET and metadata-only HEAD.
    const std::string future_date    = "Fri, 01 Jan 2100 00:00:00 GMT";
    const std::string different_etag = "\"different-representation\"";
    configure_router_and_run(
        sf_mw, create_request(qb::http::method::GET, "/file1.txt", {{"If-None-Match", different_etag}, {"If-Modified-Since", future_date}}));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(_session->_response.body().as<std::string>(), "Contents of file1.txt");
    EXPECT_EQ(std::string(_session->_response.header("ETag")), etag);
    EXPECT_FALSE(_session->_final_handler_called);

    configure_router_and_run(
        sf_mw, create_request(qb::http::method::HEAD, "/file1.txt", {{"If-None-Match", different_etag}, {"If-Modified-Since", future_date}}));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_TRUE(_session->_response.body().empty());
    EXPECT_EQ(std::string(_session->_response.header("Content-Length")), std::to_string(std::string("Contents of file1.txt").size()));

    // Presence, rather than a non-empty value, controls precedence.
    configure_router_and_run(sf_mw,
                             create_request(qb::http::method::GET, "/file1.txt", {{"If-None-Match", ""}, {"If-Modified-Since", future_date}}));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(_session->_response.body().as<std::string>(), "Contents of file1.txt");

    qb::http::StaticFilesOptions no_etag_options(_test_root_dir);
    no_etag_options.with_etags(false);
    configure_router_and_run(make_mw(no_etag_options), create_request(qb::http::method::GET, "/file1.txt",
                                                                      {{"If-None-Match", different_etag}, {"If-Modified-Since", future_date}}));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(_session->_response.body().as<std::string>(), "Contents of file1.txt");
    EXPECT_TRUE(_session->_response.header("ETag").empty());
}

// --- Range requests --------------------------------------------------------

TEST(StaticFilesIfRangeTest, ComparesOneStrongEntityTagExactly) {
    using qb::http::internal::if_range_matches;
    EXPECT_TRUE(if_range_matches("\"v1\"", "\"v1\""));
    EXPECT_TRUE(if_range_matches(" \t\"v1\"\t ", "\"v1\""));
    EXPECT_TRUE(if_range_matches("\"\"", "\"\""));
    EXPECT_TRUE(if_range_matches("\"comma,inside\"", "\"comma,inside\""));
    // etagc allows obs-text octets; they are compared opaquely, without decoding.
    const std::string opaque_octets = "\"\x80\xff\"";
    EXPECT_TRUE(if_range_matches(opaque_octets, opaque_octets));
    EXPECT_FALSE(if_range_matches("\"v1\"", "\"v2\""));
    EXPECT_FALSE(if_range_matches("W/\"v1\"", "\"v1\""));
    EXPECT_FALSE(if_range_matches("\"v1\"", "W/\"v1\""));
    EXPECT_FALSE(if_range_matches("W/\"v1\"", "W/\"v1\""));
    EXPECT_FALSE(if_range_matches("\"v1\",\"v2\"", "\"v1\",\"v2\""));
    EXPECT_FALSE(if_range_matches("\"has space\"", "\"has space\""));
    EXPECT_FALSE(if_range_matches("\"has\ncontrol\"", "\"has\ncontrol\""));
    EXPECT_FALSE(if_range_matches("\"\x7f\"", "\"\x7f\""));
    EXPECT_FALSE(if_range_matches("\"unterminated", "\"unterminated"));
    EXPECT_FALSE(if_range_matches("*", "*"));
    EXPECT_FALSE(if_range_matches("", ""));
    EXPECT_FALSE(if_range_matches("Sat, 01 Jan 2000 00:00:00 GMT", "Sat, 01 Jan 2000 00:00:00 GMT"));
}

TEST_F(StaticFilesMiddlewareTest, RangeRequestPartialContent) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_range_requests(true);
    const std::string file_content = "Contents of file1.txt";

    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/file1.txt", {{"Range", "bytes=9-14"}}));

    EXPECT_EQ(_session->_response.status(), qb::http::status::PARTIAL_CONTENT);
    EXPECT_EQ(_session->_response.body().as<std::string>(), file_content.substr(9, 6));
    EXPECT_EQ(std::string(_session->_response.header("Content-Range")), "bytes 9-14/" + std::to_string(file_content.length()));
    EXPECT_EQ(std::string(_session->_response.header("Content-Length")), "6");
    EXPECT_EQ(std::string(_session->_response.header("Accept-Ranges")), "bytes");
    EXPECT_FALSE(_session->_final_handler_called);
}

TEST_F(StaticFilesMiddlewareTest, RangeRequestSuffix) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_range_requests(true);
    const std::string file_content = "Contents of file1.txt";

    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/file1.txt", {{"Range", "bytes=-4"}}));

    EXPECT_EQ(_session->_response.status(), qb::http::status::PARTIAL_CONTENT);
    EXPECT_EQ(_session->_response.body().as<std::string>(), file_content.substr(file_content.length() - 4, 4));
    EXPECT_EQ(std::string(_session->_response.header("Content-Range")), "bytes " + std::to_string(file_content.length() - 4) + "-"
                                                                            + std::to_string(file_content.length() - 1) + "/"
                                                                            + std::to_string(file_content.length()));
    EXPECT_EQ(std::string(_session->_response.header("Content-Length")), "4");
    EXPECT_FALSE(_session->_final_handler_called);
}

TEST_F(StaticFilesMiddlewareTest, RangeRequestSuffixLargerThanFileServesWholeRepresentation) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_range_requests(true);
    const std::string file_content = "Contents of file1.txt";

    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/file1.txt", {{"Range", "bytes=-9999"}}));

    ASSERT_EQ(_session->_response.status(), qb::http::status::PARTIAL_CONTENT);
    EXPECT_EQ(_session->_response.body().as<std::string>(), file_content);
    EXPECT_EQ(std::string(_session->_response.header("Content-Range")),
              "bytes 0-" + std::to_string(file_content.length() - 1) + "/" + std::to_string(file_content.length()));
    EXPECT_EQ(std::string(_session->_response.header("Content-Length")), std::to_string(file_content.length()));
    EXPECT_FALSE(_session->_final_handler_called);
}

TEST_F(StaticFilesMiddlewareTest, RangeRequestUnsatisfiableYields416) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_range_requests(true);
    const std::string file_content = "Contents of file1.txt";

    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/file1.txt", {{"Range", "bytes=1000-2000"}}));

    EXPECT_EQ(_session->_response.status(), qb::http::status::RANGE_NOT_SATISFIABLE);
    EXPECT_EQ(std::string(_session->_response.header("Content-Range")), "bytes */" + std::to_string(file_content.length()));
    EXPECT_TRUE(_session->_response.body().empty());
    EXPECT_FALSE(_session->_final_handler_called);
}

// Malformed Range header variants all map to a single 416 outcome at the HTTP
// seam. The single-range parse rules themselves are pinned white-box in
// unit/http1/range-parser.cpp; here we only assert the integration outcome.
class StaticFilesMalformedRangeTest
    : public StaticFilesMiddlewareTest
    , public ::testing::WithParamInterface<std::string> {};

TEST_P(StaticFilesMalformedRangeTest, YieldsRangeNotSatisfiable) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_range_requests(true);
    const std::string file_content = "Contents of file1.txt";

    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/file1.txt", {{"Range", GetParam()}}));

    EXPECT_EQ(_session->_response.status(), qb::http::status::RANGE_NOT_SATISFIABLE) << "Range: " << GetParam();
    EXPECT_TRUE(_session->_response.body().empty());
    EXPECT_EQ(std::string(_session->_response.header("Content-Range")), "bytes */" + std::to_string(file_content.length()));
    EXPECT_FALSE(_session->_final_handler_called);
}

INSTANTIATE_TEST_SUITE_P(MalformedRanges, StaticFilesMalformedRangeTest,
                         ::testing::Values("bytes=", "bytes=abc-def", "bytes=10-5", "bytes=0-5, 10-15"));

TEST_F(StaticFilesMiddlewareTest, RangeRequestDisabledServesFullContent) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_range_requests(false);
    const std::string file_content = "Contents of file1.txt";

    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/file1.txt", {{"Range", "bytes=9-14"}}));

    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(_session->_response.body().as<std::string>(), file_content);
    EXPECT_EQ(std::string(_session->_response.header("Content-Length")), std::to_string(file_content.length()));
    EXPECT_TRUE(_session->_response.header("Content-Range").empty());
    EXPECT_TRUE(_session->_response.header("Accept-Ranges").empty());
    EXPECT_FALSE(_session->_final_handler_called);
}

TEST_F(StaticFilesMiddlewareTest, IfRangeMismatchServesFullRepresentation) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_range_requests(true).with_etags(true);
    const std::string file_content = "Contents of file1.txt";

    configure_router_and_run(
        make_mw(options), create_request(qb::http::method::GET, "/file1.txt", {{"Range", "bytes=0-3"}, {"If-Range", "\"some-stale-etag\""}}));

    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(_session->_response.body().as<std::string>(), file_content);
    EXPECT_EQ(std::string(_session->_response.header("Content-Length")), std::to_string(file_content.size()));
    EXPECT_TRUE(_session->_response.header("Content-Range").empty());
    EXPECT_EQ(_session->_response.header("Accept-Ranges"), "bytes");
    EXPECT_FALSE(_session->_final_handler_called);
}

TEST_F(StaticFilesMiddlewareTest, IfRangeCannotTreatMetadataCollisionsAsStrongValidators) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    auto                         sf_mw = make_mw(options);
    const auto                   path  = _test_root_dir / "file1.txt";
    const auto original_time           = std::chrono::time_point_cast<std::chrono::seconds>(std::filesystem::file_time_type::clock::now())
                                         - std::chrono::seconds(10) + std::chrono::milliseconds(500);
    std::filesystem::last_write_time(path, original_time);
    configure_router_and_run(sf_mw, create_request(qb::http::method::GET, "/file1.txt"));
    const std::string etag     = std::string(_session->_response.header("ETag"));
    const std::string modified = "CONTENTS OF FILE1.TXT";
    ASSERT_EQ(modified.size(), _session->_response.body().size());
    // Deterministically reproduce identical size/mtime metadata with new bytes.
    create_test_file(path, modified);
    std::filesystem::last_write_time(path, original_time);
    configure_router_and_run(sf_mw, create_request(qb::http::method::GET, "/file1.txt", {{"Range", "bytes=0-3"}, {"If-Range", etag}}));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(_session->_response.body().as<std::string>(), modified);
    EXPECT_TRUE(_session->_response.header("Content-Range").empty());
}

TEST_F(StaticFilesMiddlewareTest, IfRangeRejectsWeakDatesAndMalformedValidatorsBeforeParsingRange) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    auto                         sf_mw = make_mw(options);
    configure_router_and_run(sf_mw, create_request(qb::http::method::GET, "/file1.txt"));
    const std::string etag   = std::string(_session->_response.header("ETag"));
    const std::string date   = std::string(_session->_response.header("Last-Modified"));
    const std::string opaque = etag.starts_with("W/") ? etag.substr(2) : etag;
    ASSERT_FALSE(date.empty());
    for (const auto &validator :
         {etag, opaque, date, std::string("Sat, 01 Jan 2000 00:00:00 GMT"), std::string("Sat, 01 Jan 2099 00:00:00 GMT"), std::string(""),
          std::string("*"), std::string("not-a-validator"), opaque + ", " + opaque}) {
        SCOPED_TRACE(validator);
        for (const auto *range : {"bytes=0-3", "bytes=1000-2000", "bytes=invalid"}) {
            SCOPED_TRACE(range);
            configure_router_and_run(sf_mw, create_request(qb::http::method::GET, "/file1.txt", {{"Range", range}, {"If-Range", validator}}));
            EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
            EXPECT_EQ(_session->_response.body().as<std::string>(), "Contents of file1.txt");
            EXPECT_EQ(_session->_response.header("Content-Length"), "21");
            EXPECT_TRUE(_session->_response.header("Content-Range").empty());
        }
    }
}

TEST_F(StaticFilesMiddlewareTest, IfRangePreservesPreconditionsHeadAndDisabledRanges) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    auto                         sf_mw = make_mw(options);
    configure_router_and_run(sf_mw, create_request(qb::http::method::GET, "/file1.txt"));
    const std::string etag = std::string(_session->_response.header("ETag"));
    const std::string date = std::string(_session->_response.header("Last-Modified"));
    for (const auto &precondition : {std::pair{"If-None-Match", etag}, std::pair{"If-Modified-Since", date}}) {
        SCOPED_TRACE(precondition.first);
        configure_router_and_run(
            sf_mw, create_request(qb::http::method::GET, "/file1.txt",
                                  {{precondition.first, precondition.second}, {"Range", "bytes=0-3"}, {"If-Range", "\"stale\""}}));
        EXPECT_EQ(_session->_response.status(), qb::http::status::NOT_MODIFIED);
        EXPECT_TRUE(_session->_response.body().empty());
    }
    configure_router_and_run(sf_mw, create_request(qb::http::method::HEAD, "/file1.txt", {{"Range", "bytes=1000-2000"}, {"If-Range", etag}}));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_TRUE(_session->_response.body().empty());
    EXPECT_EQ(_session->_response.header("Content-Length"), "21");
    EXPECT_TRUE(_session->_response.header("Content-Range").empty());

    configure_router_and_run(sf_mw, create_request(qb::http::method::GET, "/file1.txt", {{"If-Range", "\"stale\""}}));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(_session->_response.body().as<std::string>(), "Contents of file1.txt");
    options.with_range_requests(false);
    configure_router_and_run(make_mw(options),
                             create_request(qb::http::method::GET, "/file1.txt", {{"Range", "bytes=0-3"}, {"If-Range", etag}}));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_TRUE(_session->_response.header("Accept-Ranges").empty());
    EXPECT_EQ(_session->_response.body().as<std::string>(), "Contents of file1.txt");

    options.with_range_requests(true).with_etags(false).with_last_modified(false);
    configure_router_and_run(make_mw(options),
                             create_request(qb::http::method::GET, "/file1.txt", {{"Range", "bytes=0-3"}, {"If-Range", etag}}));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_TRUE(_session->_response.header("ETag").empty());
    EXPECT_TRUE(_session->_response.header("Last-Modified").empty());
    EXPECT_EQ(_session->_response.body().as<std::string>(), "Contents of file1.txt");

    auto repeated                  = create_request(qb::http::method::GET, "/file1.txt", {{"Range", "bytes=0-3"}});
    repeated.headers()["If-Range"] = {etag, etag};
    configure_router_and_run(sf_mw, std::move(repeated));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(_session->_response.body().as<std::string>(), "Contents of file1.txt");
}

// --- Cache-Control ---------------------------------------------------------

TEST_F(StaticFilesMiddlewareTest, CacheControlCustomValue) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_cache_control(true, "public, max-age=86400");
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/file1.txt"));
    EXPECT_EQ(std::string(_session->_response.header("Cache-Control")), "public, max-age=86400");
}

TEST_F(StaticFilesMiddlewareTest, CacheControlDisabled) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_cache_control(false);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/file1.txt"));
    EXPECT_TRUE(_session->_response.header("Cache-Control").empty());
}

// --- Directory listing -----------------------------------------------------

TEST_F(StaticFilesMiddlewareTest, DirectoryListingEnabled) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_directory_listing(true).with_serve_index_file(false);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/"));

    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(std::string(_session->_response.header("Content-Type")), "text/html; charset=utf-8");
    const std::string body = _session->_response.body().as<std::string>();
    EXPECT_NE(body.find("<a href=\"/subdir/\">subdir/</a>"), std::string::npos);
    EXPECT_NE(body.find("<a href=\"/file1.txt\">file1.txt</a>"), std::string::npos);
    EXPECT_FALSE(_session->_final_handler_called);
}

// A request path that begins with `//` -- an HTTP/1.1 origin-form path since Huly QB-1177 -- never begins a link with
// it: `href="//file1.txt"` is a network-path reference, a link to the host `file1.txt`.
TEST_F(StaticFilesMiddlewareTest, DirectoryListingLinksNeverBeginWithTwoSlashes) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_directory_listing(true).with_serve_index_file(false);
    struct Case {
        std::string path, link;
    };
    for (auto const &c :
         {Case{"//", "<a href=\"/file1.txt\">file1.txt</a>"}, Case{"///subdir/", "<a href=\"/subdir/file2.css\">file2.css</a>"}}) {
        configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, c.path));
        EXPECT_EQ(_session->_response.status(), qb::http::status::OK) << c.path;
        const std::string body = _session->_response.body().as<std::string>();
        EXPECT_NE(body.find(c.link), std::string::npos) << c.path << "\n" << body;
        EXPECT_EQ(body.find("href=\"//"), std::string::npos) << c.path << "\n" << body;
    }
}

TEST_F(StaticFilesMiddlewareTest, DirectoryListingSubdir) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_directory_listing(true).with_serve_index_file(false);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/subdir/"));

    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(std::string(_session->_response.header("Content-Type")), "text/html; charset=utf-8");
    const std::string body = _session->_response.body().as<std::string>();
    EXPECT_NE(body.find("<a href=\"/subdir/file2.css\">file2.css</a>"), std::string::npos) << body;
    EXPECT_NE(body.find("<a href=\"/subdir/index.html\">index.html</a>"), std::string::npos) << body;
    EXPECT_NE(body.find("<h1>Index of subdir</h1>"), std::string::npos) << body;
    EXPECT_NE(body.find("<a href=\"../\">../</a>"), std::string::npos) << body;
    EXPECT_FALSE(_session->_final_handler_called);
}

TEST_F(StaticFilesMiddlewareTest, DirectoryListingWithSpecialCharsInFilenames) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_directory_listing(true).with_serve_index_file(false);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/"));

    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    const std::string body = _session->_response.body().as<std::string>();

    EXPECT_NE(body.find("<a href=\"/file%20with%20spaces.txt\">file with spaces.txt</a>"), std::string::npos) << body;
    EXPECT_NE(body.find("<a href=\"/file%26name.html\">file&amp;name.html</a>"), std::string::npos) << body;
    EXPECT_NE(body.find("<a href=\"/file%27quote.txt\">file&#39;quote.txt</a>"), std::string::npos) << body;
#ifndef _WIN32
    EXPECT_NE(body.find("<a href=\"/file%22double.txt\">file&quot;double.txt</a>"), std::string::npos) << body;
    EXPECT_NE(body.find("<a href=\"/%3Ctag%3E.xml\">&lt;tag&gt;.xml</a>"), std::string::npos) << body;
#endif
}

#ifndef _WIN32
TEST_F(StaticFilesMiddlewareTest, DirectoryListingEncodesUtf8Filename) {
    // "café.txt" => UTF-8 bytes 0xC3 0xA9 for 'é'; the href must percent-encode
    // each byte (%C3%A9) while the display text keeps the literal UTF-8.
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_directory_listing(true).with_serve_index_file(false);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/"));

    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    const std::string body = _session->_response.body().as<std::string>();
    EXPECT_NE(body.find("<a href=\"/caf%C3%A9.txt\">caf\xC3\xA9.txt</a>"), std::string::npos) << body;
}
#endif

// The error of one entry was left where the loop reads the directory's: a link that leads nowhere hid every entry after it,
// under "Error reading directory contents." (Huly QB-1284).
TEST_F(StaticFilesMiddlewareTest, AnEntryThatCannotBeReadHidesNoOther) {
    if (!symlinks_available_or_fail_on_ci("a-dangling-link-hides-no-entry"))
        GTEST_SKIP() << "Platform did not allow symlink creation; skipping locally.";
    const auto dir = _test_root_dir / "mixed";
    for (int i = 0; i < 12; ++i) {
        create_test_file(dir / ("file" + std::to_string(i) + ".txt"), std::string(static_cast<std::size_t>(i), 'x'));
        std::filesystem::create_symlink(dir / "nowhere", dir / ("file" + std::to_string(i) + ".link"));
    }
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_directory_listing(true).with_serve_index_file(false);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/mixed/"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    const auto page = _session->_response.body().as<std::string>();
    for (int i = 0; i < 12; ++i)
        EXPECT_NE(page.find(".txt</a></td><td>" + std::to_string(i) + "</td><td>"), std::string::npos) << i << "\n" << page;
    EXPECT_EQ(page.find("Error reading"), std::string::npos) << page;
}

#if !defined(_WIN32)
// A directory that cannot be read is listed as one that could not be, never as an empty one.
TEST_F(StaticFilesMiddlewareTest, ADirectoryThatCannotBeReadIsNotListedAsEmpty) {
    if (::geteuid() == 0)
        GTEST_SKIP() << "root reads every directory";
    const auto dir = _test_root_dir / "closed";
    create_test_file(dir / "file.txt", "x");
    std::filesystem::permissions(dir, std::filesystem::perms::owner_exec);
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_directory_listing(true).with_serve_index_file(false);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/closed/"));
    std::filesystem::permissions(dir, std::filesystem::perms::owner_all);
    const auto page = _session->_response.body().as<std::string>();
    EXPECT_NE(page.find("Error reading directory contents."), std::string::npos) << page;
    EXPECT_TRUE(page.ends_with("</html>")) << page;
}
#endif

// A URL is UTF-8 whatever the machine: the file it names is served, and the page of its directory tells its name in the
// same octets. On Windows a path made of a `std::string`, and `path::string()`, go through the ANSI code page, which
// takes the octets for others and throws for what it lacks: such a file was not found, and one such name lost the page
// of the whole directory (Huly QB-1284).
TEST_F(StaticFilesMiddlewareTest, AFileNamedOutsideAsciiIsServedAndListedByItsUtf8Octets) {
    struct Name {
        const char8_t *file;
        const char    *url;
        const char    *text;
    };
    const std::array names{
        Name{u8"caf\u00e9 cr\u00e8me.TXT", "caf%C3%A9%20cr%C3%A8me.TXT", "caf\xC3\xA9 cr\xC3\xA8me.TXT"},
        Name{u8"\u0141ukasz.txt", "%C5%81ukasz.txt", "\xC5\x81ukasz.txt"},
        Name{u8"\u65e5\u672c.txt", "%E6%97%A5%E6%9C%AC.txt", "\xE6\x97\xA5\xE6\x9C\xAC.txt"}
    };
    const auto        dir = _test_root_dir / u8"\u00e9t\u00e9";
    const std::string url = "/%C3%A9t%C3%A9/";
    std::filesystem::create_directories(dir);
    for (const auto &name : names)
        std::ofstream(dir / name.file) << name.url;
#ifdef _WIN32 // a name NTFS takes and no octets of a URL name: an unpaired surrogate
    std::ofstream(dir / std::wstring{L'n', L'o', static_cast<wchar_t>(0xD800), L'.', L't', L'x', L't'}) << "x";
#endif
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_directory_listing(true).with_serve_index_file(false);
    for (const bool reject_links : {false, true}) {
        options.with_reject_symlinks(reject_links);
        auto sf_mw = make_mw(options);
        for (const auto &name : names) {
            configure_router_and_run(sf_mw, create_request(qb::http::method::GET, url + name.url));
            EXPECT_EQ(_session->_response.status(), qb::http::status::OK) << name.url;
            EXPECT_EQ(_session->_response.body().as<std::string>(), name.url);
            EXPECT_EQ(_session->_response.header("Content-Type"), "text/plain; charset=utf-8") << name.url;
        }
        configure_router_and_run(sf_mw, create_request(qb::http::method::GET, url));
        ASSERT_EQ(_session->_response.status(), qb::http::status::OK);
        const std::string page = _session->_response.body().as<std::string>();
        EXPECT_NE(page.find("<title>Index of \xC3\xA9t\xC3\xA9</title>"), std::string::npos) << page;
        for (const auto &name : names)
            EXPECT_NE(page.find("<a href=\"" + url + name.url + "\">" + name.text + "</a>"), std::string::npos) << page;
        // Octets that are not UTF-8 name none of these files, `%E9` being the accent in a code page: refused, never a 500.
        configure_router_and_run(sf_mw, create_request(qb::http::method::GET, url + "caf%E9%20cr%E8me.TXT"));
        const auto refused = _session->_response.status();
        EXPECT_TRUE(refused == qb::http::status::NOT_FOUND || refused == qb::http::status::FORBIDDEN) << refused;
    }
}

// The listing's link prefix is the request path, which may legally hold '&' (a sub-delim, RFC
// 3986 section 3.3): written raw into an href, `&copy;` is a character reference and the browser
// follows another path (Huly QB-543). The prefix is escaped for the attribute; '%' stays as is,
// so an already percent-encoded path is not encoded twice; and the link, attribute-decoded,
// opens the entry it names.
TEST_F(StaticFilesMiddlewareTest, DirectoryListingEscapesTheRequestPathPrefix) {
    create_test_file(_test_root_dir / "a&copy;b" / "f.txt", "inside a&copy;b");
    create_test_file(_test_root_dir / "x y" / "g.txt", "inside x y");
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_directory_listing(true).with_serve_index_file(false);

    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/a&copy;b/"));
    ASSERT_EQ(_session->_response.status(), qb::http::status::OK);
    std::string body = _session->_response.body().as<std::string>();
    EXPECT_NE(body.find("<a href=\"/a&amp;copy;b/f.txt\">f.txt</a>"), std::string::npos) << body;
    EXPECT_EQ(body.find("href=\"/a&copy;"), std::string::npos) << "the prefix reached the attribute unescaped: " << body;

    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/x%20y/"));
    ASSERT_EQ(_session->_response.status(), qb::http::status::OK);
    body = _session->_response.body().as<std::string>();
    EXPECT_NE(body.find("<a href=\"/x%20y/g.txt\">g.txt</a>"), std::string::npos) << "'%' must not be encoded twice: " << body;

    // The attribute value decodes to the path that was listed, and that path opens the entry.
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/a&copy;b/f.txt"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(_session->_response.body().as<std::string>(), "inside a&copy;b");
}

TEST_F(StaticFilesMiddlewareTest, DirectoryListingDisabledServeIndexFalse) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_directory_listing(false).with_serve_index_file(false);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::FORBIDDEN);
    EXPECT_EQ(_session->_response.body().as<std::string>(), "Directory listing not allowed.");
    EXPECT_FALSE(_session->_final_handler_called);
}

// --- Misc serving ----------------------------------------------------------

TEST_F(StaticFilesMiddlewareTest, ServeEmptyFile) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/empty.txt"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(_session->_response.body().as<std::string>(), "");
    EXPECT_EQ(std::string(_session->_response.header("Content-Type")), "text/plain; charset=utf-8");
    EXPECT_EQ(std::string(_session->_response.header("Content-Length")), "0");
    EXPECT_FALSE(_session->_final_handler_called);
}

TEST_F(StaticFilesMiddlewareTest, DefaultMimeTypeForUnknownExtension) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_default_mime_type("application/x-custom-unknown");
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/no_extension_file"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(std::string(_session->_response.header("Content-Type")), "application/x-custom-unknown");
    EXPECT_FALSE(_session->_final_handler_called);
}

TEST_F(StaticFilesMiddlewareTest, MimeTypeOverride) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.add_mime_type(".txt", "text/custom-text-type");
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/file1.txt"));
    EXPECT_EQ(std::string(_session->_response.header("Content-Type")), "text/custom-text-type");
}

TEST_F(StaticFilesMiddlewareTest, CaseSensitiveResolutionIsDeterministicPerFilesystem) {
    // Deterministic via the one-shot case-sensitivity probe: the expected status
    // is fixed per platform, never a never-fail 200-or-404 union.
    qb::http::StaticFilesOptions options(_test_root_dir);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/FILE1.TXT"));

    if (_filesystem_case_insensitive) {
        EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
        EXPECT_EQ(_session->_response.body().as<std::string>(), "Contents of file1.txt");
    } else {
        EXPECT_EQ(_session->_response.status(), qb::http::status::NOT_FOUND);
    }
}

// --- Path normalisation ----------------------------------------------------

TEST_F(StaticFilesMiddlewareTest, PathNormalizationLeadingSlashes) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "//file1.txt"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(_session->_response.body().as<std::string>(), "Contents of file1.txt");
}

TEST_F(StaticFilesMiddlewareTest, PathNormalizationInternalSlashes) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/subdir//file2.css"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(_session->_response.body().as<std::string>(), "/* CSS content for file2 */");
}

TEST_F(StaticFilesMiddlewareTest, PathNormalizationDotSegment) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/./file1.txt"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(_session->_response.body().as<std::string>(), "Contents of file1.txt");
}

// --- Security: traversal ---------------------------------------------------
//
// Each of these must be DENIED. The exact denial code (403 vs 404) can vary by
// where the canonicalisation rejects the path, so the union is intentional for
// the "must be denied" cases — but a simple `/../x` is pinned to 403.

TEST_F(StaticFilesMiddlewareTest, DirectoryTraversalAttemptIsForbidden) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/../some_other_file.txt"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::FORBIDDEN);
    EXPECT_EQ(_session->_response.body().as<std::string>(), "Forbidden");
    EXPECT_FALSE(_session->_final_handler_called);
}

TEST_F(StaticFilesMiddlewareTest, SecurityPathTraversalSimple) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/../outside_root.txt"));
    expect_traversal_denied();
}

TEST_F(StaticFilesMiddlewareTest, SecurityPathTraversalWithPathPrefix) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_path_prefix_to_strip("/static");
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/static/../outside_root.txt"));
    expect_traversal_denied();
}

TEST_F(StaticFilesMiddlewareTest, SecurityPathTraversalDeep) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/subdir/../../../outside_root.txt"));
    expect_traversal_denied();
}

TEST_F(StaticFilesMiddlewareTest, SecurityPathTraversalEncodedDotDotSlash) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/..%2Foutside_root.txt"));
    expect_traversal_denied();
}

TEST_F(StaticFilesMiddlewareTest, SecurityPathTraversalEncodedDotDotBackslash) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/..%5Coutside_root.txt"));
    expect_traversal_denied();
}

TEST_F(StaticFilesMiddlewareTest, SecurityPathTraversalDoubleEncodedSlash) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/..%252Foutside_root.txt"));
    expect_traversal_denied();
}

TEST_F(StaticFilesMiddlewareTest, EncodedTraversalIsRejected) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/%2e%2e%2f%2e%2e%2fetc%2fpasswd"));
    EXPECT_TRUE(_session->_response.status() == qb::http::status::FORBIDDEN || _session->_response.status() == qb::http::status::NOT_FOUND)
        << "Status was " << _session->_response.status();
    EXPECT_FALSE(_session->_final_handler_called);
}

TEST_F(StaticFilesMiddlewareTest, SecurityPathNullByteInjection) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/file1.txt%00other.txt"));
    EXPECT_TRUE(_session->_response.status() == qb::http::status::NOT_FOUND || _session->_response.status() == qb::http::status::BAD_REQUEST
                || _session->_response.status() == qb::http::status::FORBIDDEN);
    EXPECT_FALSE(_session->_final_handler_called);
}

TEST_F(StaticFilesMiddlewareTest, SecurityAbsolutePathLikeAttempt) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    auto                         sf_mw = make_mw(options);

    configure_router_and_run(sf_mw, create_request(qb::http::method::GET, "/C:/Windows/System32/calc.exe"));
    EXPECT_TRUE(_session->_response.status() == qb::http::status::FORBIDDEN || _session->_response.status() == qb::http::status::NOT_FOUND);

    configure_router_and_run(sf_mw, create_request(qb::http::method::GET, "//attacker_server/share/data.txt"));
    EXPECT_TRUE(_session->_response.status() == qb::http::status::FORBIDDEN || _session->_response.status() == qb::http::status::NOT_FOUND);
}

TEST_F(StaticFilesMiddlewareTest, SecurityLongInBoundsPathYieldsNotFound) {
    // A long but well-formed, in-bounds nonexistent path resolves cleanly to
    // "no such file": weakly_canonical succeeds and the existence check fails,
    // giving a deterministic 404 — never a security rejection.
    //
    // The path must be long in TOTAL yet keep every component under the
    // filesystem's per-component limit (POSIX NAME_MAX, 255 on Linux/macOS).
    // A single 512-char segment is NOT in-bounds: weakly_canonical fails with
    // ENAMETOOLONG, the resolver returns an empty path, and the middleware
    // (correctly) treats an unresolvable path as 403 FORBIDDEN — see the
    // companion assertion below. So the in-bounds path is built from several
    // sub-NAME_MAX (200-char) segments instead.
    qb::http::StaticFilesOptions options(_test_root_dir);

    const std::string seg(200, 'a'); // < NAME_MAX(255), so each component resolves
    const std::string long_in_bounds = "/" + seg + "/" + seg + "/" + seg + ".txt";
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, long_in_bounds));

    EXPECT_EQ(_session->_response.status(), qb::http::status::NOT_FOUND)
        << "An in-bounds path naming no file must be 404, not a security code. Status was " << _session->_response.status();
    EXPECT_FALSE(_session->_final_handler_called);

    // Boundary companion: a single component OVER the per-component limit. The
    // security invariant is that it is DENIED and never serves out-of-root content;
    // the exact denial code is platform-dependent and both are correct:
    //   - POSIX: weakly_canonical fails with ENAMETOOLONG (NAME_MAX 255) → resolver
    //     returns empty → middleware treats the unresolvable path as 403 FORBIDDEN.
    //   - Windows (MSVC STL): weakly_canonical resolves the over-long tail purely
    //     lexically (it only canonicalises the existing prefix), so it succeeds and
    //     the existence check then fails → 404 NOT_FOUND.
    // Pin the invariant (denied), not a POSIX-specific status.
    const std::string over_name_max(512, 'a');
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/" + over_name_max + ".txt"));
    EXPECT_TRUE(_session->_response.status() == qb::http::status::FORBIDDEN || _session->_response.status() == qb::http::status::NOT_FOUND)
        << "An over-NAME_MAX component must be denied (403 where the FS rejects the name, "
           "404 where it lexically resolves to a missing file). Status was "
        << _session->_response.status();
    EXPECT_FALSE(_session->_final_handler_called);
}

#ifdef _WIN32
// A junction is a link that `is_symlink()` does not tell of, and it takes no privilege to make (Huly QB-1284).
TEST_F(StaticFilesMiddlewareTest, RejectSymlinksOptionBlocksJunctions) {
    const auto  junction = _test_root_dir / "junction";
    std::string make     = "cmd /c mklink /J \"" + junction.string() + "\" \"" + (_test_root_dir / "subdir").string() + "\" >NUL";
    ASSERT_EQ(std::system(make.c_str()), 0) << make;
    qb::http::StaticFilesOptions options(_test_root_dir);
    EXPECT_FALSE(options.reject_symlinks);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/junction/file2.css"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK); // it stays under the root

    options.with_reject_symlinks(true);
    for (const char *url : {"/junction/file2.css", "/junction/", "/junction"}) {
        configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, url));
        EXPECT_EQ(_session->_response.status(), qb::http::status::FORBIDDEN) << url;
    }
    options.with_index_file_name("junction/index.html"); // a configured index name goes through the same question
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::FORBIDDEN);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/subdir/file2.css"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
}
#endif

// --- Security: symlinks (capability-gated, never silently green) ------------

TEST_F(StaticFilesMiddlewareTest, SecuritySymlinkToOutsideRootIsForbidden) {
    if (!symlinks_available_or_fail_on_ci("symlink-escape-is-denied"))
        GTEST_SKIP() << "Platform did not allow symlink creation; skipping locally.";

    qb::http::StaticFilesOptions options(_test_root_dir);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/symlink_to_outside.txt"));
    EXPECT_TRUE(_session->_response.status() == qb::http::status::FORBIDDEN || _session->_response.status() == qb::http::status::NOT_FOUND)
        << "Status code was: " << _session->_response.status();
    EXPECT_FALSE(_session->_final_handler_called);

    // Directory index selection must apply the same containment rule as a
    // direct request for the link.
    std::error_code ec;
    const auto      dir = _test_root_dir / "outside_index_dir";
    std::filesystem::create_directory(dir, ec);
    ASSERT_FALSE(ec) << ec.message();
    std::filesystem::create_symlink(_outside_file_path, dir / "index.html", ec);
    ASSERT_FALSE(ec) << ec.message();
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/outside_index_dir/index.html"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::FORBIDDEN);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/outside_index_dir/"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::FORBIDDEN);
    EXPECT_NE(_session->_response.body().as<std::string>(), "Contents of file outside root");
    EXPECT_FALSE(_session->_final_handler_called);

    // The root path is anchored at construction, but its directory contents
    // can be replaced later; index selection must still inspect the final path.
    const auto mutable_root = _test_root_dir / "mutable_root";
    create_test_file(mutable_root / "index.html", "Original index");
    qb::http::StaticFilesOptions mutable_options(mutable_root);
    auto                         mutable_mw = make_mw(mutable_options);
    std::filesystem::rename(mutable_root, _test_root_dir / "mutable_root_old", ec);
    ASSERT_FALSE(ec) << ec.message();
    std::filesystem::create_directory(mutable_root, ec);
    ASSERT_FALSE(ec) << ec.message();
    std::filesystem::create_symlink(_outside_file_path, mutable_root / "index.html", ec);
    ASSERT_FALSE(ec) << ec.message();
    configure_router_and_run(mutable_mw, create_request(qb::http::method::GET, "/"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::FORBIDDEN);
    EXPECT_NE(_session->_response.body().as<std::string>(), "Contents of file outside root");
}

TEST_F(StaticFilesMiddlewareTest, SecuritySymlinkToInsideRootIsOk) {
    if (!symlinks_available_or_fail_on_ci("inside-symlink-is-served"))
        GTEST_SKIP() << "Platform did not allow symlink creation; skipping locally.";

    qb::http::StaticFilesOptions options(_test_root_dir);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/symlink_to_inside.txt"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK) << "Body: " << _session->_response.body().as<std::string>();
    EXPECT_EQ(_session->_response.body().as<std::string>(), "Contents of file1.txt");
    EXPECT_EQ(std::string(_session->_response.header("Content-Type")), "text/plain; charset=utf-8");
    EXPECT_FALSE(_session->_final_handler_called);

    std::error_code ec;
    const auto      dir = _test_root_dir / "inside_index_dir";
    std::filesystem::create_directory(dir, ec);
    ASSERT_FALSE(ec) << ec.message();
    std::filesystem::create_symlink(_test_root_dir / "file1.txt", dir / "index.html", ec);
    ASSERT_FALSE(ec) << ec.message();
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/inside_index_dir/"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(_session->_response.body().as<std::string>(), "Contents of file1.txt");
    EXPECT_EQ(std::string(_session->_response.header("Content-Type")), "text/html; charset=utf-8");
}

TEST_F(StaticFilesMiddlewareTest, RejectSymlinksOptionBlocksInsideLinks) {
    if (!symlinks_available_or_fail_on_ci("reject-symlinks-blocks-inside-link"))
        GTEST_SKIP() << "Platform did not allow symlink creation; skipping locally.";

    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_reject_symlinks(true);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/symlink_to_inside.txt"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::FORBIDDEN);
    EXPECT_FALSE(_session->_final_handler_called);

    std::error_code ec;
    const auto      dir = _test_root_dir / "rejected_index_dir";
    std::filesystem::create_directory(dir, ec);
    ASSERT_FALSE(ec) << ec.message();
    std::filesystem::create_symlink(_test_root_dir / "file1.txt", dir / "index.html", ec);
    ASSERT_FALSE(ec) << ec.message();
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/rejected_index_dir/"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::FORBIDDEN);
    EXPECT_FALSE(_session->_final_handler_called);
}

TEST_F(StaticFilesMiddlewareTest, ConfiguredIndexPathCannotEscapeRoot) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_index_file_name("../outside_root.txt");
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::FORBIDDEN);
    EXPECT_NE(_session->_response.body().as<std::string>(), kOutsideRootSecret);

    // A sibling file shares the root's string prefix; component comparison
    // must still reject it.
    options.with_index_file_name("../" + _outside_file_path.filename().string());
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::FORBIDDEN);
    EXPECT_NE(_session->_response.body().as<std::string>(), "Contents of file outside root");

    options.with_index_file_name(_outside_file_path.string());
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::FORBIDDEN);
    EXPECT_NE(_session->_response.body().as<std::string>(), "Contents of file outside root");
}

// A filesystem root is a valid static root (Huly QB-542): its canonical form already ends with
// the separator ("/" on POSIX, "C:\" on Windows), so the containment check must not demand
// another one after it. The fixture's own file is reached through the root that contains it;
// a sibling that only shares the configured root's string prefix stays refused.
TEST_F(StaticFilesMiddlewareTest, FilesystemRootServesItsDescendants) {
    const std::filesystem::path fs_root = _test_root_dir.root_path();
    ASSERT_FALSE(fs_root.empty());
    // The request path is the file's path below that root, percent-encoded segment by segment.
    std::string target;
    for (const auto &segment : (_test_root_dir / "file1.txt").relative_path()) {
        target += '/';
        target += qb::http::utility::uri_encode_component(segment.string());
    }
    qb::http::StaticFilesOptions options(fs_root);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, target));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK) << target;
    EXPECT_EQ(_session->_response.body().as<std::string>(), "Contents of file1.txt") << target;

    // Control: an ordinary root keeps its separator boundary against a prefix-sharing sibling.
    create_test_file(_test_root_dir.parent_path() / (_test_root_dir.filename().string() + "_sibling") / "f.txt", kOutsideRootSecret);
    qb::http::StaticFilesOptions ordinary(_test_root_dir);
    configure_router_and_run(make_mw(ordinary),
                             create_request(qb::http::method::GET, "/../" + _test_root_dir.filename().string() + "_sibling/f.txt"));
    expect_traversal_denied();
}

// --- DoS guard: max_file_size ----------------------------------------------

TEST_F(StaticFilesMiddlewareTest, MaxFileSizeRejectsLargeFiles) {
    create_test_file(_test_root_dir / "big.bin", std::string(2048, 'x'));
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_max_file_size(1024);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/big.bin"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::PAYLOAD_TOO_LARGE);
    EXPECT_FALSE(_session->_final_handler_called);
}

TEST_F(StaticFilesMiddlewareTest, MaxFileSizeZeroDisablesCap) {
    create_test_file(_test_root_dir / "huge.bin", std::string(4096, 'y'));
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_max_file_size(0);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/huge.bin"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(_session->_response.body().size(), 4096u);
}

// A Range request against an oversize file still hits the whole-file DoS cap
// (which dominates: the per-range cap can only fire when full_file_size already
// exceeds the budget, so the full-file guard returns first). Pins that Range +
// max_file_size interact safely.
TEST_F(StaticFilesMiddlewareTest, RangeRequestAgainstOversizeFileYields413) {
    create_test_file(_test_root_dir / "big.bin", std::string(4096, 'z'));
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_range_requests(true).with_max_file_size(16);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/big.bin", {{"Range", "bytes=0-1023"}}));
    EXPECT_EQ(_session->_response.status(), qb::http::status::PAYLOAD_TOO_LARGE);
}

// --- Streaming (Huly QB-101) -------------------------------------------------
// The mock session offers no streaming hooks, as HTTP/2 and HTTP/3 do not: every body is read whole, whatever
// stream_threshold says, and max_file_size bounds it as before. The streamed path runs over a real HTTP/1.1 session in
// system/middleware/static-files-stream.cpp.

TEST_F(StaticFilesMiddlewareTest, StreamThresholdDefaultsToTheStreamHighWatermark) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    EXPECT_EQ(options.stream_threshold, qb::http::default_stream_high_watermark);
    EXPECT_EQ(&options.with_stream_threshold(5), &options);
    EXPECT_EQ(options.stream_threshold, 5u);
}

TEST_F(StaticFilesMiddlewareTest, ASessionThatCannotStreamReadsABodyOverTheThresholdWhole) {
    static_assert(!qb::http::streaming_session<MockMiddlewareSession>);
    std::string content(4096, '\0');
    for (std::size_t i = 0; i < content.size(); ++i)
        content[i] = static_cast<char>('a' + (i * 7 + i / 26) % 26);
    create_test_file(_test_root_dir / "over.bin", content);
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_stream_threshold(16).with_max_file_size(0);

    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/over.bin"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(_session->_response.header("Content-Length"), "4096");
    EXPECT_EQ(_session->_response.body().as<std::string>(), content);

    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/over.bin", {{"Range", "bytes=100-1099"}}));
    EXPECT_EQ(_session->_response.status(), qb::http::status::PARTIAL_CONTENT);
    EXPECT_EQ(_session->_response.body().as<std::string>(), content.substr(100, 1000));

    // Read whole, so still bounded: the file, the range of it, and the HEAD that mirrors the GET.
    options.with_max_file_size(1024);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/over.bin"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::PAYLOAD_TOO_LARGE);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/over.bin", {{"Range", "bytes=0-99"}}));
    EXPECT_EQ(_session->_response.status(), qb::http::status::PAYLOAD_TOO_LARGE);
    configure_router_and_run(make_mw(options), create_request(qb::http::method::HEAD, "/over.bin"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::PAYLOAD_TOO_LARGE);
}

// --- Constructor guards ----------------------------------------------------

TEST_F(StaticFilesMiddlewareTest, ConstructorRejectsEmptyRootDirectory) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.root_directory.clear();
    EXPECT_THROW((qb::http::StaticFilesMiddleware<MockMiddlewareSession>(options)), std::invalid_argument);
}

TEST_F(StaticFilesMiddlewareTest, ConstructorRejectsNonexistentRootDirectory) {
    qb::http::StaticFilesOptions options(_test_root_dir / "does_not_exist_subdir_xyz");
    EXPECT_THROW((qb::http::StaticFilesMiddleware<MockMiddlewareSession>(options)), std::runtime_error);
}

// --- Fluent option setters not otherwise exercised -------------------------

TEST_F(StaticFilesMiddlewareTest, WithRootDirectoryAndIndexFileNameSettersServeNamedIndex) {
    create_test_file(_test_root_dir / "main.page", "Custom Index Page");
    create_test_file(_test_root_dir / "100%index.html", "Literal Percent Index");

    // Build options against a throw-away path, then re-root via with_root_directory
    // and pick a non-default index file name via with_index_file_name.
    qb::http::StaticFilesOptions options(std::filesystem::temp_directory_path());
    options.with_root_directory(_test_root_dir).with_serve_index_file(true).with_index_file_name("main.page");

    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(_session->_response.body().as<std::string>(), "Custom Index Page");

    options.with_index_file_name("100%index.html");
    configure_router_and_run(make_mw(options), create_request(qb::http::method::GET, "/"));
    EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    EXPECT_EQ(_session->_response.body().as<std::string>(), "Literal Percent Index");
}

// --- cancel() is a no-op on the synchronous middleware ---------------------

#ifdef QBM_STATIC_FILES_REALPATH
TEST_F(StaticFilesMiddlewareTest, APathTheSystemHasNoMemoryToResolveIsNotForbidden) {
    const auto files = make_mw(qb::http::StaticFilesOptions(_test_root_dir));
    for (char const *path : {"/file1.txt", "/subdir/"}) {
        SCOPED_TRACE(path);
        int refused = 0;
        for (int nth = 1; nth < 50; ++nth) {
            static_files_test::g_no_memory_in = nth;
            configure_router_and_run(files, create_request(qb::http::method::GET, path));
            if (std::exchange(static_files_test::g_no_memory_in, 0) != 0)
                break;
            ++refused;
            EXPECT_EQ(_session->_response.status(), qb::http::status::INTERNAL_SERVER_ERROR) << "path " << nth << " it resolves";
        }
        EXPECT_EQ(refused, std::string_view(path).ends_with('/') ? 2 : 1); // a directory's index is a second one
        EXPECT_EQ(_session->_response.status(), qb::http::status::OK);
    }
}
#endif

TEST_F(StaticFilesMiddlewareTest, CancelIsNoop) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    auto                         mw = make_mw(options);
    EXPECT_NO_THROW(mw->cancel());
}

} // namespace

// The typed content_type() is derived from the raw Content-Type on its first read and cached; the
// typed mutators (and refresh_content_type) drop that cache, a raw headers() edit does not. The 304
// and 416 paths erased the raw header, so a Content-Type an earlier middleware set AND read survived
// in the typed view of a response that no longer carries it -- for any later reader, the compression
// middleware's content-type check included (Huly QB-1068).
TEST_F(StaticFilesMiddlewareTest, NotModifiedAndUnsatisfiableRangeDropTheTypedContentTypeToo) {
    qb::http::StaticFilesOptions options(_test_root_dir);
    options.with_etags(true);
    options.with_range_requests(true);
    auto sf_mw = make_mw(options);

    configure_router_and_run(sf_mw, create_request(qb::http::method::GET, "/file1.txt"));
    const std::string etag = std::string(_session->_response.header("ETag"));
    ASSERT_FALSE(etag.empty());

    const auto run_after_a_reader = [&](qb::http::Request request) {
        _router = std::make_unique<qb::http::Router<MockMiddlewareSession>>();
        _router->use([](auto ctx, auto next) {
            ctx->response().set_header("Content-Type", "text/html; charset=utf-8");
            (void) ctx->response().content_type(); // a read caches the typed view
            next();
        });
        _router->use(sf_mw);
        _router->get("/*catch_all", dummy_final_handler());
        _router->compile();
        _session->reset();
        _router->route(_session, std::move(request));
    };

    run_after_a_reader(create_request(qb::http::method::GET, "/file1.txt", {{"If-None-Match", etag}}));
    ASSERT_EQ(_session->_response.status(), qb::http::status::NOT_MODIFIED);
    EXPECT_FALSE(_session->_response.has_header("Content-Type"));
    EXPECT_EQ(_session->_response.content_type().type(), "application/octet-stream") << "304: the typed view must follow the raw map";

    run_after_a_reader(create_request(qb::http::method::GET, "/file1.txt", {{"Range", "bytes=1000-2000"}}));
    ASSERT_EQ(_session->_response.status(), qb::http::status::RANGE_NOT_SATISFIABLE);
    EXPECT_FALSE(_session->_response.has_header("Content-Type"));
    EXPECT_EQ(_session->_response.content_type().type(), "application/octet-stream") << "416: the typed view must follow the raw map";
}
