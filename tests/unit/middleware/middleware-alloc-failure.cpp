/**
 * @file qbm/http/tests/unit/middleware/middleware-alloc-failure.cpp
 * @brief A request that goes through a middleware of the module is answered once, whatever allocation is refused on its way.
 *
 * Each middleware is put in front of a handler, and each allocation its request makes on the way through the router is
 * refused in turn (Huly QB-1284). The program goes on. The request is answered once, or the refusal reaches the caller of
 * `route()`, which answers for it. An answer is the one the request gets when nothing is refused, or a `500`: a refusal is
 * no verdict of the middleware's -- no `401`, no `403`, no `429` for a request it lets through --, and what a middleware
 * writes is whole or absent. The same request, made again with nothing refused, gets its answer.
 *
 * What reads JSON (`JwtMiddleware`, `AuthMiddleware`, `RecaptchaMiddleware`) has its first allocations refused alone, those before the first
 * JSON value: the library asks for memory in the destructor of an object, and ends the program there when it is refused.
 * What it does with a long claim is refused by size, the destructor's few octets granted.
 *
 * The binary replaces the global allocation functions (qb's qb_test_global_allocation.h), so it shares itself with no other
 * test.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <chrono>
#include <cstddef>
#include <filesystem>
#include <fstream>
#include <functional>
#include <gtest/gtest.h>
#include <memory>
#include <new>
#include <regex>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "qb_test_global_allocation.h" // qb's tests/shared: the twenty global allocation forms, replaced
#include <qbm/http/http.h>
#include <qbm/http/middleware/all.h>
#include <qbm/http/middleware/recaptcha.h>

#if defined(_ITERATOR_DEBUG_LEVEL) && _ITERATOR_DEBUG_LEVEL > 0
#define QBM_MIDDLEWARE_ALLOC_SKIP_IN_MSVC_DEBUG() \
    GTEST_SKIP() << "MSVC's debug STL allocates a container proxy in noexcept moves: an injected failure there terminates in the library"
#else
#define QBM_MIDDLEWARE_ALLOC_SKIP_IN_MSVC_DEBUG() static_cast<void>(0)
#endif

namespace middleware_alloc_failure_test {

/// 0: every allocation succeeds. k > 0: the k-th allocation from now is refused, and the next ones succeed.
std::size_t g_fail_in = 0;
std::size_t g_least   = 0;     ///< the allocations of fewer octets are granted, and not counted
bool        g_fired   = false; ///< the armed allocation was reached, and refused

void
arm(std::size_t const nth, std::size_t const least = 0) noexcept {
    g_least   = least;
    g_fired   = false;
    g_fail_in = nth;
}

bool
disarm() noexcept {
    g_fail_in = 0;
    return g_fired;
}

} // namespace middleware_alloc_failure_test

bool
qb::test::global_allocation::admit(std::size_t const bytes) noexcept {
    using namespace middleware_alloc_failure_test;
    if (bytes >= g_least && g_fail_in != 0 && --g_fail_in == 0) {
        g_fired = true;
        return false;
    }
    return true;
}

namespace middleware_alloc_failure_test {

/// What the router asks of a session: it keeps what it is answered, and refuses nothing.
struct Session {
    int                answers = 0;
    qb::http::Response answer;

    Session &
    operator<<(qb::http::Response const &response) {
        std::size_t const left = std::exchange(g_fail_in, 0); // the copy is the test's: no allocation of it is refused
        ++answers;
        answer    = response;
        g_fail_in = left;
        return *this;
    }
};

using Ctx        = qb::http::Context<Session>;
using Router     = qb::http::Router<Session>;
using Middleware = std::shared_ptr<qb::http::IMiddleware<Session>>;

std::string const kText = [] {
    std::string text;
    for (int i = 0; text.size() < 6000; ++i)
        text += "a line of the answer, " + std::to_string(i % 7) + "\n";
    return text;
}();

qb::http::Request
request(qb::http::method const method, char const *const target = "/through",
        std::vector<std::pair<std::string, std::string>> const &fields = {}) {
    qb::http::Request made;
    made.method()      = method;
    made.uri()         = qb::io::uri(target);
    made.major_version = 1;
    made.minor_version = 1;
    made.set_header("Host", "example.test");
    for (auto const &[name, value] : fields)
        made.add_header(name, value);
    made.parse_cookie_header();
    return made;
}

/// One middleware on the way of one request.
struct Way {
    std::string                                     name;
    std::function<void(Router &)>                   put; ///< puts the middleware on the router
    std::function<qb::http::Request()>              ask;
    int                                             status  = 200; ///< what the request is answered with nothing refused
    std::function<void(Ctx &)>                      handler = {};  ///< what the handler does besides the answer
    std::function<void(qb::http::Response const &)> whole   = {};  ///< the answer read
    std::size_t                                     most    = 0;   ///< how many are refused at most; 0: every one
    std::size_t                                     least   = 0;   ///< the octets an allocation has at least to be refused
};

void
use(Router &router, Middleware middleware) {
    router.use(std::move(middleware));
}

/// Its own folder, with one file in it.
struct Folder {
    std::filesystem::path path =
        std::filesystem::temp_directory_path() / ("middleware_alloc_failure_" + uuids::to_string(qb::generate_random_uuid()));
    Folder() {
        std::filesystem::create_directories(path);
        std::ofstream(path / "file.txt", std::ios::binary) << kText;
    }
    ~Folder() {
        std::error_code ignored;
        std::filesystem::remove(path / "file.txt", ignored);
        std::filesystem::remove(path, ignored);
    }
};

std::vector<Way>
ways() {
    using qb::http::method;
    static Folder const folder;
    std::vector<Way>    all;
    auto const          get = [] {
        return request(method::GET);
    };

    all.push_back({"nothing", [](Router &) {}, get});
    all.push_back(
        {"access_log", [](Router &router) { router.add_observer(qb::http::access_log<Session>([](std::string_view) {})); },
         [] {
             return request(method::GET, "/through?a=1",
                            {{"Referer", "https://example.test/from/a/page"}, {"User-Agent", kText.substr(0, 90)}});
         }});
    all.push_back({"metrics", [](Router &router) { router.add_observer(std::make_shared<qb::http::RequestMetrics<Session>>()); }, get});
    all.push_back(
        {"conditional",
         [](Router &router) {
             use(router,
                 qb::http::conditional_middleware<Session>([](auto const &) { return true; }, qb::http::security_headers_middleware<Session>(),
                                                           qb::http::request_id_middleware<Session>()));
         },
         get});
    auto const allowed = [](qb::http::Response const &answer) {
        EXPECT_EQ(answer.header("Access-Control-Allow-Origin"), "https://a-page-of-this-program.example.test")
            << "an origin allowed, told it is not";
        EXPECT_TRUE(answer.body().as<std::string>() == kText);
    };
    all.push_back(
        {"cors",
         [](Router &router) { use(router, qb::http::cors_secure_middleware<Session>({"https://a-page-of-this-program.example.test"})); },
         [] { return request(method::GET, "/through", {{"Origin", "https://a-page-of-this-program.example.test"}}); },
         200,
         {},
         allowed});
    all.push_back(
        {"cors, a pattern",
         [](Router &router) {
             qb::http::CorsOptions options;
             // a look-ahead and a long repeat: the question itself asks for memory
             options.origin_patterns({R"(^https://(?=.*page)[a-z-]{1,200}\.example\.test$)"});
             use(router, qb::http::cors_middleware<Session>(options));
         },
         [] { return request(method::GET, "/through", {{"Origin", "https://a-page-of-this-program.example.test"}}); },
         200,
         {},
         allowed});
    all.push_back(
        {"cors, a function",
         [](Router &router) {
             qb::http::CorsOptions options;
             options.origin_matcher([](std::string const &origin) { return std::string(origin).ends_with(".example.test"); });
             use(router, qb::http::cors_middleware<Session>(options));
         },
         [] { return request(method::GET, "/through", {{"Origin", "https://a-page-of-this-program.example.test"}}); },
         200,
         {},
         allowed});
    all.push_back(
        {"csrf",
         [](Router &router) {
             qb::http::CsrfOptions options;
             options.trusted_origin("https://a-page-of-this-program.example.test");
             use(router, qb::http::csrf_middleware<Session>(std::move(options)));
         },
         [] { return request(method::POST, "/through", {{"Origin", "https://a-page-of-this-program.example.test"}}); }});
#ifdef QB_HAS_SSL // a token is signed
    all.push_back(
        {"csrf, a token",
         [](Router &router) {
             qb::http::CsrfOptions options;
             options.tokens("0123456789abcdef0123456789abcdef");
             use(router, qb::http::csrf_middleware<Session>(std::move(options)));
         },
         [] {
             qb::http::CsrfOptions options;
             options.tokens("0123456789abcdef0123456789abcdef");
             static std::string const token = options.issue_token(qb::http::Request{});
             return request(method::POST, "/through",
                            {{"Sec-Fetch-Site", "same-origin"}, {"Cookie", "__Host-csrf=" + token}, {"X-CSRF-Token", token}});
         }});
    static std::string const form_token = [] {
        qb::http::CsrfOptions options;
        options.tokens("0123456789abcdef0123456789abcdef");
        return options.issue_token(qb::http::Request{});
    }();
    auto const form_way = [](std::string name, std::string type, std::string body) {
        return Way{
            std::move(name),
            [](Router &router) {
                qb::http::CsrfOptions options;
                options.tokens("0123456789abcdef0123456789abcdef");
                use(router, qb::http::csrf_middleware<Session>(std::move(options)));
            },
            [type, body] {
                auto made = request(method::POST, "/through", {{"Sec-Fetch-Site", "same-origin"}, {"Cookie", "__Host-csrf=" + form_token}});
                made.set_header("Content-Type", type);
                made.body() = body;
                return made;
            }
        };
    };
    all.push_back(form_way("csrf, a token in a form", "application/x-www-form-urlencoded",
                           "another=a+value+past+the+small+string+of+every+library&_csrf=" + form_token));
    all.push_back(form_way("csrf, a token in a multipart form", "multipart/form-data; boundary=a-boundary-of-this-program",
                           "--a-boundary-of-this-program\r\nContent-Disposition: form-data; name=\"another\"\r\n\r\na value\r\n"
                           "--a-boundary-of-this-program\r\nContent-Disposition: form-data; name=\"_csrf\"\r\n\r\n"
                               + form_token + "\r\n--a-boundary-of-this-program--\r\n"));
    all.push_back(
        {"csrf, no token yet",
         [](Router &router) {
             qb::http::CsrfOptions options;
             options.tokens("0123456789abcdef0123456789abcdef");
             use(router, qb::http::csrf_middleware<Session>(std::move(options)));
         },
         get});
#endif
    all.push_back(
        {"error_handling",
         [](Router &router) {
             auto const handling = qb::http::error_handling_middleware<Session>();
             handling->on_status(qb::http::status::NOT_FOUND, [](auto ctx) { ctx->response().body() = kText; });
             std::vector<std::shared_ptr<qb::http::IAsyncTask<Session>>> chain;
             chain.push_back(std::make_shared<qb::http::MiddlewareTask<Session>>(handling, "error handling"));
             router.set_error_task_chain(std::move(chain));
         },
         get});
    all.push_back(
        {"logging", [](Router &router) { use(router, qb::http::logging_middleware<Session>([](auto, std::string const &) {})); }, get});
    all.push_back(
        {"rate_limit",
         [](Router &router) {
             qb::http::RateLimitOptions options;
             options.max_requests(1000).window(std::chrono::minutes(5));
             use(router, qb::http::rate_limit_middleware<Session>(options));
         },
         get});
    all.push_back({"request_id", [](Router &router) { use(router, qb::http::request_id_middleware<Session>()); }, get});
    all.push_back(
        {"security_headers",
         [](Router &router) {
             auto options = qb::http::SecurityHeadersOptions::secure_defaults();
#ifdef QB_HAS_SSL // the nonce is the crypto library's
             options.with_csp_nonce();
#endif
             use(router, qb::http::security_headers_middleware<Session>(options));
         },
         get});
    all.push_back(
        {"static_files",
         [](Router &router) { use(router, qb::http::static_files_middleware<Session>(qb::http::StaticFilesOptions(folder.path))); },
         [] { return request(method::GET, "/file.txt"); },
         200,
         {},
         [](qb::http::Response const &answer) { EXPECT_TRUE(answer.body().as<std::string>() == kText); }});
    all.push_back(
        {"static_files, a part",
         [](Router &router) { use(router, qb::http::static_files_middleware<Session>(qb::http::StaticFilesOptions(folder.path))); },
         [] { return request(method::GET, "/file.txt", {{"Range", "bytes=100-299"}}); },
         206,
         {},
         [](qb::http::Response const &answer) { EXPECT_TRUE(answer.body().as<std::string>() == kText.substr(100, 200)); }});
    all.push_back(
        {"static_files, an index",
         [](Router &router) {
             qb::http::StaticFilesOptions options(folder.path);
             options.with_index_file_name("file.txt").with_reject_symlinks(true);
             use(router, qb::http::static_files_middleware<Session>(options));
         },
         [] { return request(method::GET, "/"); },
         200,
         {},
         [](qb::http::Response const &answer) { EXPECT_TRUE(answer.body().as<std::string>() == kText); }});
    all.push_back(
        {"static_files, a listing",
         [](Router &router) {
             qb::http::StaticFilesOptions options(folder.path);
             options.with_directory_listing(true).with_serve_index_file(false);
             use(router, qb::http::static_files_middleware<Session>(options));
         },
         [] { return request(method::GET, "/"); },
         200,
         {},
         [](qb::http::Response const &answer) {
             auto const page = answer.body().as<std::string>();
             EXPECT_TRUE(page.starts_with("<!DOCTYPE html>")) << page;
             EXPECT_NE(page.find(">file.txt</a></td><td>" + std::to_string(kText.size()) + "</td><td>"), std::string::npos) << page;
             EXPECT_TRUE(page.ends_with("</html>")) << "a page cut short: " << page;
         }});
    all.push_back({"timing", [](Router &router) { use(router, qb::http::timing_middleware<Session>([](auto const &) {})); }, get});
    all.push_back(
        {"transform",
         [](Router &router) {
             use(router, qb::http::transform_middleware<Session>([](qb::http::Request &req) { req.set_header("X-Was", kText.substr(0, 80)); }));
         },
         get});
    all.push_back(
        {"recaptcha, a token in a form",
         [](Router &router) {
             auto const middleware = qb::http::recaptcha_middleware<Session>(qb::http::RecaptchaOptions("a secret of this program"));
             middleware->verification_client([](qb::http::Request asked, auto told) {
                 qb::http::Response verdict;
                 verdict.status() = qb::http::status::OK;
                 verdict.body()   = R"({"success":true,"score":0.9})";
                 told(qb::http::async::Reply{std::move(asked), std::move(verdict)});
             });
             use(router, middleware);
         },
         [] {
             auto made   = request(method::POST, "/through", {{"Content-Type", "application/x-www-form-urlencoded"}});
             made.body() = "g-recaptcha-response=" + kText.substr(0, 16) + "-a-token-past-the-small-string";
             return made;
         },
         200,
         {},
         {},
         12});
#ifdef QB_HAS_SSL
    qb::http::auth::Options token_options;
    token_options.secret_key(std::string("0123456789abcdef0123456789abcdef"));
    all.push_back(
        {"auth, a token",
         [token_options](Router &router) { use(router, qb::http::auth_middleware<Session>(token_options)); },
         [token_options] {
             static std::string const token = [&token_options] {
                 qb::http::auth::User user;
                 user.id       = "a-user-of-this-program";
                 user.username = "a user of this program";
                 return qb::http::auth::Manager(token_options).generate_token(user);
             }();
             return request(method::GET, "/through", {{"Authorization", "Bearer " + token}});
         },
         200,
         {},
         {},
         3});
    // The user of a token has every role it names, or there is no user: with some of them, the others would be refused it.
    all.push_back(
        {"auth, a token of long claims",
         [token_options](Router &router) { use(router, qb::http::auth_middleware<Session>(token_options)); },
         [token_options] {
             static std::string const token = [&token_options] {
                 qb::http::auth::User user;
                 user.id       = "a-user-of-this-program";
                 user.username = kText;
                 user.roles    = {kText.substr(1), kText.substr(2)};
                 user.metadata = {{"a note", kText.substr(3)}};
                 return qb::http::auth::Manager(token_options).generate_token(user);
             }();
             return request(method::GET, "/through", {{"Authorization", "Bearer " + token}});
         },
         200,
         [](Ctx &ctx) {
             std::size_t const left = std::exchange(g_fail_in, 0);
             auto const        user = ctx.get<qb::http::auth::User>("user");
             ASSERT_TRUE(user.has_value());
             EXPECT_TRUE(user->username == kText);
             EXPECT_TRUE((user->roles == std::vector<std::string>{kText.substr(1), kText.substr(2)})) << user->roles.size() << " roles";
             EXPECT_TRUE(user->metadata.size() == 1 && user->metadata.begin()->second == kText.substr(3));
             g_fail_in = left;
         },
         {},
         0,
         4096});
    auto const signed_token = [] {
        qb::jwt::CreateOptions options;
        options.algorithm = qb::jwt::Algorithm::HS256;
        options.key       = "0123456789abcdef0123456789abcdef";
        return qb::jwt::create({{"sub", "a user of this program"}}, options);
    };
    all.push_back(
        {"jwt, a token",
         [](Router &router) { use(router, qb::http::jwt_middleware<Session>("0123456789abcdef0123456789abcdef")); },
         [signed_token] {
             static std::string const token = signed_token();
             return request(method::GET, "/through", {{"Authorization", "Bearer " + token}});
         },
         200,
         {},
         {},
         3});
#endif
#ifdef QB_HAS_COMPRESSION
    auto const decoded = [](qb::http::Response const &answer) {
        qb::http::Response copy = answer;
        if (copy.has_header("Content-Encoding"))
            copy.body().uncompress(copy.header("Content-Encoding"));
        EXPECT_TRUE(copy.body().as<std::string>() == kText) << "a body that is neither the handler's nor its coded form";
    };
    all.push_back(
        {"compression, the answer",
         [](Router &router) { use(router, qb::http::compression_middleware<Session>()); },
         [] { return request(method::GET, "/through", {{"Accept-Encoding", "br;q=0.5, gzip;q=0.9, deflate;q=0.8, *;q=0.1"}}); },
         200,
         {},
         decoded});
    all.push_back(
        {"compression, the request", [](Router &router) { use(router, qb::http::compression_middleware<Session>()); },
         [] {
             auto made   = request(method::POST, "/through", {{"Content-Encoding", "gzip"}});
             made.body() = kText;
             made.body().compress("gzip");
             made.set_header("Content-Length", std::to_string(made.body().size()));
             return made;
         },
         200,
         [](Ctx &ctx) {
             std::size_t const left = std::exchange(g_fail_in, 0);
             EXPECT_TRUE(ctx.request().body().as<std::string>() == kText) << "a handler given a body that is not the request's";
             g_fail_in = left;
         }});
#endif
    return all;
}

/// The request of @p way through its middleware, its @p nth allocation refused; returns whether one was.
bool
goes_through(Way const &way, std::size_t const nth) {
    Router router;
    way.put(router);
    auto const handler = [&way](std::shared_ptr<Ctx> ctx) {
        if (way.handler)
            way.handler(*ctx);
        ctx->response().status() = qb::http::status::OK;
        ctx->response().set_header("Content-Type", "text/plain; charset=utf-8");
        ctx->response().body() = kText;
        ctx->complete();
    };
    router.get("/through", handler);
    router.post("/through", handler);
    router.compile();
    auto const session = std::make_shared<Session>();
    auto       asked   = way.ask();

    bool thrown = false;
    arm(nth, way.least);
    try {
        auto const ctx = router.route(session, std::move(asked));
    } catch (std::bad_alloc const &) {
        thrown = true;
    }
    bool const refused = disarm();

    EXPECT_LE(session->answers, 1);
    if (session->answers == 1 && session->answer.has_header("Content-Length")) {
        EXPECT_EQ(session->answer.header("Content-Length"), std::to_string(session->answer.body().size())) << "the length of another body";
    }
    if (!thrown) {
        EXPECT_EQ(session->answers, 1) << "a request with no answer, and no word of it";
    }
    if (nth == 0 || (session->answers == 1 && session->answer.status().code() != 500)) {
        EXPECT_EQ(session->answer.status().code(), way.status);
        if (way.whole)
            way.whole(session->answer);
        else {
            EXPECT_TRUE(session->answer.body().as<std::string>() == kText) << "part of the handler's body";
        }
    }
    // nothing refused: the same router answers the same request
    session->answers = 0;
    router.route(session, way.ask());
    EXPECT_EQ(session->answers, 1);
    EXPECT_EQ(session->answer.status().code(), way.status) << "the router after a refusal";
    return refused;
}

class MiddlewareAllocFailure : public ::testing::TestWithParam<std::size_t> {};

TEST_P(MiddlewareAllocFailure, ARequestIsAnsweredOnceWhateverIsRefused) {
    QBM_MIDDLEWARE_ALLOC_SKIP_IN_MSVC_DEBUG();
    auto const all = ways();
    Way const &way = all[GetParam()];
    SCOPED_TRACE(way.name);
    ASSERT_FALSE(goes_through(way, 0));
    ASSERT_FALSE(HasFailure()) << "with nothing refused";
    std::size_t refusals = 0;
    for (std::size_t nth = 1; goes_through(way, nth); ++nth) {
        ++refusals;
        ASSERT_FALSE(HasFailure()) << "allocation " << nth << " refused";
        ASSERT_LT(nth, 5000u);
        if (nth == way.most)
            break;
    }
    EXPECT_GE(refusals, 3u);
    RecordProperty("refusals", static_cast<int>(refusals));
}

INSTANTIATE_TEST_SUITE_P(Each, MiddlewareAllocFailure, ::testing::Range<std::size_t>(0, ways().size()), [](auto const &info) {
    std::string name = ways()[info.param].name;
    for (char &c : name)
        if (c == ' ' || c == ',')
            c = '_';
    return name;
});

// The origins' patterns are compiled as the middleware is made: the first request asks for no more memory than the next one.
TEST(MiddlewareAllocFailure, ARequestCompilesNoPattern) {
    QBM_MIDDLEWARE_ALLOC_SKIP_IN_MSVC_DEBUG();
    constexpr std::size_t never = 1000000;
    qb::http::CorsOptions options;
    options.origin_patterns({R"(^https://(?=.*page)[a-z-]{1,200}\.example\.test$)"});
    auto const middleware = qb::http::cors_middleware<Session>(options);
    auto const asked      = [&middleware] {
        Router router;
        use(router, middleware);
        router.get("/through", [](std::shared_ptr<Ctx> ctx) { ctx->complete(); });
        router.compile();
        auto const session = std::make_shared<Session>();
        auto       request = middleware_alloc_failure_test::request(qb::http::method::GET, "/through",
                                                                    {{"Origin", "https://a-page-of-this-program.example.test"}});
        arm(never);
        router.route(session, std::move(request));
        std::size_t const made = never - std::exchange(g_fail_in, 0);
        EXPECT_EQ(session->answer.header("Access-Control-Allow-Origin"), "https://a-page-of-this-program.example.test");
        return made;
    };
    std::size_t const first = asked();
    EXPECT_EQ(first, asked());
    middleware->update_options(options);
    EXPECT_EQ(first, asked()) << "the options that replace the first ones";
}

// An origin there is no memory to judge is not told that it is refused.
TEST(MiddlewareAllocFailure, AnOriginThereIsNoMemoryToJudgeIsNoVerdict) {
    QBM_MIDDLEWARE_ALLOC_SKIP_IN_MSVC_DEBUG();
    // A group repeated more than a hundred times: Microsoft's matcher asks for memory past the 4 KiB it has on the stack, and
    // the one of Visual Studio 2022 gives up, whatever the memory, a little before two hundred.
    std::regex const  pattern(R"(^https://(?=.*page)([a-z]-?)+\.example\.test$)");
    std::string const origin   = "https://a-page-of-" + std::string(120, 'x') + ".example.test";
    std::size_t       refusals = 0;
    for (std::size_t nth = 1;; ++nth) {
        ASSERT_LT(nth, 5000u);
        bool allowed = false, threw = false;
        arm(nth);
        try {
            allowed = qb::http::regex_match_with_timeout(origin, pattern);
        } catch (std::bad_alloc const &) {
            threw = true;
        }
        bool const refused = disarm();
        EXPECT_EQ(allowed, !threw) << "allocation " << nth;
        EXPECT_EQ(threw, refused) << "allocation " << nth;
        if (!refused)
            break;
        ++refusals;
    }
    EXPECT_GE(refusals, 1u);
}

} // namespace middleware_alloc_failure_test
