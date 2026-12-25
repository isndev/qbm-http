/**
 * @file qbm/http/tests/unit/message/namespace-names.cpp
 * @brief A program's own `detail`, `internal` and `impl` stay its own under `using namespace` of the module's namespaces.
 *
 * A namespace of that name inside one the program may open makes the program's own ambiguous: `qb::http::origin` gained a
 * `detail` after 3.3.0, and a program with a `detail` of its own that writes `using namespace qb::http::origin;` no longer
 * compiled (Huly QB-1284). Each line opens one namespace 3.3.0 had and names the ones that were not in it: this file
 * compiles, or the module took a name back.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <gtest/gtest.h>

#include <qbm/http/http.h>
#include <qbm/http/middleware/access_log.h>
#include <qbm/http/middleware/cors.h>
#include <qbm/http/middleware/make.h>
#include <qbm/http/middleware/rate_limit.h>
#include <qbm/http/origin.h>
#include <qbm/http/validation.h>
#if QB_HAS_SSL
#include <qbm/http/auth.h> // a build without OpenSSL has no JWT, and the header says so; no WebSocket either
#endif

// The program's own, at global scope: that is the place where the two meet.
namespace detail {
struct program_probe {};
} // namespace detail
namespace internal {
struct program_probe {};
} // namespace internal
namespace impl {
struct program_probe {};
} // namespace impl

namespace namespace_names_test {

template <typename... Named>
constexpr int
count(Named...) {
    return sizeof...(Named);
}

TEST(NamespaceNames, AProgramsOwnInnerNamespacesStayItsOwn) {
    int named = 0;
#define QBM_HTTP_TEST_ALL_THREE(space)                                                             \
    {                                                                                              \
        using namespace space;                                                                     \
        named += count(detail::program_probe{}, internal::program_probe{}, impl::program_probe{}); \
    }
    QBM_HTTP_TEST_ALL_THREE(qb::http::origin)
    QBM_HTTP_TEST_ALL_THREE(qb::http::access_log_format)
    QBM_HTTP_TEST_ALL_THREE(qb::http::cors_security_limits)
    QBM_HTTP_TEST_ALL_THREE(qb::http::date)
    QBM_HTTP_TEST_ALL_THREE(qb::http::event)
    QBM_HTTP_TEST_ALL_THREE(qb::http::middleware::tags)
    QBM_HTTP_TEST_ALL_THREE(qb::http::multipart_limits)
    QBM_HTTP_TEST_ALL_THREE(qb::http::protocol_limits)
    QBM_HTTP_TEST_ALL_THREE(qb::http::rate_limit_security)
    QBM_HTTP_TEST_ALL_THREE(qb::http::utility)
    QBM_HTTP_TEST_ALL_THREE(qb::http::validation)
    QBM_HTTP_TEST_ALL_THREE(qb::http::validation::PredefinedSanitizers)
#if QB_HAS_SSL
    QBM_HTTP_TEST_ALL_THREE(qb::http::auth)
    QBM_HTTP_TEST_ALL_THREE(qb::http::ssl)
    QBM_HTTP_TEST_ALL_THREE(qb::http::well_known)
#endif
#undef QBM_HTTP_TEST_ALL_THREE
    { // these had an `internal` or a `detail` in 3.3.0 already
        using namespace qb::http;
        named += count(impl::program_probe{});
    }
    {
        using namespace qb::http::async;
        named += count(internal::program_probe{}, impl::program_probe{});
    }
    {
        using namespace qb::http::middleware;
        named += count(internal::program_probe{}, impl::program_probe{});
    }
#if QB_HAS_SSL
    {
        using namespace qb::http::ws;
        named += count(impl::program_probe{});
    }
    EXPECT_GE(named, 51);
#else
    EXPECT_GE(named, 41);
#endif
}

} // namespace namespace_names_test
