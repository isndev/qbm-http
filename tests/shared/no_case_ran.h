/**
 * @file qbm/http/tests/shared/no_case_ran.h
 * @brief A binary of which no case ran exits with a code of its own, and ctest reports its entry Skipped -- never
 *        Passed; a process that does not end cleanly stays Failed (Huly QB-1284).
 *
 * ctest counts an entry Passed when its binary exits 0, and a binary whose every case skipped itself exits 0: such an
 * entry read green and proved nothing. A binary that owns its main() and returns no_case_ran_or(RUN_ALL_TESTS())
 * exits with @ref k_no_case_ran_exit_code when every case it was asked to run skipped itself and none failed, and its
 * registration sets that code as the entry's SKIP_RETURN_CODE and gives it to the binary as QBM_HTTP_NO_CASE_RAN_EXIT_CODE
 * (tests/CMakeLists.txt, the one place it is written; this header has no default): the entry is then reported
 * Skipped, by name. The verdict rides on the exit code, not on a line: a process that fails AFTER its cases -- a static
 * destructor that ends it, a sanitizer that reports at exit and sets its own code, a crash -- does not exit with that
 * code and stays Failed. A line on stdout says it to a reader. A binary of which one case ran -- passed or failed --,
 * or that was asked to run no case, returns what RUN_ALL_TESTS() returned.
 *
 * Owned by the binaries whose cases skip themselves where the platform cannot give their condition -- MSVC's debug
 * STL, for the allocation-failure binaries.
 *
 * Platforms: every platform the suites build on; nothing in it is platform-specific.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#ifndef QBM_HTTP_TESTS_SHARED_NO_CASE_RAN_H
#define QBM_HTTP_TESTS_SHARED_NO_CASE_RAN_H

#include <cstdio>

#include <gtest/gtest.h>

namespace qb::http::test {

#ifndef QBM_HTTP_NO_CASE_RAN_EXIT_CODE
#error "QBM_HTTP_NO_CASE_RAN_EXIT_CODE comes from tests/CMakeLists.txt, with the entry's SKIP_RETURN_CODE: one value, one place"
#endif

/// The exit code of a binary of which no case ran: the registration's SKIP_RETURN_CODE, given by it (tests/CMakeLists.txt).
inline constexpr int k_no_case_ran_exit_code = QBM_HTTP_NO_CASE_RAN_EXIT_CODE;

/// @p result -- what RUN_ALL_TESTS() returned --, or @ref k_no_case_ran_exit_code when every case the binary was asked
/// to run skipped itself and none failed.
[[nodiscard]] inline int
no_case_ran_or(int const result) {
    auto const &unit = *::testing::UnitTest::GetInstance();
    if (result != 0 || unit.test_to_run_count() == 0 || unit.skipped_test_count() != unit.test_to_run_count())
        return result;
    std::printf("every case of this binary skipped itself (%d): exit code %d, reported Skipped\n", unit.skipped_test_count(),
                k_no_case_ran_exit_code);
    std::fflush(stdout);
    return k_no_case_ran_exit_code;
}

} // namespace qb::http::test

#endif // QBM_HTTP_TESTS_SHARED_NO_CASE_RAN_H
