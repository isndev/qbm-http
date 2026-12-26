/**
 * @file qbm/http/tests/system/timed_round.h
 * @brief The rounds of a case whose subject is a length of time.
 *
 * Most waits of the suites watch a condition, and only a hang reaches their bound. A few cases hold a length of time
 * itself -- "a request begun just before the timeout is served", "a stalled download is cut one deadline later, not
 * two" -- and a thread the host holds off its CPU for long enough loses such a case with the code right.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */

#pragma once

#include <chrono>
#include <iostream>
#include <thread>

#include <gtest/gtest-spi.h>
#include <gtest/gtest.h>

namespace qb::http::test {

/// Runs @p round, the whole body of a case with its server and its clients, and again, twice at most, when it fails: a
/// thread held off its CPU loses one round, code that is wrong loses the three. What a lost round said is printed; the
/// failures of the last one are the case's. A lost round is followed by a pause, one second then four: the thread held
/// off may be the one of a server that lives through the rounds, and three short rounds would end before it is back. A
/// round that holds is followed by none. A round that lasted twenty seconds waited for something that never came -- no
/// round is that long, a stopped thread's included --: it is not run again, its failures are the case's. Failures are
/// caught on the calling thread, where a round asserts.
template <typename Round>
void
in_one_of_three_rounds(Round &&round) {
    for (int lost = 0; lost < 2; ++lost) {
        ::testing::TestPartResultArray said;
        const auto                     started = std::chrono::steady_clock::now();
        {
            const ::testing::ScopedFakeTestPartResultReporter catcher(
                ::testing::ScopedFakeTestPartResultReporter::INTERCEPT_ONLY_CURRENT_THREAD, &said);
            round();
        }
        const bool hung = std::chrono::steady_clock::now() - started >= std::chrono::seconds(20);
        bool       held = true;
        for (int i = 0; i < said.size(); ++i) {
            auto const &part = said.GetTestPartResult(i);
            if (!part.failed())
                continue;
            held = false;
            if (hung) {
                ADD_FAILURE_AT(part.file_name(), part.line_number()) << part.message();
                continue;
            }
            std::cout << "[  lost  ] round " << lost + 1 << ": " << (part.file_name() ? part.file_name() : "?") << ':' << part.line_number()
                      << ": " << part.message() << '\n';
        }
        if (held || hung)
            return;
        std::this_thread::sleep_for(std::chrono::seconds(lost == 0 ? 1 : 4));
    }
    round();
}

} // namespace qb::http::test
