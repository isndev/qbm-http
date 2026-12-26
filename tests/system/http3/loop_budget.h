/**
 * @file system/http3/loop_budget.h (qbm-http tests)
 * @brief The time a suite gives to the loop it runs, counted in what the loop had of it.
 *
 * A client and its server share one thread and one loop in these suites: while the host holds that thread, neither of
 * them runs. Each turn counts for the time it took and for 5 ms at most, so a thread held for 200 ms loses 5 ms of its
 * wait, not the wait: a window of 100 ms runs the loop twenty times at least, whatever the clock says.
 *
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 */
#pragma once

#include <algorithm>
#include <chrono>

#include <qb/io/async.h>

namespace qb::http::test {

/// The time left to a wait. left() is asked once before each turn of the loop.
class loop_budget {
    std::chrono::steady_clock::time_point _asked = std::chrono::steady_clock::now();
    std::chrono::nanoseconds              _left;

public:
    explicit loop_budget(std::chrono::nanoseconds const time)
        : _left(time) {}

    /// Counts the turn that ends here; false once the time is spent.
    [[nodiscard]] bool
    left() {
        const auto now = std::chrono::steady_clock::now();
        _left -= std::min<std::chrono::nanoseconds>(now - _asked, std::chrono::milliseconds(5));
        _asked = now;
        return _left > std::chrono::nanoseconds::zero();
    }
};

/// Runs the thread's loop -- the server's and the client's -- for @p time of its own.
inline void
run_loop_for(std::chrono::nanoseconds const time) {
    for (loop_budget budget(time); budget.left();)
        qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT);
}

} // namespace qb::http::test
