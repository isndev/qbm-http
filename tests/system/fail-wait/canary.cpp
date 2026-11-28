/**
 * @file qbm/http/tests/system/fail-wait/canary.cpp
 * @brief The fail-wait battery's canary (Huly QB-1246): the shape the battery exists to see, built by the same
 *        configure as the tests it judges.
 *
 * A client answers from its destructor the callback it still holds, as the three HTTP clients do; the case declares the
 * state that callback writes after the client, in the client's own block. Nothing failed, the wait's turn answers the
 * callback and the case passes. Its wait failed (`QBM_HTTP_TEST_FAIL_WAIT_AT=1`), the case returns with the callback
 * held, its state dies first, and the client's destructor writes into it: under clang's AddressSanitizer a
 * stack-use-after-scope. `dev/agent/run-fail-wait.py` runs it so, first, in the job's own environment, and reads a
 * build that does not report it as BROKEN -- a compiler whose sanitizer does not see the shape (GCC's marks a block's
 * locals dead only where the block ends), the sanitizer missing or blinded, its report sent elsewhere. Its ctest label
 * `fail-wait-canary` is how the runner tells it from the binaries it judges.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <chrono>
#include <functional>
#include <utility>

#include <gtest/gtest.h>

#include "../../shared/fail_wait.h"

namespace fail_wait_canary_test {

/// A client that answers, from its destructor, the callback it still holds.
class client {
public:
    void
    connect(std::function<void(bool)> callback) {
        _held = std::move(callback);
    }
    void
    deliver() {
        if (auto held = std::exchange(_held, nullptr))
            held(true);
    }
    ~client() {
        if (auto held = std::exchange(_held, nullptr))
            held(false);
    }

private:
    std::function<void(bool)> _held;
};

} // namespace fail_wait_canary_test

TEST(FailWaitCanary, StateDeclaredAfterTheClientInItsBlock) {
    fail_wait_canary_test::client c;
    bool                          up = false; // declared after the client, in its block: when the wait fails, it dies before the client does
    c.connect([&](bool ok) { up = ok; });
    ASSERT_TRUE(qb::http::test::wait_until([&] { return up; }, std::chrono::seconds(5), "the canary's answer", [&c] { c.deliver(); }));
}
