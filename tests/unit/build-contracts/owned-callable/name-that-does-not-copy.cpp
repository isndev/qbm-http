/*
 * qb - C++ Actor Framework
 * Copyright (c) 2011-2026 qb - isndev (cpp.actor). All rights reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * See the License for the specific terms.
 */

/**
 * @file unit/build-contracts/owned-callable/name-that-does-not-copy.cpp
 * @brief A one-shot HTTP/1.1 verb given, by its name, a callback that does not copy says so, and nothing else (Huly QB-1362).
 *
 * The verb asks `qb::detail::owns_callable` before it makes the session of that callback, whose member would not copy either:
 * the message that says what to write is the only error. This unit is built on demand by the ctest entry
 * `qbm-http-test-unit-verb-name-that-does-not-copy`, which passes when the build fails with that message as its only error.
 * Built with `QBM_HTTP_CONTRACT_CONTROL`, the callback is handed over with `std::move`, as the message says: that unit is the
 * target of the entry's name, built and linked with the suite.
 */

#include <memory>
#include <utility>

#include <qbm/http/1.1/http.h>

namespace verb_name_that_does_not_copy_contract {
struct completion {
    std::unique_ptr<int> owned;
    void
    operator()(qb::http::async::Reply &&) const {}
};

/// What instantiates the session; never called.
[[maybe_unused]] inline void
send(qb::http::Request request, completion &name) {
#ifdef QBM_HTTP_CONTRACT_CONTROL
    qb::http::GET(std::move(request), std::move(name));
#else
    qb::http::GET(std::move(request), name);
#endif
}
} // namespace verb_name_that_does_not_copy_contract

int
main() {
    return 0;
}
