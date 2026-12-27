/*
 * qb - C++ Actor Framework
 * Copyright (c) 2011-2026 qb - isndev (cpp.actor). All rights reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * See the License for the specific terms.
 */

/**
 * @file unit/build-contracts/owned-callable/name-that-changes.cpp
 * @brief A one-shot HTTP/1.1 verb given, by its name, a callback its call changes does not compile (Huly QB-1362).
 *
 * The request owns its callback, so it would copy the name, and the program would read on its own object what the copy
 * alone was told. The refusal is `qb::detail::owns_callable`'s message (qb/utility/owned_callable.h): what it asks of each
 * callable is pinned by qb's own suite; that the verbs ask, and about the call they make, is held here. The callback
 * takes the answer as an object that is not const; as a const one it takes a text, which is not the call made. This unit
 * is built on demand by the ctest entry `qbm-http-test-unit-verb-name-that-changes`, which passes when the build fails
 * with that message as its only error. Built with `QBM_HTTP_CONTRACT_CONTROL`, the name is shared with `std::ref`, as the
 * message says: that unit is the target of the entry's name, built and linked with the suite.
 */

#include <functional>
#include <string>
#include <utility>

#include <qbm/http/1.1/http.h>

namespace verb_name_that_changes_contract {
struct completion {
    int answers = 0;
    void
    operator()(qb::http::async::Reply &&) {
        ++answers;
    }
    void
    operator()(std::string const &) const {}
};

/// What instantiates the session; never called.
[[maybe_unused]] inline void
send(qb::http::Request request, completion &name) {
#ifdef QBM_HTTP_CONTRACT_CONTROL
    qb::http::GET(std::move(request), std::ref(name));
#else
    qb::http::GET(std::move(request), name);
#endif
}
} // namespace verb_name_that_changes_contract

int
main() {
    return 0;
}
