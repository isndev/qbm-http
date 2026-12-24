/*
 * qb - C++ Actor Framework
 * Copyright (c) 2011-2026 qb - isndev (cpp.actor). All rights reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * See the License for the specific terms.
 */

/**
 * @file unit/build-contracts/debug-macro/public-headers.h
 * @brief What an application that defines `DEBUG` compiles (Huly QB-1284): the module's public headers -- between them
 *        they include every header under src/qbm/http the build's features have --, and each LOG_HTTP_* macro.
 *
 * A Debug build often defines `DEBUG`: Xcode's Debug configuration defines `DEBUG=1`, a Makefile's `-DDEBUG` the same,
 * a header `#define DEBUG` to nothing or to 0. The macro rewrote `nanolog::LogLevel::DEBUG` in the four LOG_HTTP_*
 * macros that log at that level, which the module's own templates expand: no unit that defined it compiled
 * <qbm/http/http.h> with QB_WITH_LOGGING. qb's guard of the same rule reads the sources and the headers of qb alone.
 *
 * Included by three units, each below its own `#define DEBUG`: the build is the test. Each unit then checks that the
 * macro is still its own.
 */
#ifndef QBM_HTTP_TESTS_DEBUG_MACRO_PUBLIC_HEADERS_H
#define QBM_HTTP_TESTS_DEBUG_MACRO_PUBLIC_HEADERS_H

#ifndef DEBUG
#error "a unit that includes this header defines DEBUG first"
#endif

#include <gtest/gtest.h>

#include <qbm/http/http.h>
#include <qbm/http/middleware/all.h>
#include <qbm/http/redirect.h>
#include <qbm/http/validation.h>
#ifdef QB_HAS_SSL
#include <qbm/http/ws.h>
#endif

namespace debug_macro_test {
// Compiled, never called: every macro of qbm/http/logger.h, expanded where DEBUG is a macro.
[[maybe_unused]] inline void
log_at_every_level(int const stream) {
    LOG_HTTP_TRACE("line " << 1);
    LOG_HTTP_DEBUG("line " << 1);
    LOG_HTTP_VERBOSE("line " << 1);
    LOG_HTTP_INFO("line " << 1);
    LOG_HTTP_WARN("line " << 1);
    LOG_HTTP_ERROR("line " << 1);
    LOG_HTTP_CRIT("line " << 1);
    LOG_HTTP_TRACE_PA(stream, "line " << 1);
    LOG_HTTP_DEBUG_PA(stream, "line " << 1);
    LOG_HTTP_INFO_PA(stream, "line " << 1);
    LOG_HTTP_WARN_PA(stream, "line " << 1);
    LOG_HTTP_ERROR_PA(stream, "line " << 1);
    LOG_HTTP_CRIT_PA(stream, "line " << 1);
    (void) stream; // a build that does not log expands them to nothing
}
} // namespace debug_macro_test

#define QBM_HTTP_TEXT_OF(...) #__VA_ARGS__
#define QBM_HTTP_EXPANDED_TEXT_OF(...) QBM_HTTP_TEXT_OF(__VA_ARGS__)

#endif // QBM_HTTP_TESTS_DEBUG_MACRO_PUBLIC_HEADERS_H
