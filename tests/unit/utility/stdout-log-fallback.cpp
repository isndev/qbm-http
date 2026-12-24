/*
 * qb - C++ Actor Framework
 * Copyright (c) 2011-2026 qb - isndev (cpp.actor). All rights reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * See the License for the specific terms.
 */

/**
 * @file unit/utility/stdout-log-fallback.cpp
 * @brief The `QB_STDOUT_LOGGING` fallback of the LOG_HTTP_* macros keeps what derives from `std::exception` and nothing
 *        else, as qb's own does (qb/io.h; Huly QB-1284).
 *
 * Each statement of the fallback is in a `try`: a `std::exception` a field throws stays there, so a line whose fields
 * throw nothing else is safe in a `noexcept` frame. What else leaves the statement -- an object of another type, the
 * unwinding that ends a thread -- goes through it, no handler of it entered: a catch of everything there ended the process
 * of a thread cancelled inside a field.
 *
 * No preset builds the fallback. This unit reads the header as a program built with `QB_STDOUT_LOGGING` and without
 * `QB_WITH_LOGGING` does; the archives it links are the ordinary ones. How the line's cut is marked is qb's, and held by
 * its own case.
 */

#ifdef QB_WITH_LOGGING
#undef QB_WITH_LOGGING
#endif
#ifndef QB_STDOUT_LOGGING
#define QB_STDOUT_LOGGING 1
#endif

#include <atomic>
#include <cstring>
#include <exception>
#include <new>
#include <ostream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#ifndef _WIN32
#include <pthread.h>
#include <unistd.h>
#include <unwind.h>
#endif

#include <gtest/gtest.h>

#include <qbm/http/logger.h>

namespace stdout_log_fallback_test {

// A field whose operator<< throws a std::exception, which one chosen per case.
struct Throws {
    enum What { runtime_error, own, out_of_memory };
    What what = runtime_error;

    struct Unprintable : std::exception {};

    friend std::ostream &
    operator<<([[maybe_unused]] std::ostream &os, Throws const &field) {
        switch (field.what) {
            case own:
                throw Unprintable();
            case out_of_memory:
                throw std::bad_alloc();
            default:
                throw std::runtime_error("this field cannot be formatted");
        }
    }
};

// A program's class that is no std::exception.
struct Refusal {
    int code;
};

// A field whose operator<< throws what is no std::exception.
struct ThrowsAnother {
    bool object;

    friend std::ostream &
    operator<<([[maybe_unused]] std::ostream &os, ThrowsAnother const &field) {
        if (field.object)
            throw Refusal{43};
        throw 42;
    }
};

// Each macro, by a function that logs one line with `field` in it.
template <typename Field>
struct Macro {
    std::string tag;
    bool        to_stderr;
    void (*log)(Field const &field);
};

template <typename Field>
std::vector<Macro<Field>>
macros() {
    return {
        {"TRACE: ", false, [](Field const &field) { LOG_HTTP_TRACE("kept " << field << " after"); }},
        {"DEBUG: ", false, [](Field const &field) { LOG_HTTP_DEBUG("kept " << field << " after"); }},
        {"VERBOSE: ", false, [](Field const &field) { LOG_HTTP_VERBOSE("kept " << field << " after"); }},
        {"INFO: ", false, [](Field const &field) { LOG_HTTP_INFO("kept " << field << " after"); }},
        {"WARN: ", false, [](Field const &field) { LOG_HTTP_WARN("kept " << field << " after"); }},
        {"ERROR: ", true, [](Field const &field) { LOG_HTTP_ERROR("kept " << field << " after"); }},
        {"CRITICAL: ", true, [](Field const &field) { LOG_HTTP_CRIT("kept " << field << " after"); }},
        {"S-7 TRACE: ", false, [](Field const &field) { LOG_HTTP_TRACE_PA(7, "kept " << field << " after"); }},
        {"S-7 DEBUG: ", false, [](Field const &field) { LOG_HTTP_DEBUG_PA(7, "kept " << field << " after"); }},
        {"S-7 INFO: ", false, [](Field const &field) { LOG_HTTP_INFO_PA(7, "kept " << field << " after"); }},
        {"S-7 WARN: ", false, [](Field const &field) { LOG_HTTP_WARN_PA(7, "kept " << field << " after"); }},
        {"S-7 ERROR: ", true, [](Field const &field) { LOG_HTTP_ERROR_PA(7, "kept " << field << " after"); }},
        {"S-7 CRITICAL: ", true, [](Field const &field) { LOG_HTTP_CRIT_PA(7, "kept " << field << " after"); }}
    };
}

// What the standard output, or the standard error, is given while `run` runs. What `run` lets out goes on, the capture
// over: a second one could not begin inside it.
template <typename Run>
std::string
captured(bool const to_stderr, Run const &run) {
    auto const over = [to_stderr] {
        return to_stderr ? testing::internal::GetCapturedStderr() : testing::internal::GetCapturedStdout();
    };
    if (to_stderr)
        testing::internal::CaptureStderr();
    else
        testing::internal::CaptureStdout();
    try {
        run();
    } catch (...) {
        over();
        throw;
    }
    return over();
}

std::string
line_start(std::string const &tag) {
    return std::string(QBM_HTTP_LOG_PREFIX) + tag + "kept ";
}

} // namespace stdout_log_fallback_test

/**
 * @test A std::exception a field throws stays in the statement, whichever macro it is, in a catch block too; the start of
 *       the line is written, and the next line is whole.
 */
TEST(StdoutLogFallback, EveryMacroKeepsWhateverDerivesFromStdException) {
    using namespace stdout_log_fallback_test;
    auto const whole = macros<int>();
    auto const cut   = macros<Throws>();
    for (std::size_t i = 0; i < cut.size(); ++i)
        for (auto const what : {Throws::runtime_error, Throws::own, Throws::out_of_memory}) {
            auto const &[tag, to_stderr, log] = cut[i];
            SCOPED_TRACE(tag + std::to_string(static_cast<int>(what)));
            auto const start = line_start(tag);
            EXPECT_EQ(captured(to_stderr, [&, log_it = log] { log_it(Throws{what}); }).rfind(start, 0), 0u);
            std::string const in_a_handler = captured(to_stderr, [&, log_it = log] {
                try {
                    throw std::logic_error("outer");
                } catch (std::logic_error const &) {
                    log_it(Throws{what});
                }
            });
            EXPECT_EQ(in_a_handler.rfind(start, 0), 0u) << in_a_handler;
            EXPECT_EQ(captured(to_stderr, [&] { whole[i].log(42); }), start + "42 after\n");
        }
}

/**
 * @test What a field throws that is no std::exception leaves the statement, for the program's own handler, whichever macro
 *       it is, in a catch block too.
 */
TEST(StdoutLogFallback, WhatIsNoStdExceptionLeavesTheStatement) {
    using namespace stdout_log_fallback_test;
    for (auto const &macro : macros<ThrowsAnother>()) {
        SCOPED_TRACE(macro.tag);
        auto const log = [&macro](bool const object) {
            captured(macro.to_stderr, [&] { macro.log(ThrowsAnother{object}); });
        };
        EXPECT_THROW(log(false), int);
        EXPECT_THROW(log(true), Refusal);
        try {
            throw std::logic_error("outer");
        } catch (std::logic_error const &) {
            EXPECT_THROW(log(false), int);
            EXPECT_THROW(log(true), Refusal);
        }
    }
}

#ifndef _WIN32
namespace stdout_log_fallback_test {
// How a thread ends inside a field's operator<<: cancelled while it waits there; by its own pthread_exit(); or by an
// unwinding of its stack made here, which is how glibc ends it in the first two ways and no other C library does.
enum class End { cancelled, exits, unwound };

struct EndingThread {
    struct Field {
        EndingThread &thread;

        friend std::ostream &
        operator<<(std::ostream &os, Field const &field) {
            field.thread.entered.store(true, std::memory_order_release);
            if (field.thread.end == End::exits)
                ::pthread_exit(PTHREAD_CANCELED);
            if (field.thread.end == End::unwound) {
                static thread_local _Unwind_Exception unwinding;
                std::memset(&unwinding, 0, sizeof unwinding);
                ::_Unwind_ForcedUnwind(&unwinding, &Field::go_on, nullptr);
            }
            // Short waits, and the question between two: macOS loses a cancellation that comes as its thread enters a wait.
            for (;;) {
                ::pthread_testcancel();
                ::usleep(1000);
            }
            return os;
        }

        // Asked at each frame of the stack: to its end.
        static _Unwind_Reason_Code
        go_on(int, _Unwind_Action const actions, _Unwind_Exception_Class, _Unwind_Exception *, _Unwind_Context *, void *) {
            if ((actions & _UA_END_OF_STACK) != 0)
                ::pthread_exit(PTHREAD_CANCELED);
            return _URC_NO_REASON;
        }
    };

    void (*const log)(Field const &field);
    bool const        in_a_handler;
    End const         end;
    std::atomic<bool> entered{false};  // the field's operator<< runs
    std::atomic<bool> returned{false}; // the statement came back

    static void *
    run(void *const argument) {
        auto      &thread = *static_cast<EndingThread *>(argument);
        auto const log    = [&thread] {
            thread.log(Field{thread});
            thread.returned.store(true);
        };
        if (!thread.in_a_handler) {
            log();
            return nullptr;
        }
        try {
            throw std::logic_error("outer");
        } catch (std::logic_error const &) {
            log();
        }
        return nullptr;
    }
};
} // namespace stdout_log_fallback_test

/**
 * @test A thread ended inside a field's operator<< ends there and its process goes on, whichever macro it is, in a catch
 *       block too.
 * @brief A catch of everything around the statement was entered by the unwinding that ends a thread with glibc: it kept it,
 *        and the C++ runtime ended the process.
 */
TEST(StdoutLogFallback, AThreadEndsInsideAFieldWhereverItsStatementRuns) {
    using namespace stdout_log_fallback_test;
    for (auto const &macro : macros<EndingThread::Field>())
        for (bool const in_a_handler : {false, true})
            for (End const end : {End::cancelled, End::exits, End::unwound}) {
                SCOPED_TRACE(macro.tag + (in_a_handler ? "in a handler, end " : "end ") + std::to_string(static_cast<int>(end)));
                EndingThread state{macro.log, in_a_handler, end};
                void        *result = nullptr;
                captured(macro.to_stderr, [&] {
                    pthread_t thread;
                    if (::pthread_create(&thread, nullptr, &EndingThread::run, &state) != 0)
                        throw std::runtime_error("no thread could be made");
                    while (!state.entered.load(std::memory_order_acquire))
                        std::this_thread::yield();
                    if (end == End::cancelled)
                        ::pthread_cancel(thread);
                    ::pthread_join(thread, &result);
                });
                EXPECT_EQ(result, PTHREAD_CANCELED);
                EXPECT_FALSE(state.returned.load()) << "the statement kept the thread's end";
            }
}
#endif
