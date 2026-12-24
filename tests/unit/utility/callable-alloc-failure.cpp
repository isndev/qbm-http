/**
 * @file qbm/http/tests/unit/utility/callable-alloc-failure.cpp
 * @brief The places the module keeps the program's callables in, with no memory to be had (Huly QB-1284).
 *
 * A callable the module cannot keep is still the caller's, whole; one that is replaced where it stands, or emptied, asks for
 * no memory. The binary replaces the global operator new, so it shares its binary with no other test.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <functional>
#include <memory>
#include <new>
#include <string>
#include <utility>

#include <qbm/http/detail/callable.h>
#include <qbm/http/http.h>

#include "qb_test_global_allocation.h" // qb's tests/shared: the twenty global allocation forms, replaced

// MSVC's debug STL allocates a container proxy in noexcept moves: an injected failure there terminates in the library.
#if defined(_ITERATOR_DEBUG_LEVEL) && _ITERATOR_DEBUG_LEVEL > 0
#define QBM_CALLABLE_ALLOC_SKIP_IN_MSVC_DEBUG() GTEST_SKIP() << "MSVC's debug STL allocates in its noexcept moves"
#else
#define QBM_CALLABLE_ALLOC_SKIP_IN_MSVC_DEBUG() static_cast<void>(0)
#endif

namespace callable_alloc_failure_test {

using Fn = std::function<int()>;

/// 0: every allocation of this thread succeeds. k > 0: the k-th from now throws std::bad_alloc, and every one after it.
thread_local std::size_t t_fail_in = 0;

/// The allocations from the @p nth on fail while this stands.
struct NoMemory {
    explicit NoMemory(std::size_t const nth = 1) noexcept {
        t_fail_in = nth;
    }
    ~NoMemory() {
        t_fail_in = 0;
    }
    NoMemory(NoMemory const &)            = delete;
    NoMemory &operator=(NoMemory const &) = delete;
};

/// Returns @p value; @p alive counts what its closures hold.
[[nodiscard]] inline Fn
returning(int const value, std::weak_ptr<int> &alive) {
    auto held = std::make_shared<int>(value);
    alive     = held;
    // too large to stand inside its function: a move leaves no copy of it
    return [held = std::move(held), apart = std::array<char, 96>{}] {
        return *held + apart[0];
    };
}

} // namespace callable_alloc_failure_test

bool
qb::test::global_allocation::admit(std::size_t) noexcept {
    using callable_alloc_failure_test::t_fail_in;
    return t_fail_in == 0 || (t_fail_in > 1 && --t_fail_in != 0);
}

using namespace callable_alloc_failure_test;

TEST(CallableAllocFailure, AListThatCannotGrowIsAsItWasAndTheCallableIsTheCallers) {
    QBM_CALLABLE_ALLOC_SKIP_IN_MSVC_DEBUG();
    qb::http::detail::callable_list<Fn> list;
    std::weak_ptr<int>                  first, second;
    static_cast<void>(list.push_back(returning(1, first)));
    Fn given = returning(2, second);
    {
        const NoMemory none;
        EXPECT_THROW(static_cast<void>(list.push_back(std::move(given))), std::bad_alloc);
    }
    ASSERT_TRUE(given); // NOLINT(bugprone-use-after-move): nothing took it
    EXPECT_EQ(given(), 2);
    int heard = 0;
    list.each([&](Fn const &fn) { heard = heard * 10 + fn(); });
    EXPECT_EQ(heard, 1);
    static_cast<void>(list.push_back(std::move(given)));
    list.each([&](Fn const &fn) { heard = heard * 10 + fn(); });
    EXPECT_EQ(heard, 112);
}

TEST(CallableAllocFailure, ASlotKeepsTheOneItHasAndIsEmptiedWithNoMemory) {
    QBM_CALLABLE_ALLOC_SKIP_IN_MSVC_DEBUG();
    qb::http::detail::callable_slot<Fn> slot;
    std::weak_ptr<int>                  first, second;
    slot.set(returning(1, first));
    Fn             given = returning(2, second);
    const NoMemory none;
    EXPECT_THROW(slot.set(std::move(given)), std::bad_alloc);
    ASSERT_TRUE(slot);
    EXPECT_EQ(slot(), 1);
    ASSERT_TRUE(given); // NOLINT(bugprone-use-after-move): nothing took it
    EXPECT_EQ(given(), 2);
    slot.set(nullptr);
    EXPECT_FALSE(slot);
    EXPECT_TRUE(first.expired());
}

TEST(CallableAllocFailure, APlaceIsSetWithNoMemory) {
    QBM_CALLABLE_ALLOC_SKIP_IN_MSVC_DEBUG();
    qb::http::detail::callable_place<Fn> place;
    std::weak_ptr<int>                   first, second;
    Fn                                   one = returning(1, first), two = returning(2, second);
    int                                  heard = 0;
    const auto                           call  = [&](Fn const &fn) {
        heard = fn();
    };
    const NoMemory none;
    place.set(std::move(one));
    one = nullptr; // a copy the move may have left
    place.use(call);
    EXPECT_EQ(heard, 1);
    place.set(std::move(two));
    place.use(call);
    EXPECT_EQ(heard, 2);
    EXPECT_TRUE(first.expired());
}

// Whichever allocation fails: the callback is put aside whole, or left whole to its caller, and ends once.
TEST(CallableAllocFailure, ARefusedCallbackThereIsNoMemoryToPutAsideIsLeftToItsCaller) {
    QBM_CALLABLE_ALLOC_SKIP_IN_MSVC_DEBUG();
    int left = 0;
    for (std::size_t nth = 1; nth < 10; ++nth) {
        SCOPED_TRACE(nth);
        qb::http::detail::destruction_answers answers;
        std::weak_ptr<int>                    alive;
        Fn                                    refused = returning(1, alive);
        {
            const NoMemory none{nth};
            answers.refuse(refused);
        }
        if (refused && alive.use_count() == 1) { // the caller's alone
            ++left;
            EXPECT_EQ(refused(), 1);
            refused = nullptr;
            EXPECT_TRUE(alive.expired());
            continue;
        }
        refused = nullptr; // a copy the move may have left
        EXPECT_FALSE(alive.expired()) << "put aside";
        answers.end_refused();
        EXPECT_TRUE(alive.expired());
        EXPECT_GT(left, 0) << "no allocation failed";
        return;
    }
    ADD_FAILURE() << "no memory was ever enough";
}

// A diagnostic names the task whose failure was handled: a name there is no memory to copy is not one more.
TEST(CallableAllocFailure, ATaskThereIsNoMemoryToNameIsUnnamed) {
    QBM_CALLABLE_ALLOC_SKIP_IN_MSVC_DEBUG();
    struct Session {
        Session &
        operator<<(qb::http::Response const &) {
            return *this;
        }
    };
    using Ctx = std::shared_ptr<qb::http::Context<Session>>;
    const std::string                        name(200, 'n');
    const qb::http::RouteLambdaTask<Session> route([](Ctx) {}, name);
    const qb::http::MiddlewareTask<Session>  middleware(
        std::make_shared<qb::http::FunctionalMiddleware<Session>>([](Ctx, std::function<void()>) {}, "one"), name);
    EXPECT_EQ(route.name(), name);
    EXPECT_EQ(middleware.name(), name);
    std::string of_the_route, of_the_middleware;
    {
        const NoMemory none;
        of_the_route      = route.name();
        of_the_middleware = middleware.name();
    }
    EXPECT_EQ(of_the_route, "unnamed");
    EXPECT_EQ(of_the_middleware, "unnamed");
}
