/**
 * @file qbm/http/detail/client_callback.h
 * @brief How the HTTP/1.1, HTTP/2 and HTTP/3 clients run a user callback that must not throw past them (Huly QB-1246).
 *
 * A client that is being destroyed answers what it still holds -- every request in flight or queued, every connect()
 * still waiting -- by calling the program's callbacks from its destructor. What one of them throws cannot leave a
 * destructor (`std::terminate`), and must not keep the callbacks after it from running: it is logged and goes no
 * further. The same holds for every callback the loop brings -- a response, a failure, a timeout, a close, the client's
 * own turn: no caller of the program is there to hear what it throws, so the client contains it where it calls the
 * callback and logs it, as qb-io's loop does at its own boundaries. The HTTP/1.1 client contains every user callback,
 * at any time (`contained()`); the HTTP/2 and HTTP/3 clients the ones their destructor runs (`notify()`) and the ones
 * the loop brings (`escaped()`), and let what a callback throws under a call of the program reach that call. Not part
 * of the public API.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#pragma once

#include <cassert>
#include <cstddef>
#include <exception>
#include <type_traits>
#include <utility>
#include <vector>

#include <qb/io/async/listener.h>
#include <qb/utility/owned_callable.h>
#include "../logger.h"

namespace qb::http::detail {

/**
 * @brief Runs @p fn; what it throws is logged at WARN under @p client and goes no further: this is noexcept, and a
 *        throw here would end the process -- a log statement throws none of its own (Huly QB-1283).
 * @param client The client's name in the line logged: `"HTTP/1.1"`, `"HTTP/2"`, `"HTTP/3"`.
 * @param fn The call: a user callback, or what the line names.
 * @param what What @p fn runs, in the line logged.
 */
template <typename Fn>
void
contained([[maybe_unused]] char const *const client, Fn &&fn, [[maybe_unused]] char const *const what = "callback") noexcept {
    try {
        std::forward<Fn>(fn)();
    } catch ([[maybe_unused]] std::exception const &e) {
        LOG_HTTP_WARN("exception escaped an " << client << " client " << what << "; contained: " << e.what());
    } catch (...) {
        LOG_HTTP_WARN("exception escaped an " << client << " client " << what << "; contained");
    }
}

/**
 * @brief For the handler of a `try` around a user callback the loop brought: logs the exception being handled, at
 *        WARN under @p client, in the form of contained(), and lets it go no further. Never throws.
 * @param client The client's name in the line logged.
 */
inline void
escaped(char const *const client) noexcept {
    contained(client, [] { throw; });
}

/**
 * @brief Stops a Debug build where a client is destroyed directly by a callback of its own (Huly QB-1363).
 * @details The call that runs the callback goes on with the client: undefined behaviour, as in 3.3.0. A client whose
 *          callback owned the last reference never comes here under one: it is held to the end of the call. `std::exit()`
 *          from a callback is legal, and ends the thread's loop before the clients in static storage.
 * @param calls The callbacks of the client on the stack.
 */
inline void
assert_not_destroyed_by_its_callback([[maybe_unused]] std::size_t const calls) noexcept {
    assert((calls == 0 || qb::io::async::detail::thread_loop().phase != qb::io::async::detail::thread_loop_phase::alive)
           && "an HTTP client was destroyed by its own callback: let the callback own the last reference, or call disconnect() and "
              "destroy the client once the callback has returned");
}

/**
 * @brief Runs @p fn, the call of a user callback: contained while the client is being destroyed, plainly otherwise.
 * @param destroying The client's destructor runs.
 * @param client The client's name in the line logged.
 * @param fn The call of a user callback, with whatever it allocates to make it: a failed allocation is contained too.
 */
template <typename Fn>
void
notify(bool const destroying, char const *const client, Fn &&fn) {
    if (destroying) {
        contained(client, std::forward<Fn>(fn));
        return;
    }
    std::forward<Fn>(fn)();
}

/// Calls @p callable at once, for a function that would own it (`qb/utility/owned_callable.h`): the copy it would keep of a
/// name, called as the name is; a temporary itself.
template <typename Callable, typename... Args>
void
call_at_once(std::remove_reference_t<Callable> &callable, Args &&...args) {
    if constexpr (std::is_lvalue_reference_v<Callable>) {
        qb::detail::owned_callable_t<Callable> owned(qb::detail::to_own<Callable>(callable));
        owned(std::forward<Args>(args)...);
    } else {
        static_cast<Callable &&>(callable)(std::forward<Args>(args)...);
    }
}

/**
 * @brief The answers of a batch no server heard: @p count times what @p make returns, one for each request, in order.
 * @param count The requests of the batch.
 * @param make Makes the answer of one request.
 */
template <typename Make>
[[nodiscard]] std::vector<std::invoke_result_t<Make &>>
answer_each(std::size_t const count, Make &&make) {
    std::vector<std::invoke_result_t<Make &>> answers;
    answers.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        answers.push_back(make());
    }
    return answers;
}

} // namespace qb::http::detail
