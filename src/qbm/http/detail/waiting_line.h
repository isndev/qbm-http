/**
 * @file qbm/http/detail/waiting_line.h
 * @brief The line a client's requests wait in, linked by the requests themselves (Huly QB-1284).
 *
 * Not part of the public API.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#pragma once

#include <cstddef>
#include <memory>
#include <utility>

namespace qb::http::detail {

/**
 * @brief Requests in a line, each linked by its own context to the one ahead of it (`waits_ahead`) and to the one behind it
 *        (`waits_behind`): those that wait to be sent, in the order they were pushed, and those a pass has taken out of a
 *        client to answer them.
 * @details No step asks for memory: a pass that moves requests from one line to another -- a timeout, a GOAWAY, a close --
 *          is never cut short between two of them, which left some answered and the others lost. The line owns what is in it.
 */
template <typename Request>
class waiting_line {
public:
    waiting_line() noexcept = default;
    waiting_line(waiting_line &&other) noexcept
        : _first(std::exchange(other._first, nullptr))
        , _last(std::exchange(other._last, nullptr))
        , _size(std::exchange(other._size, 0)) {}
    waiting_line(waiting_line const &)            = delete;
    waiting_line &operator=(waiting_line const &) = delete;
    waiting_line &operator=(waiting_line &&)      = delete;
    ~waiting_line() {
        while (_first != nullptr) {
            static_cast<void>(take_first()); // and ends it here, out of the line
        }
    }

    [[nodiscard]] std::size_t
    size() const noexcept {
        return _size;
    }
    [[nodiscard]] bool
    empty() const noexcept {
        return _first == nullptr;
    }
    /// The first in the line, null with none.
    [[nodiscard]] Request *
    first() const noexcept {
        return _first;
    }
    /// The last in the line, null with none.
    [[nodiscard]] Request *
    last() const noexcept {
        return _last;
    }
    /// @p request, at the end of the line.
    void
    push_back(std::unique_ptr<Request> request) noexcept {
        auto *const added                      = request.release(); // the line's from here
        added->waits_ahead                     = _last;
        added->waits_behind                    = nullptr;
        (_last ? _last->waits_behind : _first) = added;
        _last                                  = added;
        ++_size;
    }
    /// @p request, at its head: one taken out to be sent, put back.
    void
    push_front(std::unique_ptr<Request> request) noexcept {
        auto *const added                      = request.release();
        added->waits_ahead                     = nullptr;
        added->waits_behind                    = _first;
        (_first ? _first->waits_ahead : _last) = added;
        _first                                 = added;
        ++_size;
    }
    /// @p request, which is in this line, out of it.
    [[nodiscard]] std::unique_ptr<Request>
    take(Request &request) noexcept {
        (request.waits_ahead ? request.waits_ahead->waits_behind : _first) = request.waits_behind;
        (request.waits_behind ? request.waits_behind->waits_ahead : _last) = request.waits_ahead;
        request.waits_ahead                                                = nullptr;
        request.waits_behind                                               = nullptr;
        --_size;
        return std::unique_ptr<Request>(&request);
    }
    /// The first, out of the line, which is not empty.
    [[nodiscard]] std::unique_ptr<Request>
    take_first() noexcept {
        return take(*_first);
    }

private:
    Request    *_first = nullptr;
    Request    *_last  = nullptr;
    std::size_t _size  = 0;
};

} // namespace qb::http::detail
