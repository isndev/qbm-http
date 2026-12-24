/**
 * @file qbm/http/detail/callable.h
 * @brief Where the module keeps a callable of the program, and how it ends one (Huly QB-1284).
 *
 * What a callable of the program holds ends with it, and that end is the program's code: a captured object's destructor
 * may push a request, connect, disconnect, abort a stream, add a route. It has to find every one of those calls legal: no
 * iterator, reference or index into a table of the module held across it, and nothing it adds lost.
 *
 * `std::function` makes that more than one end. A closure small enough is kept inside the function object, and a standard
 * library may move such an object by copying the closure and leaving the copy behind (libc++): it ends when the source is
 * assigned over, cleared, erased, or left by a container that grew. So here:
 *
 * - a callable is kept in a node of its own, which never moves: callable_list, callable_slot, or the context of a request;
 * - it leaves its table by that node, before anything of it runs or ends: taking it out ends nothing;
 * - it ends inside the call that hears it (call_and_end()), or last, once the function that took it out reads nothing more.
 *
 * Not part of the public API.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#pragma once

#include <any>
#include <functional>
#include <memory>
#include <utility>

namespace qb::http::detail {

/// Calls @p callable, a callable of the program heard once, and ends it before this returns or throws: whoever calls this
/// decides where the program's code runs, the end of what the closure holds included. @p callable is left empty.
template <typename Fn, typename... Args>
void
call_and_end(Fn &callable, Args &&...args) {
    std::exchange(callable, nullptr)(std::forward<Args>(args)...);
}

/// Tag: the callable given by reference is copied into the place it stays in, with no copy between the two.
struct copied_where_it_stays {};

/**
 * @brief Callables of the program, in the order they were added, each in a node that never moves.
 *
 * Adding one ends none of the others and moves none; a whole list is handed over by its two pointers. A node taken out is
 * its taker's, who ends it.
 */
template <typename Fn>
class callable_list {
public:
    struct node {
        Fn callable;

    private:
        friend class callable_list;
        std::unique_ptr<node> _next;

    public:
        explicit node(Fn &&fn)
            : callable(std::move(fn)) {}
    };

    callable_list() noexcept = default;
    callable_list(callable_list &&other) noexcept
        : _first(std::move(other._first))
        , _last(std::exchange(other._last, nullptr)) {}
    callable_list(callable_list const &)            = delete;
    callable_list &operator=(callable_list const &) = delete;
    callable_list &operator=(callable_list &&)      = delete;
    ~callable_list() {
        clear();
    }

    [[nodiscard]] bool
    empty() const noexcept {
        return !_first;
    }

    /// Adds @p fn behind the others; @return its node. Throws what the allocation throws: the list is then as it was, @p fn
    /// too.
    node *
    push_back(Fn &&fn) {
        auto        added               = std::make_unique<node>(std::move(fn));
        auto *const last                = added.get();
        (_last ? _last->_next : _first) = std::move(added);
        return _last                    = last;
    }

    /// Takes the first one out: null when there is none. Nothing runs, nothing ends.
    [[nodiscard]] std::unique_ptr<node>
    take_first() noexcept {
        auto taken = std::move(_first);
        if (taken) {
            _first = std::move(taken->_next);
            if (!_first) {
                _last = nullptr;
            }
        }
        return taken;
    }

    /// Takes @p one out: null when it is no longer here. Those before it are walked.
    [[nodiscard]] std::unique_ptr<node>
    take(node const *const one) noexcept {
        node *before = nullptr;
        for (auto *at = _first.get(); at != nullptr; before = std::exchange(at, at->_next.get())) {
            if (at == one) {
                auto &link  = before ? before->_next : _first;
                auto  taken = std::move(link);
                link        = std::move(taken->_next);
                if (_last == one) {
                    _last = before;
                }
                return taken;
            }
        }
        return nullptr;
    }

    /// Takes every one out at once.
    [[nodiscard]] callable_list
    take_all() noexcept {
        return std::move(*this);
    }

    /// Puts those of @p other behind these. Nothing runs, nothing ends.
    void
    splice_back(callable_list &&other) noexcept {
        if (!other._first) {
            return;
        }
        auto *const last                = other._last;
        (_last ? _last->_next : _first) = std::move(other._first);
        _last                           = last;
        other._last                     = nullptr;
    }

    /// Ends them one after the other, each once it has left the list: what an end adds is ended with the rest.
    void
    clear() noexcept {
        while (take_first()) {
        }
    }

    /// Calls @p fn with each callable the list holds as this starts, in order: one added meanwhile is not visited.
    template <typename Visitor>
    void
    each(Visitor &&visit) const {
        auto const *const last = _last;
        for (auto const *at = _first.get(); at != nullptr; at = at->_next.get()) {
            visit(at->callable);
            if (at == last) {
                break;
            }
        }
    }

private:
    std::unique_ptr<node> _first;
    node                 *_last = nullptr;
};

template <typename Fn>
class callable_slot;

/**
 * @brief One callable of the program that another may replace: an event's callback, a hook.
 *
 * The new one is in its place before the old one ends, so a callable set from that end is the one kept. A callable
 * replaced while it runs ends once its call has returned.
 */
template <typename R, typename... Args>
class callable_slot<std::function<R(Args...)>> {
public:
    /// Replaces the callable; an empty @p fn leaves the slot empty. Throws what the allocation throws: the slot keeps the
    /// callable it had, and @p fn is still the caller's.
    void
    set(std::function<R(Args...)> &&fn) {
        auto       next = fn ? std::make_shared<std::function<R(Args...)>>(std::move(fn)) : nullptr;
        const auto old  = std::exchange(_held, std::move(next)); // ends here, last, unless its own call is under way
    }

    [[nodiscard]] explicit
    operator bool() const noexcept {
        return static_cast<bool>(_held);
    }

    /// Calls the callable, which the slot must hold.
    template <typename... Given>
    R
    operator()(Given &&...args) const {
        const auto held = _held; // to the end of the call, whatever it sets
        return (*held)(std::forward<Given>(args)...);
    }

private:
    std::shared_ptr<std::function<R(Args...)>> _held;
};

/**
 * @brief The callbacks a client refuses while its destructor runs, and the depth of the pushes answered there.
 *
 * A client being destroyed answers a push inside that push: no later turn exists. A push made from inside such an answer,
 * the end of its closure included, is refused by the return value alone, and its callback is put aside: ended where it was
 * refused, a closure whose end pushes again was one more level on the stack for each. The outermost answer ends what was put
 * aside, one after the other, before it returns.
 */
class destruction_answers {
public:
    /// Whether a push is being answered: another is then refused.
    [[nodiscard]] bool
    answering() const noexcept {
        return _depth != 0;
    }

    /// Keeps @p callback, refused, to be ended by the outermost answer, or by end_refused().
    template <typename Fn>
    void
    refuse(Fn &callback) noexcept {
        if (!callback) {
            return;
        }
        try {
            _refused.push_back(std::any(std::move(callback)));
        } catch (...) {
            // no room to keep it (an allocation): it ends with the call it was refused by
        }
    }

    /// Ends every callback put aside, and those their ends make the client refuse.
    void
    end_refused() noexcept {
        const answer under_way{*this}; // what an end pushes is refused in its turn, and ended here
    }

    /// One push being answered inside itself.
    class answer {
        destruction_answers &_answers;

    public:
        explicit answer(destruction_answers &answers) noexcept
            : _answers(answers) {
            ++_answers._depth;
        }
        answer(answer const &)            = delete;
        answer &operator=(answer const &) = delete;
        ~answer() {
            if (_answers._depth == 1) {
                _answers._refused.clear();
            }
            --_answers._depth;
        }
    };

private:
    int                     _depth = 0;
    callable_list<std::any> _refused;
};

} // namespace qb::http::detail
