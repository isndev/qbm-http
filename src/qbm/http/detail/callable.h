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
 *   or, where setting one may not fail, in a place it is replaced in: callable_place;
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

#include <cstddef>
#include <functional>
#include <memory>
#include <new>
#include <optional>
#include <type_traits>
#include <utility>

namespace qb::http::detail {

/// Calls @p callable, a callable of the program heard once, and ends it before this returns or throws: whoever calls this
/// decides where the program's code runs, the end of what the closure holds included. @p callable is left empty.
template <typename Fn, typename... Args>
void
call_and_end(Fn &callable, Args &&...args) {
    std::exchange(callable, nullptr)(std::forward<Args>(args)...);
}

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
        node *_next = nullptr;

    public:
        node() noexcept = default;
        explicit node(Fn &&fn)
            : callable(std::move(fn)) {}
    };

    callable_list() noexcept = default;
    callable_list(callable_list &&other) noexcept
        : _first(std::exchange(other._first, nullptr))
        , _last(std::exchange(other._last, nullptr)) {}
    callable_list(callable_list const &)            = delete;
    callable_list &operator=(callable_list const &) = delete;
    callable_list &operator=(callable_list &&)      = delete;
    ~callable_list() {
        clear();
    }

    [[nodiscard]] bool
    empty() const noexcept {
        return _first == nullptr;
    }

    /// Adds @p fn behind the others; @return its node. Throws what the allocation throws: the list is then as it was, @p fn
    /// too.
    node *
    push_back(Fn &&fn) {
        return link(std::make_unique<node>(std::move(fn)));
    }

    /// A node that holds nothing yet, for a callable moved to its place before the list is read: that move is the program's
    /// code (callable_slot::set()). Throws what the allocation throws.
    [[nodiscard]] static std::unique_ptr<node>
    vacant() {
        return std::make_unique<node>();
    }

    /// Puts @p one behind the others; @return it. Nothing runs, nothing ends.
    node *
    push_back(std::unique_ptr<node> one) noexcept {
        return link(std::move(one));
    }

    /// Takes the first one out: null when there is none. Nothing runs, nothing ends.
    [[nodiscard]] std::unique_ptr<node>
    take_first() noexcept {
        auto *const taken = _first;
        if (taken) {
            _first = taken->_next;
            if (!_first) {
                _last = nullptr;
            }
        }
        return std::unique_ptr<node>(taken);
    }

    /// Takes @p one out: null when it is no longer here. Those before it are walked.
    [[nodiscard]] std::unique_ptr<node>
    take(node const *const one) noexcept {
        node *before = nullptr;
        for (auto *at = _first; at != nullptr; before = std::exchange(at, at->_next)) {
            if (at == one) {
                (before ? before->_next : _first) = at->_next;
                if (_last == one) {
                    _last = before;
                }
                return std::unique_ptr<node>(at);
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
        (_last ? _last->_next : _first) = std::exchange(other._first, nullptr);
        _last                           = std::exchange(other._last, nullptr);
    }

    /// Ends them one after the other, each once it has left the list: what an end adds is ended with the rest.
    void
    clear() noexcept {
        while (_first) {
            static_cast<void>(take_first()); // and ends it here
        }
    }

    /// Calls @p fn with each callable the list holds as this starts, in order: one added meanwhile is not visited.
    template <typename Visitor>
    void
    each(Visitor &&visit) const {
        auto const *const last = _last;
        for (auto const *at = _first; at != nullptr; at = at->_next) {
            visit(at->callable);
            if (at == last) {
                break;
            }
        }
    }

private:
    node *
    link(std::unique_ptr<node> made) noexcept {
        auto *const last                = made.release();
        (_last ? _last->_next : _first) = last;
        return _last                    = last;
    }

    node *_first = nullptr; ///< Owned, and every one behind it
    node *_last  = nullptr;
};

/// The callables of a callable_list, copied each into the place it stays in: one allocation, whatever their number, and those
/// copied before one that throws end with this.
template <typename Fn>
class callable_copies {
    static_assert(alignof(Fn) <= __STDCPP_DEFAULT_NEW_ALIGNMENT__);

    Fn *_first = nullptr;
    Fn *_end   = nullptr;

public:
    callable_copies() noexcept                          = default;
    callable_copies(callable_copies const &)            = delete;
    callable_copies &operator=(callable_copies const &) = delete;
    ~callable_copies() {
        for (auto *at = _first; at != _end; ++at) {
            std::destroy_at(at);
        }
        ::operator delete(static_cast<void *>(_first));
    }

    /// Copies those of @p from, once: this is empty before. Throws what the allocation and the copies throw.
    void
    copy(callable_list<Fn> const &from) {
        std::size_t count = 0;
        from.each([&](Fn const &) { ++count; });
        _first = _end = static_cast<Fn *>(::operator new(count * sizeof(Fn)));
        from.each([&](Fn const &callable) {
            std::construct_at(_end, callable);
            ++_end;
        });
    }

    [[nodiscard]] Fn const *
    begin() const noexcept {
        return _first;
    }
    [[nodiscard]] Fn const *
    end() const noexcept {
        return _end;
    }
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
    /// callable it had, and @p fn is still the caller's. The slot is whole before @p fn is moved to where it stays: that
    /// move is the program's code, which may let go of what holds the slot, or set another callable, the one kept then.
    void
    set(std::function<R(Args...)> &&fn) {
        const auto next = fn ? std::make_shared<place>() : nullptr;
        const auto old  = std::exchange(_held, next); // ends here, last, unless its own call is under way
        if (next) {
            next->callable = std::move(fn);
            next->stands   = true;
        }
    }

    [[nodiscard]] explicit
    operator bool() const noexcept {
        return _held && _held->stands;
    }

    /// Calls the callable, which the slot must hold.
    template <typename... Given>
    R
    operator()(Given &&...args) const {
        const auto held = _held; // to the end of the call, whatever it sets
        return held->callable(std::forward<Given>(args)...);
    }

private:
    struct place {
        std::function<R(Args...)> callable;
        bool                      stands = false; ///< Its move here is over
    };
    std::shared_ptr<place> _held;
};

/**
 * @brief One callable of the program that another may replace, kept where it stands: setting one asks for no memory, so it
 *        cannot fail.
 *
 * As with a callable_slot, one set by the end of the one it replaces is the one kept, and one replaced while it runs ends
 * once its call has returned. Where that one stands is taken meanwhile: what is set waits on the stack of what took it, the
 * latest alone, and what is called meanwhile is the latest set.
 */
template <typename Fn>
class callable_place {
    static_assert(std::is_nothrow_move_constructible_v<Fn>);

    struct place {
        std::optional<Fn> callable;
        place            *under = nullptr; ///< The one whose callable runs, while this one waits for what it sets
    };
    place  _own;
    place *_latest = &_own; ///< Where one set now goes

public:
    callable_place() noexcept                         = default;
    callable_place(callable_place const &)            = delete;
    callable_place &operator=(callable_place const &) = delete;

    /// Replaces the callable. Each move here is the program's code, as the end of the one replaced is: what it sets is the
    /// latest, so the one kept, and waits until this one stands.
    void
    set(Fn &&fn) noexcept {
        place             waiting;
        place *const      at = std::exchange(_latest, &waiting);
        std::optional<Fn> replaced; // ends last: it may hold the last reference to what holds this
        if (at->callable) {
            replaced.emplace(std::move(*at->callable));
        }
        at->callable.emplace(std::move(fn));
        _latest = at;
        if (waiting.callable) {
            set(std::move(*waiting.callable));
        }
    }

    /// Has @p caller call the callable, given by reference, if there is one. @p caller throws nothing.
    template <typename Caller>
    void
    use(Caller &&caller) noexcept {
        place *const called = _latest->callable ? _latest : _latest->under;
        if (!called || !*called->callable) {
            return;
        }
        place waiting;
        waiting.under       = called;
        place *const before = std::exchange(_latest, &waiting);
        std::forward<Caller>(caller)(*called->callable);
        _latest = before;
        if (waiting.callable) {
            set(std::move(*waiting.callable));
        }
    }
};

/**
 * @brief The callbacks a client refuses while its destructor runs, and the depth of the pushes answered there.
 *
 * A client being destroyed answers a push inside that push: no later turn exists. A push made from inside such an answer,
 * the end of its closure included, is refused by the return value alone, and its callback is put aside. The outermost answer
 * ends what was put aside, one after the other, before it returns: a chain of closures, each pushing the next as what it
 * holds ends, is one level deep whatever its length.
 *
 * That is so of what ends with the last copy of a closure, a captured shared_ptr's object, and of every closure the library
 * that moves it keeps on the heap. A small closure that holds by value an object which pushes at the end of EACH of its
 * copies nests for each link, with libc++ and Microsoft's library: the copy their move leaves, or ends, is the argument of
 * the program's own push, and ends there, whatever the push does with what it was given. So does a closure there is no
 * memory to put aside. The client adds no level of its own in either.
 */
class destruction_answers {
public:
    /// Whether a push is being answered: another is then refused.
    [[nodiscard]] bool
    answering() const noexcept {
        return _depth != 0;
    }

    /// Keeps @p callback, refused, to be ended by the outermost answer, or by end_refused(). With no memory to keep it, it is
    /// left where it is, whole, to end with the call it was refused by.
    template <typename Fn>
    void
    refuse(Fn &callback) noexcept {
        std::shared_ptr<Fn> kept;
        try {
            kept = std::make_shared<Fn>();
            _refused.push_back(std::shared_ptr<void>(kept));
        } catch (...) {
            return;
        }
        *kept = std::move(callback); // last: the program's code may run in the move, a push refused in its turn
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
    int                                  _depth = 0;
    callable_list<std::shared_ptr<void>> _refused;
};

} // namespace qb::http::detail
