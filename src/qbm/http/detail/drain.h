/**
 * @file qbm/http/detail/drain.h
 * @brief The bookkeeping the HTTP/1.1, HTTP/2 and HTTP/3 servers' drains share (Huly QB-167, QB-91).
 *
 * Every server drains with one contract -- `drain(deadline, on_drained)` begins once and reports once,
 * `qb::http::drain_outcome::drained` or `qb::http::drain_outcome::deadline`, on the server's loop -- and keeps
 * its state here: whether a drain began, whether it was reported, the callback, and the deadline's timer. What a
 * drain does to a connection is each protocol's own. The HTTP/1.1 and HTTP/2 servers, whose connections are the
 * sessions of a table, also keep here who a pending drain still waits for (drain_state::a_session_takes_part(), Huly
 * QB-1284). Not part of the public API.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#pragma once

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <memory>
#include <string_view>
#include <utility>
#include <vector>

#include <qb/io/async.h>
#include <qb/uuid.h>

#include "../logger.h"
#include "../types.h"

namespace qb::http {
template <typename, typename>
class dual_stack_server; // drains its two servers in one call: their friend
}

namespace qb::http::detail {

struct drain_test_peer; ///< the suites' door to what a drain's question read: declared here, defined by a test alone

/// Cold shutdown capability of a protocol upgraded in place. No hook runs during ordinary HTTP traffic.
class websocket_drain {
public:
    virtual void begin_server_drain() noexcept = 0;

protected:
    ~websocket_drain() = default;
};

/**
 * @brief A one-shot timer of the loop the creating thread runs: its action runs once, when the time given has
 *        passed.
 *
 * Created on the server's loop. Its owner keeps it; its action may stop it, never release it.
 */
class loop_timer : public qb::io::async::with_timeout<loop_timer> {
    std::function<void()> _action;

public:
    /**
     * @param after  How long from now.
     * @param action What runs then; must not throw.
     */
    loop_timer(qb::duration after, std::function<void()> action)
        : qb::io::async::with_timeout<loop_timer>(after)
        , _action(std::move(action)) {}

    /// Stops the timer: its action will not run.
    void
    stop() noexcept {
        this->setTimeout(qb::duration::zero());
    }

    /// Arms the timer again: its action runs once @p after has passed (zero or less stops it).
    void
    restart(qb::duration after) noexcept {
        this->setTimeout(after);
    }

    /// The timer expired: runs the action.
    void
    on(qb::io::async::event::timer const &) noexcept {
        if (_action)
            _action();
    }
};

/**
 * @brief What a QUIC transport refused an HTTP/3 endpoint -- a send, a reset: it threw, nothing of it taken -- is asked
 *        again from the loop until the transport takes it (Huly QB-1284).
 * @details A refusal is one of memory, and no event may ever come to ask again. So one timer an endpoint, made before any
 *          refusal, and nothing here allocates after: it asks 1 ms after the first refusal, then waits twice as long each
 *          time one was told meanwhile, up to 100 ms. One told while it asks counts as any other, whatever it is of: the
 *          code of a program, which runs under what is sent, may send elsewhere what was asked already.
 */
class refusal_timer {
    std::function<void()> _ask;
    loop_timer            _timer;
    qb::duration          _wait{};
    bool                  _armed   = false;
    bool                  _asking  = false; ///< the asking is on the stack
    bool                  _refused = false; ///< told while it was

    void
    expired() noexcept {
        _asking  = true;
        _refused = false;
        _ask();
        _asking = false;
        _armed  = _refused;
        if (_armed) {
            _wait = std::min<qb::duration>(_wait * 2, std::chrono::milliseconds(100));
            _timer.restart(_wait);
        }
    }

public:
    /// @param ask Asks the transport again for all it refused; must not throw, nor release this timer (asking()).
    explicit refusal_timer(std::function<void()> ask)
        : _ask(std::move(ask))
        , _timer(qb::duration::zero(), [this]() noexcept { expired(); }) {}
    refusal_timer(refusal_timer const &)            = delete;
    refusal_timer &operator=(refusal_timer const &) = delete;

    /// The transport refused something.
    void
    refused() noexcept {
        if (_asking) {
            _refused = true;
            return;
        }
        if (std::exchange(_armed, true))
            return;
        _wait = std::chrono::milliseconds(1);
        _timer.restart(_wait);
    }

    /// Whether what it runs is on the stack: its owner keeps it until then.
    [[nodiscard]] bool
    asking() const noexcept {
        return _asking;
    }
};

/**
 * @brief A server's drain: begun once, reported once.
 */
class drain_state {
    friend struct drain_test_peer;

    bool _started  = false;
    bool _reported = false;
    /// Where it does not move again: the move of a callable is the program's code too, which may end the server (Huly QB-1284)
    std::unique_ptr<std::function<void(qb::http::drain_outcome)>> _on_drained;
    std::unique_ptr<loop_timer>                                   _deadline;

    // Who to ask whether the drain still waits (a_session_takes_part()): the ids of the sessions that took part at the
    // last walk of the server's table, in the order of that walk, and the first of them not dropped yet.
    std::vector<qb::uuid> _took_part;
    std::size_t           _first_to_ask = 0;

    /// What the question read, counted for the suites' door (drain_test_peer): the remembered ids it looked up, its
    /// walks of the table, and the slots those walks read.
    struct question_reads {
        std::uint64_t looked_up = 0;
        std::uint64_t walks     = 0;
        std::uint64_t slots     = 0;
    };
    question_reads _question_reads;

public:
    /// What a drain asks memory for, made before anything of it begins: one there is no memory for changes nothing (Huly
    /// QB-1284).
    struct prepared {
        std::unique_ptr<std::function<void(qb::http::drain_outcome)>> on_drained;
        std::unique_ptr<loop_timer>                                   deadline;
    };

    /**
     * @brief Makes what a drain needs. Its deadline's timer waits for begin().
     * @param on_drained  Told how the drain ended; may be empty.
     * @param on_deadline What the deadline runs; must not throw.
     */
    [[nodiscard]] static prepared
    prepare(std::function<void(qb::http::drain_outcome)> on_drained, std::function<void()> on_deadline) {
        prepared made;
        if (on_drained)
            made.on_drained = std::make_unique<std::function<void(qb::http::drain_outcome)>>(std::move(on_drained));
        made.deadline = std::make_unique<loop_timer>(qb::duration::zero(), std::move(on_deadline));
        return made;
    }

    /**
     * @brief Begins the drain; its deadline's action runs once @p after has passed, unless the drain is reported first.
     * @param made  What prepare() made.
     * @param after How long from now; zero or less leaves the deadline to the caller.
     * @return False, and nothing changes, when a drain already began.
     */
    [[nodiscard]] bool
    begin(prepared made, qb::duration after) noexcept {
        if (_started)
            return false;
        _started    = true;
        _on_drained = std::move(made.on_drained);
        _deadline   = std::move(made.deadline);
        _deadline->restart(after);
        return true;
    }

    /// Whether a drain began (it may be over).
    [[nodiscard]] bool
    started() const noexcept {
        return _started;
    }

    /// Whether a drain began and is not reported yet.
    [[nodiscard]] bool
    pending() const noexcept {
        return _started && !_reported;
    }

    /**
     * @brief Whether a session of @p sessions still takes part in the drain: what a server asks when the drain begins
     *        and at each session's end while it is pending. The drain is over when the answer is no.
     *
     * The answer is the one a walk of the table gives -- one of its sessions takes part -- for every sequence of
     * ends. A session's part changes where no function of the server runs: a protocol its program switches it to, or
     * back from. So no count is kept and no answer is remembered; what is remembered is who to ask: the ids of the
     * sessions that took part at the last walk of the table. The first of them the table still holds is asked. One
     * that is gone, or that takes part no more, is dropped, and the next is asked; one that takes part answers for
     * the table, whatever the others became. When none is left the table is walked again -- a session may have
     * begun to take part since the last walk --, those that take part are remembered, and the answer is no when
     * that walk finds none.
     *
     * A session's end thus asks the first remembered session that still takes part and drops those that left the
     * table or the drain before it, each once; it reads no slot of the table, whose walk reads every slot it ever
     * grew to. The table is walked when the drain begins, and again each time every session remembered has left it
     * or the drain.
     * @param sessions   The server's table: session ids to shared sessions.
     * @param takes_part The server's question to one session; must not throw, nor change the table.
     */
    template <typename Sessions, typename TakesPart>
    [[nodiscard]] bool
    a_session_takes_part(Sessions &sessions, TakesPart const &takes_part) noexcept {
        for (; _first_to_ask < _took_part.size(); ++_first_to_ask) {
            ++_question_reads.looked_up;
            const auto remembered = sessions.find(_took_part[_first_to_ask]);
            if (remembered != sessions.end() && remembered->second && takes_part(*remembered->second))
                return true;
        }
        _took_part.clear();
        _first_to_ask = 0;
        if (sessions.empty()) // the walk of an empty table would read every slot
            return false;
        ++_question_reads.walks;
        _question_reads.slots += sessions.bucket_count();
        bool one_takes_part = false;
        try {
            for (auto const &[id, session] : sessions) {
                if (session && takes_part(*session)) {
                    one_takes_part = true; // before it is remembered: the answer stands if that fails
                    _took_part.push_back(id);
                }
            }
        } catch (...) {
            _took_part.clear(); // no room to remember them: none is, and the next question walks the table again
        }
        return one_takes_part;
    }

    /**
     * @brief Reports the drain, once: stops the deadline -- this may run from its own action -- then runs the
     *        callback, whose exception is contained and logged.
     * @param outcome How the drain ended.
     * @param server  The server's name, for the log.
     */
    void
    report(qb::http::drain_outcome outcome, std::string_view server) noexcept {
        if (!pending())
            return;
        _reported = true;
        std::vector<qb::uuid>{}.swap(_took_part); // no question is asked of a drain reported: nothing stays remembered
        _first_to_ask = 0;
        if (_deadline)
            _deadline->stop();
        const auto on_drained = std::move(_on_drained);
        if (!on_drained)
            return;
        try {
            (*on_drained)(outcome);
        } catch (const std::exception &e) {
            LOG_HTTP_ERROR(server << " drain callback threw: " << e.what());
        } catch (...) {
            LOG_HTTP_ERROR(server << " drain callback threw an unknown exception");
        }
    }
};

} // namespace qb::http::detail
