/**
 * @file qbm/http/tests/shared/fail_wait.h
 * @brief The suite's one wait, and a failure planted in it, off unless asked for: with `QBM_HTTP_TEST_FAIL_WAIT_AT=k` in
 *        the environment, the k-th `wait_until()` / `expect_until()` of the process fails at once, as a wait that
 *        reached its deadline does, and the loop is turned after every case.
 *
 * What it is for. A case that fails must stay a failure of that case -- its `[  FAILED  ]` line, the rest of the
 * binary run. Since the HTTP clients answer from their destructor every callback they still hold (Huly QB-1246), a
 * case whose callbacks capture locals declared AFTER its client crashes when it fails: it returns early, those locals
 * die first, and the client's destructor writes into them -- under ASan a stack-use-after-scope that ends the binary
 * with no summary and no later case. Such a case passes as long as nothing fails, so no green run can see it.
 * `dev/agent/run-fail-wait.py` runs each case of a binary alone, one wait failed a run, and requires every injected
 * failure to end as one failed case. Only clang's AddressSanitizer sees that crash when the locals share the client's
 * block: GCC's marks a block's locals dead where the block ends, after its destructors ran, so the destructor's write
 * reads as one into live memory. So the runner first runs a canary built with the tests (`system/fail-wait/canary.cpp`,
 * that very shape): a build that does not report it is BROKEN, whatever compiled it.
 *
 * What a wait is, and what holds that this is the one. A WAIT is a loop that passes time -- it turns the event loop,
 * sleeps, polls, compares the clock, or calls a function of the tests that does -- until a condition ends it. The kit's
 * is `fail_wait::wait()` here, reached three ways: `qb::http::test::wait_until()`; `expect_until()`, which also records
 * a failure at its deadline; and `peer_wait_until()`, for a scripted peer on a thread of its own, which the kit never
 * fails. A test's own helpers (`ServerThread::pump_until`, the fixtures' `pump()`, the raw clients' `read_until()` and
 * `send()`, ...) call them and run no loop of their own: `dev/agent/run-fail-wait.py --lint` refuses, anywhere else
 * under qbm/http/tests, every such loop it can read, an occurrence of one of the three names that is no call of the
 * kit's, a call of `fail_wait::wait()` itself, and a wait's result dropped. Two loops are no waits: a WINDOW, whose
 * only condition is its bound (the time, a count, the items of a range), which nothing leaves early and whose passes no
 * state decides, always runs its whole span; a loop in a destructor is the net of a case that has ended. What the lint
 * reads is text, and that is its limit -- its docstring lists what it cannot see (a wait with no loop of its own, such
 * as a condition variable's `wait_for` or a blocking `run_sync()`; a pass behind a function defined outside the tests,
 * a pointer or a macro; a loop on a socket made blocking; recursion and `goto`). So the claim is the lint's: every wait
 * it can read is this one, and the kit can fail each `wait_until()` / `expect_until()` it counts -- not the peers'
 * waits, counted apart.
 *
 * The wait itself is one look a turn: it looks at its condition, gives up if its deadline has passed, turns, and looks
 * again -- never twice with no turn between, so a condition that does something (reads a socket, accepts a
 * connection) does it once a turn, and not once more after the deadline. A failure the kit injects looks once too,
 * then fails: such a condition does what it does at a deadline, once.
 *
 * Where a wait is reached from. The kit names a wait by its PLACE: the call stack it was reached through, read when
 * it is reached (`fail_wait::place_of()`) -- `ServerThread::pump_until()` called at line 40 of a case is not the same
 * place as at line 60, nor two calls on one line, nor two in one macro's arguments, and a helper says nothing for it.
 * A wait run later is named by the pass that runs it, not by the line that asked for it: a callback the loop calls (a
 * client's, a timer's), a coroutine once resumed -- two armed at two lines and run by one pass wait from one place.
 * The kit says which waits ran so -- DEFERRED: from the loop's dispatch (its `ev_depth()` not 0) or inside a
 * coroutine's resume (`fail_wait::deferred()`); a callback the case calls itself, outside the loop, is not. Where no
 * call stack can be read (no `<execinfo.h>` or `<dlfcn.h>`: Windows, MSVC, a libc without them; an unwinder that
 * returns no frame past its caller's) the place is the kit's call alone, and the armed line says so
 * (`places=kit-call`), which the runner refuses on POSIX.
 *
 * What a wait's result is for. `wait_until()` records nothing at its deadline and is `[[nodiscard]]`: its caller
 * asserts the result, returns it, or says why it reads none with `discard(wait_until(...), "why")` -- a window that
 * ends at its budget, a condition read again right after.
 *
 * Whose thread. `wait_until()` and `expect_until()` are the waits of the case, on the thread the cases run on: called on
 * another thread they record a failure, as `peer_wait_until()` does on the cases' thread -- a failure injected off the
 * cases' thread would be numbered by a race and recorded behind the case's back. A case whose body runs on a thread of
 * its own says so there, with a `fail_wait::case_on_this_thread` that lives as long as that body; while it lives, that
 * thread is the case's and no other is -- the thread the cases run on included -- and a second thread declaring it
 * records a failure.
 *
 * A failable wait calls `fire()` first: a wait that fires records one `ADD_FAILURE()` and returns false, which is what
 * a wait that reached its deadline returns. After every case, once its fixture is destroyed, a listener turns the
 * calling thread's loop for `k_turn`: what the case left armed runs, as it would under the next case of the binary,
 * and the lines it prints say which waits the case reached, and where.
 *
 * What the variable may say: `k`, the k-th failable wait of the process fails; `0`, none does -- the run a case gets
 * with the kit armed and nothing failed; `K+J`, past the K-th wait, the first wait of the J-th STRETCH fails -- a
 * stretch being consecutive waits at one place past K (one path to one `wait_until()` or `expect_until()` call,
 * reached again and again: a helper writing a thousand frames from one line of a case; or callbacks one pass runs,
 * which wait from one place), the first of them the wait right after K whatever its place; `K+J.I`, the I-th wait of
 * that stretch (`K+J` is `K+J.1`); `K@H+N` and `K@H+N.I`, the same of the N-th stretch past K at the place whose hash
 * is `H` (16 lowercase hex digits), which the stretches before it do not move. The runner fails, in a case that
 * reaches more waits than it fails one by one, the first wait of each stretch, then each other wait of a stretch of
 * at most four waits or of one whose waits ran deferred, asked for by its place -- and of a longer one of the case's
 * own (a loop) its second. Each is digits alone but the hash -- no sign, no space, `J`, `N` and `I` at least 1.
 * Unset, nothing changes: `fire()` reads a value computed once and returns false, no stack is read, no listener is
 * installed and nothing is printed. Anything else ends the process (exit 2) before the first case, saying so -- a
 * battery that misspelt its number must not read as one whose waits were never reached.
 *
 * Every line it prints starts with `[fail_wait] `, which is what the runner reads:
 *   - `[fail_wait] armed: wait <k> of this process fails; places=<how>` (or `no wait of this process fails`, `past wait
 *     <K>, wait <I> of stretch <J> fails`, or `... of stretch <N> at <H> fails`; `<how>` is `stack`, or `kit-call`
 *     where no call stack is read) -- on
 *     stdout, before the first case: a death test's child runs the binary again, and the death test matches what that
 *     child writes to stderr;
 *   - `[fail_wait] injected: wait <k> (<helper>) at <place> fails, as at its deadline` -- the failure's message;
 *   - `[fail_wait] deep: wait <k> (<helper>) at <place> was reached through 256 frames or more, ...` -- a failure the
 *     case records, whatever the variable says: the kit reads no more frames, and two paths that part beyond them
 *     would be one place; `[fail_wait] shallow: ...` the same for a stack read through fewer than four frames;
 *   - after a case, on stderr: `[fail_wait] site <place> (<helper>): <n> waits, the first wait <k>, stretch <j> past
 *     wait <K>, <d> deferred` for every place a wait was reached from (the stretch its first wait opened, 0 when that
 *     wait is not past K: `K+j` names it again in a run whose stretches before it count the same), `[fail_wait] waits
 *     <a> to <b> at <place>, <d> deferred` for every two or more consecutive waits at one place, counted from the
 *     first wait (how long each stretch is, read in a run with nothing injected: one that fails a stretch's first wait
 *     ends there), `[fail_wait] past wait <K>: <n> waits opened a stretch, stretch <J> held <m> waits, <d> deferred, at
 *     <place> (stretch <N> there)` under `K+J` or `K@H+N` (the stretch asked for, as far as the case went; `0` and
 *     `-` when it reached none), `[fail_wait] last wait <n> at <place>` (the wait the case ended at), then
 *     `[fail_wait] after <Suite.Case>: <n> waits reached, the loop turned for <ms> ms`. A place is
 *     `<16 hex digits>@<file>:<line>:<column>`: the call stack hashed, then the kit's call, for the reader.
 *
 * It includes gtest and qb-io's `async.h`, and is included by every test file that waits.
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#pragma once

#include <algorithm>
#include <atomic>
#include <chrono>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <source_location>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <gtest/gtest.h>

#include <qb/io/async.h>

// The call stack of a wait, read where the platform can (glibc, macOS): a wait's place (fail_wait::place_of()).
#if !defined(_WIN32) && __has_include(<execinfo.h>) && __has_include(<dlfcn.h>)
#include <dlfcn.h>
#include <execinfo.h>
#define QBM_HTTP_TEST_FAIL_WAIT_STACK 1
#else
#define QBM_HTTP_TEST_FAIL_WAIT_STACK 0
#endif

namespace qb::http::test::fail_wait {

/// The environment variable that arms the kit: `k`, `0`, `K+J`, `K+J.I`, `K@H+N` or `K@H+N.I` (see the file's header).
inline constexpr char const *k_variable = "QBM_HTTP_TEST_FAIL_WAIT_AT";

/// How long the loop is turned after every case once the kit is armed.
inline constexpr std::chrono::milliseconds k_turn{300};

/// What the variable asks for.
struct plan {
    bool armed     = false; ///< the variable is set: the listener is installed, the waits are counted
    int  at        = 0;     ///< `k`: the wait that fails, counted from 1 over the process; 0, none
    int  past      = 0;     ///< `K+J`: the wait past which stretches are counted
    int  stretch   = 0;     ///< `K+J`: the stretch one of whose waits fails, counted from 1 past `past`; 0 unless that form
    int  nth       = 1;     ///< `.I`: the wait of that stretch that fails, counted from 1 (none written: its first)
    char where[17] = {};    ///< `K@H+N`: the hash of the place the stretch is at, 16 hex digits; empty unless that form
    int  there     = 0;     ///< `K@H+N`: the stretch that fails among those past `past` at that place, counted from 1
};

/// Reads the digits at @p at into @p n, @p at moved past them: false when there are none, or more than an int holds.
inline bool
digits(char const *&at, long long &n) noexcept {
    if (*at < '0' || *at > '9')
        return false;
    for (n = 0; *at >= '0' && *at <= '9'; ++at)
        if ((n = n * 10 + (*at - '0')) > INT_MAX)
            return false;
    return true;
}

/// The variable, read once: `0`, `k`, `K+J`, `K+J.I`, `K@H+N` or `K@H+N.I`, digits alone but the hash's 16 lowercase hex
/// digits. A value that is set and is none of them ends the process.
inline plan const &
asked() noexcept {
    static plan const said = [] {
        plan              out;
        char const *const value = std::getenv(k_variable);
        if (value == nullptr)
            return out;
        char const *at = value;
        long long   n  = 0;
        long long   j  = 0;
        long long   i  = 1;
        bool        ok = digits(at, n);
        if (ok && *at == '@') { // K@H+N: the stretch by the place it is at
            ++at;
            for (int h = 0; ok && h < 16; ++h, ++at)
                if ((ok = (*at >= '0' && *at <= '9') || (*at >= 'a' && *at <= 'f')))
                    out.where[h] = *at;
            ok = ok && *at == '+';
        }
        if (ok && *at == '+') {
            ++at;
            ok = digits(at, j) && j >= 1;
            if (ok && *at == '.') {
                ++at;
                ok = digits(at, i) && i >= 1;
            }
        } else if (ok && out.where[0] != '\0')
            ok = false;
        if (!ok || *at != '\0') {
            std::fprintf(stderr, "[fail_wait] %s=\"%s\" names no wait (k, 0, K+J, K+J.I, K@H+N or K@H+N.I): nothing runs\n", k_variable, value);
            std::fflush(stderr);
            std::_Exit(2);
        }
        out.armed = true;
        if (j != 0) {
            out.past                                         = static_cast<int>(n);
            (out.where[0] != '\0' ? out.there : out.stretch) = static_cast<int>(j);
            out.nth                                          = static_cast<int>(i);
        } else
            out.at = static_cast<int>(n);
        return out;
    }();
    return said;
}

/// A place a failable wait was reached from, and how often.
struct site {
    std::string place;  ///< `<16 hex digits>@<file>:<line>:<column>`: the call stack hashed, then the kit's call
    char const *helper; ///< the name its first wait gave
    int         count;
    int         first;    ///< the number of its first wait
    int         stretch;  ///< the stretch that wait opened, counted past `plan::past`; 0 when it is not past it
    int         opened;   ///< the stretches opened here past `plan::past`
    int         deferred; ///< its waits run from the loop's dispatch or a coroutine's resume (`fail_wait::deferred()`)
};

/// Consecutive waits at one place, two or more, counted from the process's first wait whatever the variable says.
struct streak {
    int         first;    ///< the number of its first wait
    int         last;     ///< the number of its last
    int         deferred; ///< its waits that were deferred
    std::string place;
};

/// What the kit counts once armed: the waits reached, where from, and the stretches they make.
struct book {
    std::mutex          guard;
    int                 reached   = 0; ///< failable waits reached so far, fired or not
    int                 stretches = 0; ///< waits past `plan::past` whose place differs from the wait before them
    int                 run       = 0; ///< the wait reached last, counted from 1 among the consecutive waits at its place
    int                 mine      = 0; ///< under `K+J` or `K@H+N`: the stretch asked for, counted past `plan::past`, once open
    int                 there     = 0; ///< ... the stretch it is among those at its place
    int                 held      = 0; ///< ... the waits it held
    int                 late      = 0; ///< ... those of them that were deferred
    std::string         place;         ///< ... its place
    std::string         last;          ///< the place of the last wait reached
    std::vector<site>   sites;
    int                 from  = 0; ///< the first wait of the consecutive waits at the last wait's place
    int                 lates = 0; ///< ... those of them that were deferred
    std::vector<streak> streaks;   ///< every run of two or more consecutive waits at one place, closed
};

inline book &
kept() noexcept {
    static book *const one = new book; // never destroyed: a wait may be reached while the process ends
    return *one;
}

/// A source file's name without its directories.
inline char const *
leaf(char const *path) noexcept {
    char const *name = path;
    for (char const *c = path; *c != '\0'; ++c)
        if (*c == '/' || *c == '\\')
            name = c + 1;
    return name;
}

/// Whether this thread's call stack reads as more than the frame that reads it: an unwinder that returns no frame
/// above its caller would name every path one place while the kit said it reads the stack.
[[gnu::noinline]] inline bool
stack_reads() noexcept {
#if QBM_HTTP_TEST_FAIL_WAIT_STACK
    void *frames[8];
    return ::backtrace(frames, 8) >= 3;
#else
    return false;
#endif
}

/// How a wait's place is read, which the armed line says: `stack`, its call stack; `kit-call`, the kit's call alone
/// (no call stack to read here, or one that reads as no more than its reader), one place for every path to one call --
/// which the battery refuses on POSIX.
inline char const *
places() noexcept {
    static char const *const how = stack_reads() ? "stack" : "kit-call";
    return how;
}

/// Whether the wait now reached runs DEFERRED: from the loop's dispatch (a callback the loop calls: the loop's
/// `ev_depth()` is not 0) or inside a coroutine's resume (the scheduler draining its ready coroutines, or one resumed
/// inline). Such a wait is on the stack of the pass that runs it, not of the line that armed or started it.
inline bool
deferred() noexcept {
    qb::io::async::detail::thread_loop_t const &loop = qb::io::async::detail::thread_loop();
    return (loop.raw != nullptr && ev::loop_ref(loop.raw).depth() != 0) || loop.inline_resumes != 0
           || (loop.scheduler != nullptr && loop.scheduler->is_draining_ready());
}

/// The frames of a wait's call stack the kit reads at most. A stack that fills them may hold more, and two paths that
/// part beyond them would be one place: such a wait records a failure (`fire()`).
inline constexpr int k_frames = 256;

#if QBM_HTTP_TEST_FAIL_WAIT_STACK
/// The call stack this wait was reached through, into @p hash: every frame above this function's, as its module's
/// name and its offset from that module's base -- the same from one run to the next whatever address the module was
/// loaded at. Not inlined: the frame it skips is its own. Returns the frames read, `k_frames` when it may be more.
[[gnu::noinline]] inline int
mix_stack(std::uint64_t &hash, void (*mix)(std::uint64_t &, void const *, std::size_t)) {
    void     *frames[k_frames];
    int const n = ::backtrace(frames, k_frames);
    for (int i = 1; i < n; ++i) {
        Dl_info     info{};
        auto        offset = reinterpret_cast<std::uintptr_t>(frames[i]);
        char const *module = "";
        if (::dladdr(frames[i], &info) != 0 && info.dli_fbase != nullptr) {
            offset -= reinterpret_cast<std::uintptr_t>(info.dli_fbase);
            if (info.dli_fname != nullptr)
                module = leaf(info.dli_fname);
        }
        mix(hash, module, std::strlen(module) + 1);
        mix(hash, &offset, sizeof offset);
    }
    return n;
}
#endif

/**
 * @brief The place of a wait whose kit call is at @p where: the call stack it was reached through, hashed, then where
 *        the kit was called, for the reader -- `<16 hex digits>@<file>:<line>:<column>`. @p frames, when given, is set
 *        to the frames of that stack read (`k_frames` when it may hold more), -1 where none is read.
 *
 * Every call path the case runs on its own stack is a place of its own: one helper called from two lines of a case,
 * from two calls on one line or in one macro's arguments, through a constructor, a virtual, a std::function called
 * where it is called, or a template, inlined or not -- no helper says anything for it. Not a wait run LATER: a
 * callback that the loop runs (a client's, a timer's, one a helper armed), or a coroutine past its first suspension,
 * waits on the stack of the pass that runs it, not of the line that armed or started it -- two armed at two lines and
 * run by one pass wait from one place (`deferred()` says which did). Past the waits it fails one by one, the runner
 * fails each wait of a stretch of at most four waits or of one whose waits ran deferred, asked for by its place, and
 * of a longer loop of the case's own its first two -- so a merge of more than four waits that the case runs outside
 * the loop reads as such a loop; and the lint refuses a coroutine that reaches a wait the kit can fail. The calls of a
 * loop are one place where the loop is one loop in the binary (a build without optimisation, the sanitize preset's: an
 * unrolled loop is as many places as copies, which splits a place, never merges two); a stack deeper than `k_frames`
 * records a failure. Where no call stack can be read (`<execinfo.h>` or `<dlfcn.h>` missing: Windows, MSVC, a libc
 * without them), the place is the kit's call alone, one place for every path to it, and the armed line says
 * `places=kit-call`: the runner reads such a binary as BROKEN on POSIX.
 */
inline std::string
place_of(std::source_location const &where, int *const frames = nullptr) {
    std::uint64_t hash = 14695981039346656037ull; // FNV-1a, 64 bits
    auto const    mix  = [](std::uint64_t &h, void const *data, std::size_t size) {
        for (auto const *b = static_cast<unsigned char const *>(data), *e = b + size; b != e; ++b) {
            h ^= *b;
            h *= 1099511628211ull;
        }
    };
#if QBM_HTTP_TEST_FAIL_WAIT_STACK
    int const read = mix_stack(hash, mix);
    if (frames != nullptr)
        *frames = read;
#else
    if (frames != nullptr)
        *frames = -1;
    std::uint_least32_t const line_column[2] = {where.line(), where.column()};
    mix(hash, where.file_name(), std::strlen(where.file_name()));
    mix(hash, line_column, sizeof line_column);
#endif
    char id[17];
    std::snprintf(id, sizeof id, "%016llx", static_cast<unsigned long long>(hash));
    std::string out = id;
    out += '@';
    out += leaf(where.file_name());
    out += ':';
    out += std::to_string(where.line());
    out += ':';
    out += std::to_string(where.column());
    return out;
}

/// Called by a failable wait before it waits: true when this wait is the one that fails, its failure recorded.
inline bool
fire(char const *const helper, std::source_location const &where) {
    plan const &said = asked();
    if (!said.armed)
        return false;
    int                   frames = 0;
    std::string const     place  = place_of(where, &frames);
    bool const            late   = deferred();
    book                 &b      = kept();
    std::lock_guard const lock(b.guard);
    int const             k     = ++b.reached;
    bool const            opens = k == 1 || b.last != place || k == said.past + 1; // the first wait past K opens stretch 1
    if (k == 1 || b.last != place) {
        if (k - b.from >= 2)
            b.streaks.push_back(streak{b.from, k - 1, b.lates, b.last});
        b.from  = k;
        b.lates = 0;
    }
    b.lates += late ? 1 : 0;
    b.last     = place;
    b.run      = opens ? 1 : b.run + 1;
    auto known = std::find_if(b.sites.begin(), b.sites.end(), [&](site const &s) { return s.place == place; });
    if (known == b.sites.end())
        known = b.sites.insert(b.sites.end(), site{place, helper, 0, k, 0, 0, 0});
    if (opens && k > said.past) {
        ++b.stretches;
        ++known->opened;
        if (said.stretch != 0 ? b.stretches == said.stretch
                              : said.where[0] != '\0' && place.compare(0, 16, said.where) == 0 && known->opened == said.there) {
            b.mine  = b.stretches;
            b.there = known->opened;
            b.place = place;
        }
    }
    if (known->count++ == 0)
        known->stretch = k > said.past ? b.stretches : 0;
    known->deferred += late ? 1 : 0;
    if (b.mine != 0 && b.stretches == b.mine) {
        ++b.held;
        b.late += late ? 1 : 0;
    }
    if (frames >= k_frames)
        ADD_FAILURE() << "[fail_wait] deep: wait " << k << " (" << helper << ") at " << place << " was reached through " << k_frames
                      << " frames or more, all the kit reads: two paths that part beyond them would be one place";
    else if (frames >= 0 && frames < 4)
        ADD_FAILURE() << "[fail_wait] shallow: wait " << k << " (" << helper << ") at " << place << " was read through " << frames
                      << " frames, none past the kit's own: every path to it would be one place";
    if (said.stretch != 0 || said.where[0] != '\0' ? !(b.mine != 0 && b.stretches == b.mine && b.run == said.nth) : k != said.at)
        return false;
    ADD_FAILURE() << "[fail_wait] injected: wait " << k << " (" << helper << ") at " << place << " fails, as at its deadline";
    return true;
}

/// Turns the loop after every case, once the case's fixture is gone, and says which waits it reached.
class after_case final : public ::testing::EmptyTestEventListener {
public:
    void
    OnTestEnd(::testing::TestInfo const &info) override {
        for (auto const until = std::chrono::steady_clock::now() + k_turn; std::chrono::steady_clock::now() < until;)
            qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT);
        book                 &b = kept();
        std::lock_guard const lock(b.guard);
        for (site const &s : b.sites)
            std::fprintf(stderr, "[fail_wait] site %s (%s): %d waits, the first wait %d, stretch %d past wait %d, %d deferred\n",
                         s.place.c_str(), s.helper, s.count, s.first, s.stretch, asked().past, s.deferred);
        if (asked().stretch != 0 || asked().where[0] != '\0')
            std::fprintf(
                stderr,
                "[fail_wait] past wait %d: %d waits opened a stretch, stretch %d held %d waits, %d deferred, at %s (stretch %d there)\n",
                asked().past, b.stretches, b.mine, b.held, b.late, b.mine != 0 ? b.place.c_str() : "-", b.there);
        for (streak const &r : b.streaks)
            std::fprintf(stderr, "[fail_wait] waits %d to %d at %s, %d deferred\n", r.first, r.last, r.place.c_str(), r.deferred);
        if (b.reached > 0 && b.reached - b.from >= 1)
            std::fprintf(stderr, "[fail_wait] waits %d to %d at %s, %d deferred\n", b.from, b.reached, b.last.c_str(), b.lates);
        if (b.reached > 0)
            std::fprintf(stderr, "[fail_wait] last wait %d at %s\n", b.reached, b.last.c_str());
        std::fprintf(stderr, "[fail_wait] after %s.%s: %d waits reached, the loop turned for %lld ms\n", info.test_suite_name(), info.name(),
                     b.reached, static_cast<long long>(k_turn.count()));
        std::fflush(stderr);
    }
};

/// Installs the listener before the first case when the kit is armed; nothing at all otherwise.
inline bool const installed = [] {
    plan const &said = asked();
    if (!said.armed)
        return false;
    ::testing::UnitTest::GetInstance()->listeners().Append(new after_case);
    if (said.stretch != 0)
        std::fprintf(stdout, "[fail_wait] armed: past wait %d, wait %d of stretch %d fails; places=%s\n", said.past, said.nth, said.stretch,
                     places());
    else if (said.where[0] != '\0')
        std::fprintf(stdout, "[fail_wait] armed: past wait %d, wait %d of stretch %d at %s fails; places=%s\n", said.past, said.nth, said.there,
                     said.where, places());
    else if (said.at != 0)
        std::fprintf(stdout, "[fail_wait] armed: wait %d of this process fails; places=%s\n", said.at, places());
    else
        std::fprintf(stdout, "[fail_wait] armed: no wait of this process fails; places=%s\n", places());
    std::fflush(stdout);
    return true;
}();

/// One non-blocking pass of the calling thread's loop: what a wait turns, by default, between two looks at its condition.
struct one_pass {
    void
    operator()() const {
        qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT);
    }
};

/// A pass that sleeps `idle` when it invoked nothing: the turn of a wait whose loop may have no watcher due.
struct pass_or_sleep {
    std::chrono::microseconds idle;

    void
    operator()() const {
        if (qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT) == 0)
            std::this_thread::sleep_for(idle);
    }
};

/// A pass, then a sleep of `idle` whatever it invoked: the turn of a wait that paces itself.
struct pass_then_sleep {
    std::chrono::microseconds idle;

    void
    operator()() const {
        qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT);
        std::this_thread::sleep_for(idle);
    }
};

/// A sleep of `idle`, then a pass: the turn of a wait whose caller made the first pass itself, before its first look.
struct sleep_then_pass {
    std::chrono::microseconds idle;

    void
    operator()() const {
        std::this_thread::sleep_for(idle);
        qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT);
    }
};

/// A sleep of `idle` and no pass: the turn of a wait for what another thread does.
struct nap {
    std::chrono::microseconds idle{1000};

    void
    operator()() const {
        std::this_thread::sleep_for(idle);
    }
};

/// No turn at all: the wait's condition does the waiting itself (a read or a poll that blocks for a bounded time).
struct no_turn {
    void
    operator()() const noexcept {}
};

/// The bound of a wait that has none: a peer's service loop, which ends when its condition says so. A type of its own,
/// which only `peer_wait_until()` takes: a wait the kit can fail always has a deadline.
struct never_t {
    explicit constexpr never_t() noexcept = default;
};
inline constexpr never_t never{};

/// The instant no wait reaches: what `never` is to the wait's loop, which then reads no clock.
inline constexpr std::chrono::steady_clock::time_point no_deadline = std::chrono::steady_clock::time_point::max();

/// The instant a wait gives up, from what its caller gave: that instant, or a budget from now.
inline std::chrono::steady_clock::time_point
deadline(std::chrono::steady_clock::time_point const until) noexcept {
    return until;
}
template <typename Rep, typename Period>
std::chrono::steady_clock::time_point
deadline(std::chrono::duration<Rep, Period> const budget) noexcept {
    return std::chrono::steady_clock::now() + budget;
}

/// The same for a peer's wait, which may have none.
inline std::chrono::steady_clock::time_point
peer_deadline(never_t) noexcept {
    return no_deadline;
}
template <typename Bound>
std::chrono::steady_clock::time_point
peer_deadline(Bound const &bound) noexcept {
    return deadline(bound);
}

/// The thread the cases run on: the one that initialised this, gtest's main thread.
inline std::thread::id const case_thread = std::this_thread::get_id();

/// The thread a `case_on_this_thread` declared the case's, while one lives: how many it holds, and whose.
struct declared_thread {
    std::mutex      guard;
    std::thread::id owner{};
    int             depth = 0;
};

inline declared_thread &
declared() noexcept {
    static declared_thread *const one = new declared_thread; // never destroyed: a wait may run while the process ends
    return *one;
}

/// Declares, for as long as it lives, that the body of the case runs on the calling thread -- a case that hands its
/// whole body to a `std::thread` and joins it. The case's waits are then that thread's, and no other thread's: a
/// `wait_until()` on the thread the cases run on records a failure meanwhile, as one on a second thread that declares
/// itself the case's does here.
class case_on_this_thread {
public:
    case_on_this_thread() {
        declared_thread      &d = declared();
        std::lock_guard const lock(d.guard);
        _second = d.depth > 0 && d.owner != std::this_thread::get_id();
        if (_second) {
            ADD_FAILURE() << "[fail_wait] case_on_this_thread on a second thread: the case's body runs on one thread at a time";
            return;
        }
        d.owner = std::this_thread::get_id();
        ++d.depth;
    }
    case_on_this_thread(case_on_this_thread const &)            = delete;
    case_on_this_thread &operator=(case_on_this_thread const &) = delete;
    ~case_on_this_thread() {
        if (_second)
            return;
        declared_thread      &d = declared();
        std::lock_guard const lock(d.guard);
        --d.depth;
    }

private:
    bool _second = false;
};

/// Whether the calling thread is the one the case's body runs on: the thread a `case_on_this_thread` declared while
/// one lives, the thread the cases run on otherwise.
inline bool
on_the_cases_thread() noexcept {
    declared_thread      &d = declared();
    std::lock_guard const lock(d.guard);
    return d.depth > 0 ? d.owner == std::this_thread::get_id() : std::this_thread::get_id() == case_thread;
}

/// The one wait of the suite, which `wait_until()`, `expect_until()` and `peer_wait_until()` are: one look at `done` a
/// turn -- a look, the deadline, a turn -- until it holds or `until` has passed. Injected and armed, the call the
/// variable names looks at `done` once and returns false, its failure recorded (`fire()`): what a wait whose deadline
/// has passed does, once.
template <typename Done, typename Turn>
bool
wait(Done &done, std::chrono::steady_clock::time_point const until, char const *const helper, Turn &turn, bool const fails_at_deadline,
     bool const injected, std::source_location const &where) {
    if (injected && fire(helper, where)) {
        static_cast<void>(done());
        return false;
    }
    auto const began = std::chrono::steady_clock::now();
    for (;;) {
        if (done())
            return true;
        if (until != no_deadline && std::chrono::steady_clock::now() >= until) { // a service loop reads no clock
            if (fails_at_deadline)
                ADD_FAILURE() << helper << ": predicate not satisfied within "
                              << std::chrono::round<std::chrono::milliseconds>(until - began).count() << "ms";
            return false;
        }
        turn();
    }
}

} // namespace qb::http::test::fail_wait

namespace qb::http::test {

/**
 * @brief Looks at @p done and turns until it holds or @p bound is reached; whether @p done holds.
 *
 * The suite's wait: a test that waits for something to happen calls this (or `expect_until()`), never a loop of its
 * own -- `dev/agent/run-fail-wait.py --lint` refuses, anywhere else under qbm/http/tests, a loop that passes time until
 * a condition ends it -- so that every such wait is one the kit can make fail. It records nothing at its deadline: the
 * caller's assertion names what did not happen. @p bound is a budget from now or a `steady_clock` instant; @p helper
 * names the wait in the kit's line; @p turn is what happens between two looks at @p done: one pass of this thread's
 * loop by default (`fail_wait::one_pass`), a pass and a sleep (`pass_or_sleep`, `pass_then_sleep`, `sleep_then_pass`),
 * a sleep alone for what another thread does (`nap`), nothing when @p done itself blocks (`no_turn`), or the caller's.
 * @p done is looked at once a turn. It is the case's wait: off the thread the cases run on it records a failure
 * (`fail_wait::case_on_this_thread`). @p where is the line of this call, which the kit's lines show after a place's
 * hash. Its result is the caller's to read: asserted, returned, or dropped through `discard()` with the reason.
 */
template <typename Done, typename Bound, typename Turn = fail_wait::one_pass>
[[nodiscard]] bool
wait_until(Done &&done, Bound const &bound, char const *const helper = "wait_until", Turn &&turn = Turn{},
           std::source_location const where = std::source_location::current()) {
    if (!fail_wait::on_the_cases_thread())
        ADD_FAILURE() << "[fail_wait] wait_until() off the thread the cases run on (" << helper << "): a peer's wait is peer_wait_until()";
    return fail_wait::wait(done, fail_wait::deadline(bound), helper, turn, false, true, where);
}

/// `wait_until()` that records a non-fatal failure at its deadline, naming @p helper and the time it waited.
template <typename Done, typename Bound, typename Turn = fail_wait::one_pass>
bool
expect_until(Done &&done, Bound const &bound, char const *const helper = "expect_until", Turn &&turn = Turn{},
             std::source_location const where = std::source_location::current()) {
    if (!fail_wait::on_the_cases_thread())
        ADD_FAILURE() << "[fail_wait] expect_until() off the thread the cases run on (" << helper << "): a peer's wait is peer_wait_until()";
    return fail_wait::wait(done, fail_wait::deadline(bound), helper, turn, true, true, where);
}

/// Drops the result of a `wait_until()` the caller reads no further, and says why: @p why names what makes it not
/// worth reading -- a window that ends at its budget, a condition the caller reads again right after. A wait dropped
/// this way records nothing at a real deadline; what @p why names must.
inline void
discard(bool const held, std::string_view const why) noexcept {
    static_cast<void>(held);
    static_cast<void>(why);
}

/**
 * @brief The wait of a scripted peer on a thread of its own: `wait_until()` that the kit never fails.
 *
 * A peer the case scripts -- a raw server or client run by a `std::thread` -- waits for its script's next step here.
 * Failing such a wait would not be a wait of the case reaching its deadline but a peer that misbehaves, so the kit
 * leaves it alone, and the lint counts these calls apart from the ones it can fail. It is for a thread of the peer's
 * own only: called on the thread the cases run on, it records a failure -- a case's wait is `wait_until()`. @p bound may
 * be `fail_wait::never` for a service loop; @p turn is a sleep of 1 ms by default.
 */
template <typename Done, typename Bound, typename Turn = fail_wait::nap>
bool
peer_wait_until(Done &&done, Bound const &bound, Turn &&turn = Turn{}) {
    if (fail_wait::on_the_cases_thread())
        ADD_FAILURE() << "[fail_wait] peer_wait_until() on the thread the cases run on: a case's wait is wait_until()";
    return fail_wait::wait(done, fail_wait::peer_deadline(bound), "peer_wait_until", turn, false, false, std::source_location::current());
}

/**
 * @brief Joins a worker thread that this thread's loop serves: turns the loop until @p ended, then joins.
 *
 * The net of a case whose worker needs this thread's loop to finish -- the server it talks to runs here. Once a wait of
 * the case has failed, a bare `join()` waits for a worker that waits for this loop: the case hangs, where it must fail.
 * The turns happen in a destructor, the case's teardown: it fails nothing, and the kit never fails it. Bounded by
 * @p budget, after which it joins anyway.
 */
class serving_join {
public:
    serving_join(std::thread &worker, std::atomic<bool> const &ended, std::chrono::milliseconds const budget) noexcept
        : _worker(worker)
        , _ended(ended)
        , _budget(budget) {}
    serving_join(serving_join const &)            = delete;
    serving_join &operator=(serving_join const &) = delete;

    ~serving_join() {
        auto const until = std::chrono::steady_clock::now() + _budget;
        while (!_ended.load(std::memory_order_acquire) && std::chrono::steady_clock::now() < until)
            if (qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT) == 0)
                std::this_thread::sleep_for(std::chrono::microseconds(200));
        if (_worker.joinable())
            _worker.join();
    }

private:
    std::thread                    &_worker;
    std::atomic<bool> const        &_ended;
    std::chrono::milliseconds const _budget;
};

/// `serving_join`, here and now: @p worker is joined when this returns, this thread's loop turned until @p ended.
inline void
join_serving(std::thread &worker, std::atomic<bool> const &ended, std::chrono::milliseconds const budget = std::chrono::seconds(60)) {
    serving_join const joined{worker, ended, budget};
}

} // namespace qb::http::test
