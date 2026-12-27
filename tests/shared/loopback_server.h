/**
 * @file qbm/http/tests/shared/loopback_server.h
 * @brief In-process loopback HTTP/WS server RAII fixture for the qbm-http system suite.
 *
 * This header centralizes the "spin up a real server on a worker thread, pump
 * its event loop, tear it down deterministically" pattern that was copy-pasted
 * (with subtly different sleeps and fixed ports) across every system test. It
 * REPLACES, in one place:
 *
 *   - the hand-rolled `std::thread` + `std::atomic<bool> server_ready` + busy
 *     `while (run(EVRUN_ONCE|EVRUN_NOWAIT)) ... sleep_for(10ms)` loops, and
 *   - the `sleep_for(200ms)` "give the server time to come up" warmups, and
 *   - the fixed magic ports (29876, 29878, 29880, ...) that flake under
 *     parallel CTest because two suites collide on the same port.
 *
 * Instead:
 *   - @ref ServerThread owns the server, runs its loop on a worker thread, and
 *     signals readiness through a condition variable (NO sleep_for warmup).
 *   - @ref ephemeral_port() gives a free port below those the kernel hands out, so
 *     concurrent suites do not collide.
 *   - @ref ServerThread::pump_until drives the CALLER's loop until a predicate
 *     holds or a wall budget elapses, and FAILS LOUD (ADD_FAILURE) on timeout —
 *     it never hangs the suite.
 *
 * Threading model: the server runs its own `qb::io::async` listener on the
 * worker thread (each thread gets its own listener via `qb::io::async::init()`).
 * The client side (driven by the test body, typically `qb::http::run_sync(...)`)
 * runs on the main thread's listener. This mirrors the proven two-thread layout
 * of the original system tests.
 *
 * Reconciled from the server-thread fixtures and pump/warmup idioms in:
 *   - tests/system/server/make-server-factory.cpp   (ServerThread shape, readiness flag)
 *   - tests/system/http1/http1-loopback-basic.cpp    (worker-thread run loop, MakeClientRequest)
 *   - tests/test-session-http.cpp                     (pump_event_loop_while -> pump_until)
 *   - tests/test-integration-middleware.cpp, tests/test-coro-*.cpp (server-thread RAII)
 *
 * @author qb - C++ Actor Framework
 * @copyright Copyright (c) 2011-2026 qb - isndev (cpp.actor)
 * Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
 * @ingroup Http
 */
#ifndef QBM_HTTP_TESTS_SHARED_LOOPBACK_SERVER_H
#define QBM_HTTP_TESTS_SHARED_LOOPBACK_SERVER_H

#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <random>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>
#include <algorithm>

#include <gtest/gtest.h>

#include <qb/io/async.h>
#include <qb/io/tcp/listener.h>
#include <qb/io/udp/socket.h>

namespace qb::http::test {

/**
 * @brief What the system says of a connection it refused -- ECONNREFUSED, WSAECONNREFUSED on Windows -- in the words a
 *        client names it with: `std::system_category()`'s, the category of the error qb-io's connector hands a failed
 *        connect (Huly QB-1284). The words vary with the platform, and on Windows with the locale.
 */
[[nodiscard]] inline std::string
refused_text() {
#if defined(_WIN32)
    return std::system_category().message(10061); // WSAECONNREFUSED
#else
    return std::system_category().message(ECONNREFUSED);
#endif
}

/**
 * @brief A loopback port for a server that binds it later, or for a peer that must stay closed: free as @p binds, a probe
 *        that binds it and lets it go, has found it.
 *
 * **No system hands it out.** A port the kernel gives a `bind(:0)` or a connecting socket comes from its own range: 32768
 * and up on Linux, 49152 and up on Windows and macOS. The ports here are below, so between the probe and the server's own
 * bind no socket of another test, of a client or of any program is given it unasked (Huly QB-1412). Asked of the kernel, as
 * they were, any of them could be: a server's `listen()` then failed, or a connect meant to be refused found someone.
 *
 * **No other test program has it either.** The range is cut in blocks, and a program takes its ports from a block it holds:
 * a listener on the block's first port, kept until the program ends, refuses the block to every other. Drawn one by one, a
 * port found free by two programs at once was bound by one and refused to the other (Huly QB-1438). A program that has used
 * its block up takes another; when none is left -- more programs side by side than blocks --, it goes round those it holds.
 *
 * **Never the same port twice in one process**, until then: `http2-client.cpp` takes one for its live server and another
 * that must stay closed. TCP and UDP share the count: a number is good for one of them, and a free TCP port says nothing of
 * the same number in UDP, which is why each has its probe.
 *
 * @throws std::runtime_error if no block can be held, or if no port of those held can be bound.
 */
inline std::uint16_t
unassigned_port(bool (*binds)(std::uint16_t port, const std::string &host), const std::string &host) {
    constexpr std::uint32_t first = 20000, block = 200, blocks = 60; // 20000 to 31999
    struct Held {
        std::unique_ptr<qb::io::tcp::listener> guard; ///< on the block's first port, which is handed to nobody
        std::uint32_t                          at;
    };
    static std::mutex        turn; // gtest suites may probe from more than one thread
    static std::vector<Held> held;
    static std::uint32_t     next = 0; // over the ports of the blocks held, their first one left out

    const auto hold_another = [] {
        const std::uint32_t from = std::random_device{}() % blocks;
        for (std::uint32_t tried = 0; tried < blocks; ++tried) {
            const std::uint32_t at    = first + (from + tried) % blocks * block;
            auto                guard = std::make_unique<qb::io::tcp::listener>();
            if (std::none_of(held.begin(), held.end(), [at](Held const &own) { return own.at == at; })
                && guard->listen_v4(static_cast<std::uint16_t>(at), "127.0.0.1") == 0) {
                held.push_back(Held{std::move(guard), at});
                return true;
            }
        }
        return false;
    };

    std::lock_guard<std::mutex> lock(turn);
    for (std::uint32_t tried = 0; tried < blocks * block; ++tried) {
        if (next == held.size() * (block - 1) && !hold_another())
            next = 0; // round again
        if (held.empty())
            throw std::runtime_error("unassigned_port: no block of ports from 20000 to 31999 can be held on 127.0.0.1");
        const auto port = static_cast<std::uint16_t>(held[next / (block - 1)].at + 1 + next % (block - 1));
        ++next;
        if (binds(port, host))
            return port;
    }
    throw std::runtime_error("unassigned_port: no port of the blocks held can be bound on " + host);
}

/// A TCP port of @p host nothing listens on: @ref unassigned_port.
inline std::uint16_t
ephemeral_port(const std::string &host = "127.0.0.1") {
    return unassigned_port(
        [](std::uint16_t port, const std::string &at) {
            qb::io::tcp::listener probe;
            return probe.listen_v4(port, at) == 0;
        },
        host);
}

/// A UDP port of @p host nothing is bound to, for QUIC: @ref unassigned_port.
inline std::uint16_t
ephemeral_udp_port(const std::string &host = "127.0.0.1") {
    return unassigned_port(
        [](std::uint16_t port, const std::string &at) {
            qb::io::udp::socket probe;
            return probe.init(AF_INET) && probe.bind_v4(port, at) == 0;
        },
        host);
}

/**
 * @brief RAII wrapper that runs a qbm-http server on its own worker thread.
 *
 * Lifecycle on construction:
 *   1. The caller-supplied @p configure callback is invoked on the WORKER thread
 *      (after `qb::io::async::init()`), so the server object — its router, routes,
 *      middleware, transport/TLS init — is built and listens on the same thread
 *      that will pump it. @p configure must call `server.transport().listen_v4(port)`
 *      (or `listen(...)`) and `server.start()`; it returns true on success.
 *   2. The constructor blocks (on a condition variable, NOT a sleep) until the
 *      worker signals readiness, then returns. If `configure` fails or throws,
 *      construction reports the failure via @ref ready().
 *
 * Lifecycle on destruction (or @ref stop()):
 *   - Signals the worker loop to exit and joins the thread; the server object is
 *     destroyed on the worker thread it lived on.
 *
 * @tparam ServerT The qbm-http server type (e.g. `qb::http::Server<>`,
 *                 `qb::http::ssl::Server<>`, `qb::http2::Server<>`, a custom
 *                 `qb::http::use<...>::server<...>` subclass, or a WS server).
 */
template <typename ServerT>
class ServerThread {
public:
    /** @brief Constructs the concrete server object on the worker thread. */
    using FactoryFn = std::function<std::unique_ptr<ServerT>()>;

    /**
     * @brief Configure callback type.
     * @param server Reference to the freshly-constructed server (on the worker thread).
     * @return true if the server was set up and is listening; false to abort startup.
     */
    using ConfigureFn = std::function<bool(ServerT &)>;

    /**
     * @brief Construct, start, and wait until the server is ready.
     *
     * @param configure Sets up routes/transport and starts listening. Runs on the
     *                  worker thread. Must call `server.transport().listen_v4(port)`
     *                  and `server.start()`.
     * @param ready_budget Maximum wall time to wait for readiness before giving up.
     */
    explicit ServerThread(ConfigureFn configure, std::chrono::milliseconds ready_budget = std::chrono::seconds(30))
        : ServerThread([] { return std::make_unique<ServerT>(); }, std::move(configure), ready_budget) {}

    /** @brief Construct through @p factory, then configure, start, and wait for readiness. */
    ServerThread(FactoryFn factory, ConfigureFn configure, std::chrono::milliseconds ready_budget = std::chrono::seconds(30))
        : _factory(std::move(factory))
        , _configure(std::move(configure)) {
        _thread = std::thread([this] { worker_main(); });

        std::unique_lock<std::mutex> lock(_mutex);
        const bool                   signalled = _cv.wait_for(lock, ready_budget, [this] { return _ready.load() || _failed.load(); });
        if (!signalled) {
            ADD_FAILURE() << "ServerThread: server did not become ready within " << ready_budget.count() << "ms";
        } else if (_failed.load()) {
            ADD_FAILURE() << "ServerThread: configure callback failed or threw during startup";
        }
    }

    ServerThread(const ServerThread &)            = delete;
    ServerThread &operator=(const ServerThread &) = delete;
    ServerThread(ServerThread &&)                 = delete;
    ServerThread &operator=(ServerThread &&)      = delete;

    ~ServerThread() {
        stop();
    }

    /** @brief True if the server reached the listening/started state. */
    [[nodiscard]] bool
    ready() const noexcept {
        return _ready.load();
    }

    /** @brief Signal the worker loop to exit and join the thread (idempotent). */
    void
    stop() {
        _running.store(false, std::memory_order_release);
        if (_thread.joinable()) {
            _thread.join();
        }
    }

    /**
     * @brief Access the live server object.
     *
     * Valid while ready, before stop() begins. Note the server is owned by,
     * and runs on, the worker thread; touching its state from the test thread is
     * only safe for atomics or read-only inspection that the server itself does
     * not mutate concurrently.
     *
     * @return Reference to the ready server.
     * @throws std::logic_error if startup failed or the server is no longer live.
     */
    ServerT &
    server() {
        if (!ready() || !_server) {
            throw std::logic_error("ServerThread::server() requires a live, ready server");
        }
        return *_server;
    }

    /**
     * @brief Pump the CALLER's event loop until @p pred holds or @p budget elapses.
     *
     * Drives `qb::io::async::run(EVRUN_NOWAIT)` on the calling (test) thread,
     * checking @p pred between passes. This is the readiness/completion barrier
     * for client-side work issued from the test body. It NEVER blocks
     * indefinitely: on timeout it records a non-fatal gtest failure and returns
     * false, so a stuck condition surfaces as a test failure instead of a hang.
     *
     * @tparam Pred Nullary predicate convertible to bool.
     * @param pred   Condition to wait for.
     * @param budget Maximum wall time to pump before the last passes and the failure: 30 s, which only a hang reaches
     *               -- a loaded host stops the server's thread for seconds, and a wait that is met costs none of it.
     * @return true if @p pred became true within @p budget; false (with an
     *         ADD_FAILURE) on timeout.
     */
    template <typename Pred>
    static bool
    pump_until(Pred &&pred, std::chrono::milliseconds budget = std::chrono::seconds(30)) {
        const auto deadline = std::chrono::steady_clock::now() + budget;
        // The passes left once the deadline is past, counted and not timed: a stop of this thread that outlasts the
        // budget leaves what came due under it unrun, and the clock alone would report it as never having come.
        int last_look = 8;
        while (!pred()) {
            if (std::chrono::steady_clock::now() >= deadline && last_look-- == 0) {
                ADD_FAILURE() << "pump_until: predicate not satisfied within " << budget.count() << "ms (event loop pumped to timeout)";
                return false;
            }
            qb::io::async::run(EVRUN_NOWAIT);
        }
        return true;
    }

    /**
     * @brief The port the server listens on, read on the server's own thread before it reported ready; 0 when
     *        startup failed or the server has no TCP listener to ask.
     *
     * Use it rather than `server().transport().local_endpoint()`: the listening socket belongs to the server's
     * thread, which may close it at any moment -- a drain does -- and a read from the test's thread would race
     * with that close.
     */
    [[nodiscard]] std::uint16_t
    port() const noexcept {
        return _port;
    }

private:
    void
    worker_main() {
        qb::io::async::init();

        bool ok = false;
        try {
            _server = _factory ? _factory() : nullptr;
            ok      = _server && _configure ? _configure(*_server) : false;
        } catch (...) {
            ok = false;
        }

        if (!ok) {
            // Destruction belongs to the worker. Finish it before publishing
            // failure so the constructor cannot race a read of `_server`.
            _server.reset();
        } else if constexpr (requires(ServerT &s) { s.transport().local_endpoint().port(); }) {
            // Read here, published by `_ready` below: the test's thread never touches the listening socket.
            _port = static_cast<std::uint16_t>(_server->transport().local_endpoint().port());
        }

        {
            std::lock_guard<std::mutex> lock(_mutex);
            if (ok) {
                _ready.store(true);
            } else {
                _failed.store(true);
            }
        }
        _cv.notify_all();

        if (!ok) {
            return; // Startup failed; nothing to pump. Destructor will join.
        }

        // Pump the server's own loop until asked to stop. EVRUN_NOWAIT + a short
        // back-off avoids a busy spin while keeping shutdown latency low.
        while (_running.load(std::memory_order_acquire)) {
            if (!qb::io::async::run(EVRUN_ONCE | EVRUN_NOWAIT)) {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
        }

        _ready.store(false, std::memory_order_release);
        _server.reset(); // Destroy the server on the thread it lived on.
    }

    FactoryFn                _factory;
    ConfigureFn              _configure;
    std::unique_ptr<ServerT> _server;
    std::thread              _thread;
    std::atomic<bool>        _running{true};
    std::atomic<bool>        _ready{false};
    std::atomic<bool>        _failed{false};
    std::uint16_t            _port = 0; ///< Written before `_ready` is published, read after: see port()
    std::mutex               _mutex;
    std::condition_variable  _cv;
};

} // namespace qb::http::test

#endif // QBM_HTTP_TESTS_SHARED_LOOPBACK_SERVER_H
